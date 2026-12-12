"""Where am I? Local IP, gateway, DNS, public IP and NAT, from the machine running Networkgrafo."""

from __future__ import annotations

import ipaddress
import json
import platform
import re
import socket
import subprocess
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from networkgrafo.core.i18n import tr

CGNAT = ipaddress.ip_network("100.64.0.0/10")
PUBLIC_IP_URL = "https://api.ipify.org"


@dataclass
class NetworkContext:
    hostname: str
    os: str
    local_ip: str | None
    gateway: str | None
    dns_servers: list[str]
    public_ip: str | None
    nat: str
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def gather_context(check_public_ip: bool = True) -> NetworkContext:
    system = platform.system()
    local_ip = primary_local_ip()
    gateway, dns_servers = _gateway_and_dns(system)
    public_ip = fetch_public_ip() if check_public_ip else None
    nat, notes = classify_nat(local_ip, public_ip, public_ip_checked=check_public_ip)
    return NetworkContext(
        hostname=socket.gethostname(),
        os=f"{system} {platform.release()}",
        local_ip=local_ip,
        gateway=gateway,
        dns_servers=dns_servers,
        public_ip=public_ip,
        nat=nat,
        notes=notes,
    )


def primary_local_ip() -> str | None:
    """IP of the interface that holds the default route.

    Connecting a UDP socket sends no packets; it only asks the OS which
    interface it would use. 192.0.2.1 is a documentation address (TEST-NET-1).
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("192.0.2.1", 80))
        return sock.getsockname()[0]
    except OSError:
        return None
    finally:
        sock.close()


def fetch_public_ip(timeout: float = 5.0) -> str | None:
    """The address the internet sees for this network (the NAT's outside address)."""
    try:
        with urllib.request.urlopen(PUBLIC_IP_URL, timeout=timeout) as response:
            text = response.read(64).decode("ascii", errors="replace").strip()
        return str(ipaddress.ip_address(text))
    except (OSError, ValueError):
        return None


def classify_nat(
    local_ip: str | None, public_ip: str | None, public_ip_checked: bool = True
) -> tuple[str, list[str]]:
    """Return a NAT label (none, nat, unknown) and notes that explain it."""
    notes: list[str] = []
    if local_ip is None:
        return "unknown", [tr("Could not determine the local IP (no default route?).",
                              "No se pudo saber la IP local (¿no hay ruta por defecto?).")]

    local = ipaddress.ip_address(local_ip)
    if local in CGNAT:
        notes.append(tr("The local IP is in 100.64.0.0/10 (shared address space): this host is probably behind "
                        "carrier-grade NAT or inside a provider network.",
                        "La IP local está en 100.64.0.0/10 (espacio compartido): este equipo probablemente está "
                        "detrás de un CGNAT o dentro de la red de un proveedor."))

    if public_ip is None:
        if public_ip_checked:
            return "unknown", [*notes, tr("The public IP could not be obtained.", "No se pudo obtener la IP pública.")]
        return "unknown", [*notes, tr("The public IP was not checked (--no-public-ip).",
                                      "No se consultó la IP pública (--no-public-ip).")]

    if local_ip == public_ip:
        return "none", [*notes, tr("This host has a public IP directly: there is no NAT in front of it.",
                                   "Este equipo tiene una IP pública directa: no hay NAT delante.")]

    if local.is_private or local in CGNAT:
        notes.append(tr("Outbound traffic is translated (NAT): hosts on this network appear on the internet as {ip}.",
                        "El tráfico de salida se traduce (NAT): los equipos de esta red aparecen en internet como "
                        "{ip}.", ip=public_ip))
        return "nat", notes

    return "unknown", [*notes, tr("The local IP is public but differs from the public IP: check for a proxy or VPN.",
                                  "La IP local es pública pero distinta de la IP pública: revisa si hay un proxy o "
                                  "una VPN.")]


# --- Gateway and DNS, per operating system ---------------------------------------


def _gateway_and_dns(system: str) -> tuple[str | None, list[str]]:
    if system == "Windows":
        return _windows_gateway(), _windows_dns()
    if system == "Darwin":
        gateway = parse_macos_default_route(_run(["route", "-n", "get", "default"]))
    else:
        gateway = parse_linux_default_route(_run(["ip", "route", "show", "default"]))
    return gateway, parse_resolv_conf(_read("/etc/resolv.conf"))


def _windows_gateway() -> str | None:
    output = _powershell(
        "Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' "
        "| Sort-Object RouteMetric | Select-Object -First 1 -ExpandProperty NextHop"
    )
    return _first_ip(output.split())


def _windows_dns() -> list[str]:
    output = _powershell(
        "Get-DnsClientServerAddress -AddressFamily IPv4 "
        "| Select-Object -ExpandProperty ServerAddresses | ConvertTo-Json"
    )
    try:
        data = json.loads(output) if output.strip() else []
    except json.JSONDecodeError:
        return []
    values = data if isinstance(data, list) else [data]
    return _unique_ips(str(value) for value in values)


def parse_linux_default_route(text: str) -> str | None:
    match = re.search(r"^default via (\S+)", text, re.MULTILINE)
    return _first_ip([match.group(1)]) if match else None


def parse_macos_default_route(text: str) -> str | None:
    match = re.search(r"^\s*gateway:\s*(\S+)", text, re.MULTILINE)
    return _first_ip([match.group(1)]) if match else None


def parse_resolv_conf(text: str) -> list[str]:
    return _unique_ips(re.findall(r"^\s*nameserver\s+(\S+)", text, re.MULTILINE))


def _first_ip(candidates: list[str]) -> str | None:
    ips = _unique_ips(candidates)
    return ips[0] if ips else None


def _unique_ips(candidates) -> list[str]:
    ips: list[str] = []
    for candidate in candidates:
        try:
            ip = str(ipaddress.ip_address(candidate.strip()))
        except ValueError:
            continue
        if ip not in ips and ip != "0.0.0.0":
            ips.append(ip)
    return ips


def _powershell(command: str) -> str:
    return _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", command])


def _run(command: list[str]) -> str:
    try:
        process = subprocess.run(
            command, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return process.stdout if process.returncode == 0 else ""


def _read(path: str) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
