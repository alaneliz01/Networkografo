"""How visible am I? A score of how exposed and identifiable this machine is on the network.

Gathers facts about this machine only (VPN, proxy, firewall, listening
services, NAT, IPv6, hostname) plus, optionally, what the internet sees of
your public IP (Shodan InternetDB tags and ports). Nothing is sent to other
hosts on the network.
"""

from __future__ import annotations

import getpass
import ipaddress
import json
import platform
import re
import socket
import subprocess
import urllib.request
from dataclasses import asdict, dataclass, field

VPN_WORDS = ("vpn", "tap", "tun", "wireguard", "wintun", "openvpn", "anyconnect", "globalprotect", "pangp",
             "fortinet", "forticlient", "nordlynx", "proton", "tailscale", "zerotier", "ppp", "wg")
PRIVATE_DNS_PROVIDERS = {"1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare", "9.9.9.9": "Quad9",
                         "149.112.112.112": "Quad9", "194.242.2.2": "Mullvad"}
TRACKING_DNS = {"8.8.8.8": "Google", "8.8.4.4": "Google"}
LEVELS = [(80, "ninja", "🥷"), (60, "discreet", "🕶️"), (40, "visible", "👀"), (0, "exposed", "📢")]


@dataclass
class Facts:
    hostname: str = ""
    username: str = ""
    local_ip: str | None = None
    vpn_interfaces: list[str] = field(default_factory=list)
    proxies: dict[str, str] = field(default_factory=dict)
    dns_servers: list[str] = field(default_factory=list)
    firewall_enabled: bool | None = None        # None = could not tell
    listening: list[tuple[str, int]] = field(default_factory=list)
    ipv6_global: bool | None = None
    public_ip: str | None = None
    public_tags: list[str] | None = None        # None = not checked
    public_ports: list[int] | None = None


@dataclass
class Check:
    name: str
    status: str          # good, warn, bad, info
    points: int
    weight: int
    detail: str
    tip: str = ""


@dataclass
class VisibilityReport:
    score: int
    level: str
    icon: str
    checks: list[Check]
    facts: Facts

    def to_dict(self) -> dict:
        return asdict(self)


# --- Scoring (pure, tested) -----------------------------------------------------


def assess(facts: Facts) -> VisibilityReport:
    checks: list[Check] = []

    if facts.vpn_interfaces:
        checks.append(Check("VPN", "good", 25, 25, "Active: " + ", ".join(facts.vpn_interfaces),
                            "Check that the default route goes through it (nwg trace --internet)."))
    else:
        checks.append(Check("VPN", "bad", 0, 25, "No VPN interface is up.",
                            "A VPN hides your real public IP and encrypts traffic on untrusted networks."))

    if facts.proxies:
        checks.append(Check("Proxy", "good", 10, 10, ", ".join(f"{k}: {v}" for k, v in facts.proxies.items())))
    else:
        checks.append(Check("Proxy", "info", 0, 10, "No proxy configured.",
                            "Optional: a proxy adds a layer between you and the sites you visit."))

    if facts.public_tags is not None:
        hiding = sorted(set(facts.public_tags) & {"vpn", "tor", "proxy"})
        if hiding:
            checks.append(Check("Public IP reputation", "good", 10, 10,
                                f"The internet sees your exit as: {', '.join(hiding)}."))
        else:
            checks.append(Check("Public IP reputation", "warn", 0, 10,
                                f"{facts.public_ip} looks like a normal connection"
                                + (f" ({', '.join(facts.public_tags)})" if facts.public_tags else "") + ".",
                                "Sites can link this IP to your provider and approximate location."))
    if facts.public_ports is not None:
        if facts.public_ports:
            checks.append(Check("Ports on your public IP", "bad", 0, 15,
                                f"Shodan sees open ports on {facts.public_ip}: "
                                + ", ".join(map(str, facts.public_ports)),
                                "Close or filter them on your router/firewall unless you need them."))
        else:
            checks.append(Check("Ports on your public IP", "good", 15, 15,
                                "Shodan sees nothing open on your public IP."))

    local = _ip(facts.local_ip)
    if local and (local.is_private or local in ipaddress.ip_network("100.64.0.0/10")):
        checks.append(Check("NAT", "good", 10, 10, f"Your machine ({facts.local_ip}) is hidden behind NAT."))
    elif local:
        checks.append(Check("NAT", "bad", 0, 10, f"Your machine has a public IP ({facts.local_ip}) directly.",
                            "Anyone on the internet can try to reach it: use a firewall."))

    if facts.firewall_enabled is True:
        checks.append(Check("Local firewall", "good", 15, 15, "Enabled on every profile."))
    elif facts.firewall_enabled is False:
        checks.append(Check("Local firewall", "bad", 0, 15, "Off on at least one profile.",
                            "Turn it on: it blocks connections you did not ask for."))

    exposed = sorted({port for address, port in facts.listening if not _is_loopback(address)})
    if not exposed:
        checks.append(Check("Listening services", "good", 15, 15, "Nothing listens on the network interfaces."))
    else:
        # With the local firewall on, those doors are closed unless a rule allows them.
        points = 8 if len(exposed) <= 3 or facts.firewall_enabled else 0
        shown = ", ".join(map(str, exposed[:12])) + (" ..." if len(exposed) > 12 else "")
        behind = " (behind your firewall)" if facts.firewall_enabled else ""
        checks.append(Check("Listening services", "warn" if points else "bad", points, 15,
                            f"{len(exposed)} ports listen for the network{behind}: {shown}",
                            "Each one is a door others on the network can knock on. Stop what you do not use."))

    if facts.ipv6_global and facts.vpn_interfaces:
        checks.append(Check("IPv6", "warn", 2, 5, "You have a global IPv6 address while on VPN.",
                            "If the VPN only tunnels IPv4, IPv6 traffic can leak your real identity."))
    elif facts.ipv6_global is not None:
        checks.append(Check("IPv6", "good" if not facts.ipv6_global else "info",
                            5 if not facts.ipv6_global else 3, 5,
                            "Global IPv6 address present." if facts.ipv6_global else "No global IPv6 address."))

    user = facts.username.lower()
    if user and len(user) > 2 and user in facts.hostname.lower():
        checks.append(Check("Device name", "warn", 0, 5, f"'{facts.hostname}' contains your user name.",
                            "Devices announce their name on the network (NetBIOS, mDNS, DHCP): use a neutral one."))
    else:
        checks.append(Check("Device name", "good", 5, 5, f"'{facts.hostname}' does not reveal your user name."))

    dns = facts.dns_servers[0] if facts.dns_servers else None
    if dns in PRIVATE_DNS_PROVIDERS:
        checks.append(Check("DNS", "good", 5, 5, f"{dns} ({PRIVATE_DNS_PROVIDERS[dns]}, privacy-focused)."))
    elif dns in TRACKING_DNS:
        checks.append(Check("DNS", "info", 2, 5, f"{dns} ({TRACKING_DNS[dns]}): it sees every domain you look up.",
                            "Consider 1.1.1.1 or 9.9.9.9, or encrypted DNS (DoH)."))
    elif dns:
        checks.append(Check("DNS", "info", 3, 5, f"{dns}: your network's or provider's resolver.",
                            "Whoever runs it sees the domains you look up."))

    total = sum(check.weight for check in checks)
    score = round(100 * sum(check.points for check in checks) / total) if total else 0
    _, level, icon = next(item for item in LEVELS if score >= item[0])
    return VisibilityReport(score, level, icon, checks, facts)


# --- Facts from this machine ------------------------------------------------------


def gather(check_internet: bool = True) -> Facts:
    from networkografo.recon.context import gather_context
    from networkografo.recon.shodan import ShodanError, lookup

    ctx = gather_context(check_public_ip=check_internet)
    system = platform.system()
    facts = Facts(hostname=socket.gethostname(), username=getpass.getuser(), local_ip=ctx.local_ip,
                  dns_servers=ctx.dns_servers, public_ip=ctx.public_ip,
                  proxies={k: v for k, v in urllib.request.getproxies().items() if k in ("http", "https", "socks")})
    if system == "Windows":
        facts.vpn_interfaces = _windows_vpn()
        facts.firewall_enabled = _windows_firewall()
        facts.listening = _windows_listening()
        facts.ipv6_global = _windows_ipv6()
    else:
        facts.vpn_interfaces = _linux_vpn()
        facts.listening = parse_ss(_run(["ss", "-ltnH"]))
        facts.ipv6_global = "scope global" in _run(["ip", "-6", "addr"])
    if check_internet and ctx.public_ip:
        try:
            exposure = lookup(ctx.public_ip)
            facts.public_tags = exposure.tags
            facts.public_ports = exposure.ports
        except ShodanError:
            pass
    return facts


def is_vpn_name(name: str) -> bool:
    words = re.split(r"[^a-z0-9]+", name.lower())
    return any(word.startswith(vpn) for word in words for vpn in VPN_WORDS if word)


def parse_ss(text: str) -> list[tuple[str, int]]:
    """`ss -ltnH` lines -> (address, port)."""
    found = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 4 and ":" in parts[3]:
            address, _, port = parts[3].rpartition(":")
            if port.isdigit():
                found.append((address.strip("[]"), int(port)))
    return found


def _windows_vpn() -> list[str]:
    adapters = _ps_json("Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object Name, InterfaceDescription")
    return [a.get("Name", "") for a in adapters
            if is_vpn_name(f"{a.get('Name', '')} {a.get('InterfaceDescription', '')}")]


def _windows_firewall() -> bool | None:
    profiles = _ps_json("Get-NetFirewallProfile | Select-Object Name, Enabled")
    if not profiles:
        return None
    return all(str(p.get("Enabled")).lower() in ("true", "1") for p in profiles)


def _windows_listening() -> list[tuple[str, int]]:
    rows = _ps_json("Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort")
    return [(r.get("LocalAddress", ""), int(r.get("LocalPort", 0))) for r in rows]


def _windows_ipv6() -> bool | None:
    rows = _ps_json("Get-NetIPAddress -AddressFamily IPv6 | Select-Object IPAddress")
    if not rows:
        return None
    return any(_ip(r.get("IPAddress", "").split("%")[0]) and _ip(r["IPAddress"].split("%")[0]).is_global for r in rows)


def _linux_vpn() -> list[str]:
    names = re.findall(r"^\d+:\s+([^:@]+)", _run(["ip", "-o", "link", "show", "up"]), re.MULTILINE)
    return [name for name in names if is_vpn_name(name)]


def _ps_json(command: str) -> list[dict]:
    output = _run(["powershell", "-NoProfile", "-NonInteractive", "-Command", f"{command} | ConvertTo-Json"])
    try:
        data = json.loads(output) if output.strip() else []
    except json.JSONDecodeError:
        return []
    return data if isinstance(data, list) else [data]


def _run(command: list[str]) -> str:
    try:
        process = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace",
                                 timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return process.stdout if process.returncode == 0 else ""


def _ip(value: str | None):
    try:
        return ipaddress.ip_address(value) if value else None
    except ValueError:
        return None


def _is_loopback(address: str) -> bool:
    ip = _ip(address.split("%")[0])
    return bool(ip and ip.is_loopback)
