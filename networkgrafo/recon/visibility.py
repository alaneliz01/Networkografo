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

from networkgrafo.core.i18n import tr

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
    key: str = ""        # stable id (vpn, proxy, nat...), the name is translated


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

    def add(key: str, en: str, es: str, status: str, points: int, weight: int, detail: str, tip: str = "") -> None:
        checks.append(Check(tr(en, es), status, points, weight, detail, tip, key))

    if facts.vpn_interfaces:
        add("vpn", "VPN", "VPN", "good", 25, 25, tr("Active: {v}", "Activa: {v}", v=", ".join(facts.vpn_interfaces)),
            tr("Check that the default route goes through it (nwg trace --internet).",
               "Revisa que tu ruta a internet pase por ella (nwg trace --internet)."))
    else:
        add("vpn", "VPN", "VPN", "bad", 0, 25, tr("No VPN interface is up.", "No hay ninguna VPN activa."),
            tr("A VPN hides your real public IP and encrypts traffic on untrusted networks.",
               "Una VPN oculta tu IP pública real y cifra el tráfico en redes no confiables."))

    if facts.proxies:
        add("proxy", "Proxy", "Proxy", "good", 10, 10, ", ".join(f"{k}: {v}" for k, v in facts.proxies.items()))
    else:
        add("proxy", "Proxy", "Proxy", "info", 0, 10, tr("No proxy configured.", "No hay proxy configurado."),
            tr("Optional: a proxy adds a layer between you and the sites you visit.",
               "Opcional: un proxy agrega una capa entre tú y los sitios que visitas."))

    if facts.public_tags is not None:
        hiding = sorted(set(facts.public_tags) & {"vpn", "tor", "proxy"})
        if hiding:
            add("reputation", "Public IP reputation", "Reputación de tu IP pública", "good", 10, 10,
                tr("The internet sees your exit as: {h}.", "Internet ve tu salida como: {h}.", h=", ".join(hiding)))
        else:
            tags = f" ({', '.join(facts.public_tags)})" if facts.public_tags else ""
            add("reputation", "Public IP reputation", "Reputación de tu IP pública", "warn", 0, 10,
                tr("{ip} looks like a normal connection{tags}.", "{ip} parece una conexión normal{tags}.",
                   ip=facts.public_ip, tags=tags),
                tr("Sites can link this IP to your provider and approximate location.",
                   "Los sitios pueden ligar esta IP con tu proveedor y tu ubicación aproximada."))
    if facts.public_ports is not None:
        if facts.public_ports:
            add("public_ports", "Ports on your public IP", "Puertos en tu IP pública", "bad", 0, 15,
                tr("Shodan sees open ports on {ip}: {ports}", "Shodan ve puertos abiertos en {ip}: {ports}",
                   ip=facts.public_ip, ports=", ".join(map(str, facts.public_ports))),
                tr("Close or filter them on your router/firewall unless you need them.",
                   "Ciérralos o fíltralos en tu router o firewall si no los necesitas."))
        else:
            add("public_ports", "Ports on your public IP", "Puertos en tu IP pública", "good", 15, 15,
                tr("Shodan sees nothing open on your public IP.", "Shodan no ve nada abierto en tu IP pública."))

    local = _ip(facts.local_ip)
    if local and (local.is_private or local in ipaddress.ip_network("100.64.0.0/10")):
        add("nat", "NAT", "NAT", "good", 10, 10, tr("Your machine ({ip}) is hidden behind NAT.",
                                                     "Tu equipo ({ip}) está escondido detrás de NAT.", ip=facts.local_ip))
    elif local:
        add("nat", "NAT", "NAT", "bad", 0, 10,
            tr("Your machine has a public IP ({ip}) directly.", "Tu equipo tiene una IP pública ({ip}) directa.",
               ip=facts.local_ip),
            tr("Anyone on the internet can try to reach it: use a firewall.",
               "Cualquiera en internet puede intentar alcanzarlo: usa un firewall."))

    if facts.firewall_enabled is True:
        add("firewall", "Local firewall", "Firewall del equipo", "good", 15, 15,
            tr("Enabled on every profile.", "Activado en todos los perfiles."))
    elif facts.firewall_enabled is False:
        add("firewall", "Local firewall", "Firewall del equipo", "bad", 0, 15,
            tr("Off on at least one profile.", "Apagado en al menos un perfil."),
            tr("Turn it on: it blocks connections you did not ask for.",
               "Enciéndelo: bloquea conexiones que tú no pediste."))

    exposed = sorted({port for address, port in facts.listening if not _is_loopback(address)})
    if not exposed:
        add("listening", "Listening services", "Servicios escuchando", "good", 15, 15,
            tr("Nothing listens on the network interfaces.", "Nada escucha en las interfaces de red."))
    else:
        # With the local firewall on, those doors are closed unless a rule allows them.
        points = 8 if len(exposed) <= 3 or facts.firewall_enabled else 0
        shown = ", ".join(map(str, exposed[:12])) + (" ..." if len(exposed) > 12 else "")
        behind = tr(" (behind your firewall)", " (detrás de tu firewall)") if facts.firewall_enabled else ""
        add("listening", "Listening services", "Servicios escuchando", "warn" if points else "bad", points, 15,
            tr("{n} ports listen for the network{behind}: {ports}", "{n} puertos escuchan para la red{behind}: {ports}",
               n=len(exposed), behind=behind, ports=shown),
            tr("Each one is a door others on the network can knock on. Stop what you do not use.",
               "Cada uno es una puerta que otros en la red pueden tocar. Apaga lo que no uses."))

    if facts.ipv6_global and facts.vpn_interfaces:
        add("ipv6", "IPv6", "IPv6", "warn", 2, 5,
            tr("You have a global IPv6 address while on VPN.", "Tienes una IPv6 global mientras usas VPN."),
            tr("If the VPN only tunnels IPv4, IPv6 traffic can leak your real identity.",
               "Si la VPN solo cubre IPv4, el tráfico IPv6 puede revelar tu identidad real."))
    elif facts.ipv6_global is not None:
        add("ipv6", "IPv6", "IPv6", "good" if not facts.ipv6_global else "info", 5 if not facts.ipv6_global else 3, 5,
            tr("Global IPv6 address present.", "Tienes una dirección IPv6 global.") if facts.ipv6_global
            else tr("No global IPv6 address.", "No tienes dirección IPv6 global."))

    user = facts.username.lower()
    if user and len(user) > 2 and user in facts.hostname.lower():
        add("hostname", "Device name", "Nombre del equipo", "warn", 0, 5,
            tr("'{name}' contains your user name.", "'{name}' contiene tu nombre de usuario.", name=facts.hostname),
            tr("Devices announce their name on the network (NetBIOS, mDNS, DHCP): use a neutral one.",
               "Los equipos anuncian su nombre en la red (NetBIOS, mDNS, DHCP): usa uno neutro."))
    else:
        add("hostname", "Device name", "Nombre del equipo", "good", 5, 5,
            tr("'{name}' does not reveal your user name.", "'{name}' no revela tu nombre de usuario.",
               name=facts.hostname))

    dns = facts.dns_servers[0] if facts.dns_servers else None
    if dns in PRIVATE_DNS_PROVIDERS:
        add("dns", "DNS", "DNS", "good", 5, 5, tr("{dns} ({who}, privacy-focused).", "{dns} ({who}, enfocado en "
                                                  "privacidad).", dns=dns, who=PRIVATE_DNS_PROVIDERS[dns]))
    elif dns in TRACKING_DNS:
        add("dns", "DNS", "DNS", "info", 2, 5,
            tr("{dns} ({who}): it sees every domain you look up.", "{dns} ({who}): ve cada dominio que consultas.",
               dns=dns, who=TRACKING_DNS[dns]),
            tr("Consider 1.1.1.1 or 9.9.9.9, or encrypted DNS (DoH).",
               "Considera 1.1.1.1 o 9.9.9.9, o DNS cifrado (DoH)."))
    elif dns:
        add("dns", "DNS", "DNS", "info", 3, 5,
            tr("{dns}: your network's or provider's resolver.", "{dns}: el DNS de tu red o de tu proveedor.", dns=dns),
            tr("Whoever runs it sees the domains you look up.", "Quien lo administra ve los dominios que consultas."))

    total = sum(check.weight for check in checks)
    score = round(100 * sum(check.points for check in checks) / total) if total else 0
    _, level, icon = next(item for item in LEVELS if score >= item[0])
    return VisibilityReport(score, level, icon, checks, facts)


# --- Facts from this machine ------------------------------------------------------


def gather(check_internet: bool = True) -> Facts:
    from networkgrafo.recon.context import gather_context
    from networkgrafo.recon.shodan import ShodanError, lookup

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


VPN_PROVIDERS = [
    ("nordlynx", "NordVPN"), ("proton", "Proton VPN"), ("anyconnect", "Cisco AnyConnect"),
    ("globalprotect", "GlobalProtect"), ("pangp", "GlobalProtect"), ("forticlient", "FortiClient"),
    ("fortinet", "FortiClient"), ("wireguard", "WireGuard"), ("wintun", "WireGuard"), ("wg", "WireGuard"),
    ("openvpn", "OpenVPN"), ("tap-windows", "OpenVPN"), ("tailscale", "Tailscale"), ("zerotier", "ZeroTier"),
    ("expressvpn", "ExpressVPN"), ("surfshark", "Surfshark"), ("mullvad", "Mullvad"), ("windscribe", "Windscribe"),
]


def vpn_label(name: str, description: str = "") -> str:
    """A readable VPN name: 'NordVPN (NordLynx)' instead of a raw adapter name."""
    text = f"{name} {description}".lower()
    provider = next((label for key, label in VPN_PROVIDERS if key in re.split(r"[^a-z0-9-]+", text) or key in text),
                    None)
    return f"{provider} ({name})" if provider and provider.lower() not in name.lower() else (provider or name)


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
    return [vpn_label(a.get("Name", ""), a.get("InterfaceDescription", "")) for a in adapters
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
    return [vpn_label(name) for name in names if is_vpn_name(name)]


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
