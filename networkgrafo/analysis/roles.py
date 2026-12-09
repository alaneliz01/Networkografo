"""What is each device? Firewall, router, switch, server, printer... inferred from
its vendor (MAC), the OS Nmap detects and the services it exposes.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field

from networkgrafo.core.i18n import tr

# role -> (icon, sort order, label)
ROLES = {
    "firewall": ("🧱", 0, "Firewall"),
    "router": ("📡", 1, "Router"),
    "switch": ("🔀", 2, "Switch / network device"),
    "access-point": ("📶", 3, "Wireless access point"),
    "domain-controller": ("🏛️", 4, "Domain controller"),
    "server": ("🗄️", 5, "Server"),
    "storage": ("💾", 6, "Storage / NAS"),
    "printer": ("🖨️", 7, "Printer"),
    "camera": ("📷", 8, "Camera"),
    "phone": ("☎️", 9, "VoIP phone"),
    "workstation": ("💻", 10, "Workstation"),
    "unknown": ("❔", 11, "Unknown device"),
}

VENDOR_ROLES = [
    (r"fortinet|palo alto|sonicwall|watchguard|check ?point|sophos|netgate|barracuda", "firewall"),
    (r"mikrotik|routerboard", "router"),
    (r"ubiquiti|ruckus|aerohive|meraki|cambium", "access-point"),
    (r"cisco|aruba|procurve|hewlett packard enterprise|juniper|extreme networks|netgear|d-link|"
     r"tp-link|zyxel|allied telesis|huawei|brocade|edgecore|ruijie", "switch"),
    (r"synology|qnap|netapp|western digital|buffalo", "storage"),
    (r"brother|epson|canon|lexmark|xerox|ricoh|kyocera|konica|zebra", "printer"),
    (r"hikvision|dahua|axis communications|hanwha|vivotek|uniview", "camera"),
    (r"polycom|yealink|avaya|grandstream|snom|mitel|fanvil", "phone"),
]

# Nmap's osclass "type" -> role
OS_TYPE_ROLES = {
    "firewall": "firewall", "router": "router", "switch": "switch", "broadband router": "router",
    "WAP": "access-point", "printer": "printer", "webcam": "camera", "phone": "phone",
    "VoIP phone": "phone", "storage-misc": "storage", "security-misc": "firewall",
}

SERVICE_HINTS = {
    "web": {80, 443, 8080, 8443, 8000},
    "database": {1433, 1521, 3306, 5432, 6379, 27017, 9200},
    "mail": {25, 110, 143, 465, 587, 993, 995},
    "dns": {53},
    "file sharing": {445, 2049, 21},
    "remote desktop": {3389, 5900},
    "ssh": {22},
}


@dataclass
class DeviceRole:
    role: str
    icon: str
    label: str
    services: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def identify(host: dict, gateway: str | None = None) -> DeviceRole:
    ports = {p.get("port") for p in host.get("ports", []) if p.get("state") == "open"}
    vendor = (host.get("vendor") or "").lower()
    os_name = host.get("os", "") or ""
    os_type = host.get("os_type", "") or ""
    products = " ".join(f"{p.get('product', '')} {p.get('service', '')}" for p in host.get("ports", [])).lower()
    services = [name for name, numbers in SERVICE_HINTS.items() if ports & numbers]
    evidence: list[str] = []
    role = None

    for pattern, candidate in VENDOR_ROLES:
        if re.search(pattern, vendor):
            role = candidate
            evidence.append(f"vendor {host.get('vendor')}")
            break

    if os_type in OS_TYPE_ROLES and (role is None or role == "switch"):
        role = OS_TYPE_ROLES[os_type]
        evidence.append(f"OS type '{os_type}' ({os_name})")

    if re.search(r"fortigate|pan-os|sonicwall|pfsense|opnsense|sophos|asa\b", products):
        role = "firewall"
        evidence.append("firewall software in service banners")

    if role is None:
        role, reason = _role_from_services(ports, os_name, services)
        if reason:
            evidence.append(reason)

    if gateway and host.get("address") == gateway and role not in ("firewall", "router"):
        evidence.append("default gateway of this network")
        role = "router" if role in ("unknown", "switch", "workstation", None) else role
    elif gateway and host.get("address") == gateway:
        evidence.append("default gateway of this network")

    if re.search(r"vmware|virtualbox|qemu|xen|parallels", vendor):
        evidence.append("virtual machine")

    icon = ROLES[role][0]
    return DeviceRole(role, icon, role_label(role), services, evidence)


def _role_from_services(ports: set[int], os_name: str, services: list[str]) -> tuple[str, str]:
    """Role from open ports and OS when the vendor said nothing. Returns (role, why)."""
    os_lower = os_name.lower()
    if {88, 389} <= ports and ports & {445, 636}:
        return "domain-controller", "Kerberos (88) + LDAP (389)"
    if ports & {9100, 631, 515}:
        return "printer", "printing ports (9100/631/515)"
    if 554 in ports:
        return "camera", "RTSP video stream (554)"
    if ports & {5060, 5061}:
        return "phone", "SIP (5060)"
    if 179 in ports:
        return "router", "BGP (179)"
    if "server" in os_lower:
        return "server", f"OS {os_name}"
    if re.search(r"windows (7|8|10|11|xp|vista)", os_lower):
        return "workstation", f"OS {os_name}"
    if set(services) - {"ssh", "remote desktop"}:
        return "server", "serves " + ", ".join(services)
    if ports & {135, 139, 445, 3389}:
        return "workstation", "Windows client ports"
    return "unknown", "" if ports else "no open ports seen"


SPANISH_LABELS = {
    "firewall": "Firewall", "router": "Router", "switch": "Switch / equipo de red",
    "access-point": "Punto de acceso inalámbrico", "domain-controller": "Controlador de dominio",
    "server": "Servidor", "storage": "Almacenamiento / NAS", "printer": "Impresora", "camera": "Cámara",
    "phone": "Teléfono IP", "workstation": "Estación de trabajo", "unknown": "Equipo desconocido",
}
SPANISH_SERVICES = {"web": "web", "database": "base de datos", "mail": "correo", "dns": "dns",
                    "file sharing": "archivos compartidos", "remote desktop": "escritorio remoto", "ssh": "ssh"}


def role_label(role: str) -> str:
    return tr(ROLES.get(role, ROLES["unknown"])[2], SPANISH_LABELS.get(role, SPANISH_LABELS["unknown"]))


def service_label(service: str) -> str:
    return tr(service, SPANISH_SERVICES.get(service, service))


def sort_key(role: str) -> int:
    return ROLES.get(role, ROLES["unknown"])[1]
