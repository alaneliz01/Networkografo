"""Run Nmap and turn its XML output into Python objects."""

from __future__ import annotations

import os
import shutil
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from networkgrafo.core.i18n import tr


class NmapError(Exception):
    """Nmap is missing, failed, or returned output we cannot read."""


@dataclass
class Port:
    protocol: str
    port: int
    state: str
    service: str = ""
    product: str = ""
    version: str = ""
    reason: str = ""            # why Nmap decided the state: syn-ack, conn-refused, no-response, admin-prohibited...
    reason_ttl: int | None = None
    reason_ip: str = ""         # set when the reply came from another IP (e.g. a firewall)
    scripts: dict = field(default_factory=dict)  # NSE script id -> {"output": text, "data": parsed tables}


@dataclass
class Hop:
    ttl: int
    address: str
    rtt_ms: float | None = None
    hostname: str = ""


@dataclass
class ExtraPorts:
    """Ports Nmap groups instead of listing one by one (e.g. 997 filtered)."""
    state: str
    count: int
    reasons: dict[str, int] = field(default_factory=dict)


@dataclass
class Host:
    address: str
    state: str
    mac: str = ""
    vendor: str = ""
    hostnames: list[str] = field(default_factory=list)
    ports: list[Port] = field(default_factory=list)
    extraports: list[ExtraPorts] = field(default_factory=list)
    hops: list[Hop] = field(default_factory=list)
    os: str = ""                # best OS guess, e.g. "Microsoft Windows Server 2019"
    os_type: str = ""           # Nmap's device type: general purpose, router, firewall, printer...
    os_accuracy: int | None = None


@dataclass
class ScanResult:
    command: str
    hosts: list[Host]

    def to_dict(self) -> dict:
        return asdict(self)


def discover_hosts(target: str | list[str], exclude: list[str] | None = None) -> ScanResult:
    """Host discovery without port scanning (ARP on the local network, ping elsewhere)."""
    return run_nmap(["-sn", *_exclude_args(exclude)], target)


def scan_ports(target: str | list[str], all_ports: bool = False, exclude: list[str] | None = None) -> ScanResult:
    """Open ports with service versions. Top 1000 ports unless all_ports is set."""
    args = ["-sV", "-T4", "--open", *_exclude_args(exclude)]
    if all_ports:
        args.append("-p-")
    return run_nmap(args, target)


def inventory_scan(target: str | list[str], exclude: list[str] | None = None) -> ScanResult:
    """Light scan to tell what each device is: top 100 ports, versions and OS detection.

    OS detection needs packet capture; without it the scan is retried without -O.
    """
    base = ["-sV", "--version-light", "-T4", "--top-ports", "100", *_exclude_args(exclude)]
    try:
        return run_nmap([*base, "-O", "--osscan-limit"], target)
    except NmapError:
        return run_nmap(base, target)


def vuln_scan(target: str | list[str], min_cvss: float = 4.0, exclude: list[str] | None = None) -> ScanResult:
    """Versions + Nmap's vulners script: known CVEs and exploits for each service version.

    vulners asks vulners.com about the detected software versions (CPEs); it sends
    no IP addresses. Without internet it returns nothing.
    """
    args = ["-sV", "-T4", "--open", "--script", "vulners", "--script-args", f"mincvss={min_cvss}",
            *_exclude_args(exclude)]
    if isinstance(target, str) and "/" not in target:
        args.append("-Pn")  # one known host: scan it even if a firewall blocks ping
    return run_nmap(args, target)


def traceroute(target: str) -> ScanResult:
    """Route to a host, hop by hop (needs Nmap with packet capture: Npcap on Windows, root on Linux)."""
    return run_nmap(["-sn", "-n", "--traceroute"], target)


def probe_filtering(target: str, ports: str) -> ScanResult:
    """TCP connect probes with reasons. -Pn: probe even if the host ignores ping (firewalls often do)."""
    return run_nmap(["-sT", "-Pn", "-n", "-T4", "--reason", "-p", ports], target)


def ack_probe(target: str, ports: str) -> ScanResult:
    """ACK probes: tell stateful firewalls (filtered) from no filtering (unfiltered). Needs packet capture."""
    return run_nmap(["-sA", "-Pn", "-n", "-T4", "--reason", "-p", ports], target)


def _exclude_args(exclude: list[str] | None) -> list[str]:
    return ["--exclude", ",".join(exclude)] if exclude else []


WINDOWS_NMAP_DIRS = ("ProgramFiles(x86)", "ProgramFiles")


def find_nmap() -> str | None:
    """Nmap in the PATH, or in its default Windows install folders (the installer may not update PATH)."""
    found = shutil.which("nmap")
    if found:
        return found
    for variable in WINDOWS_NMAP_DIRS:
        base = os.environ.get(variable)
        if base:
            candidate = os.path.join(base, "Nmap", "nmap.exe")
            if os.path.isfile(candidate):
                return candidate
    return None


def run_nmap(args: list[str], target: str | list[str], timeout: int | None = None) -> ScanResult:
    executable = find_nmap()
    if not executable:
        raise NmapError(tr("Nmap is not installed or not in PATH: https://nmap.org/download",
                           "Nmap no está instalado o no está en el PATH: https://nmap.org/download"))

    targets = [target] if isinstance(target, str) else list(target)
    command = [executable, *args, "-oX", "-", *targets]
    try:
        process = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as error:
        raise NmapError(tr("Nmap did not finish within {t} seconds.", "Nmap no terminó en {t} segundos.",
                           t=timeout)) from error

    if process.returncode != 0:
        raise NmapError(process.stderr.strip() or f"Nmap exited with code {process.returncode}.")
    return parse_nmap_xml(process.stdout)


def parse_nmap_xml(xml_text: str) -> ScanResult:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as error:
        raise NmapError(f"Could not read Nmap's XML output: {error}") from error

    hosts = [_parse_host(element) for element in root.findall("host")]
    return ScanResult(command=root.get("args", ""), hosts=hosts)


def _parse_host(element: ET.Element) -> Host:
    status = element.find("status")
    host = Host(address="", state=status.get("state", "") if status is not None else "")

    for address in element.findall("address"):
        kind = address.get("addrtype")
        if kind in ("ipv4", "ipv6"):
            host.address = address.get("addr", "")
        elif kind == "mac":
            host.mac = address.get("addr", "")
            host.vendor = address.get("vendor", "")

    host.hostnames = [
        name.get("name", "") for name in element.findall("hostnames/hostname") if name.get("name")
    ]

    for port in element.findall("ports/port"):
        state = port.find("state")
        service = port.find("service")
        ttl = state.get("reason_ttl") if state is not None else None
        scripts = {
            script.get("id", ""): {"output": script.get("output", ""), "data": _parse_table(script)}
            for script in port.findall("script")
        }
        host.ports.append(
            Port(
                protocol=port.get("protocol", ""),
                port=int(port.get("portid", "0")),
                state=state.get("state", "") if state is not None else "",
                service=service.get("name", "") if service is not None else "",
                product=service.get("product", "") if service is not None else "",
                version=service.get("version", "") if service is not None else "",
                reason=state.get("reason", "") if state is not None else "",
                reason_ttl=int(ttl) if ttl and ttl.isdigit() else None,
                reason_ip=state.get("reason_ip", "") if state is not None else "",
                scripts=scripts,
            )
        )

    for extra in element.findall("ports/extraports"):
        host.extraports.append(
            ExtraPorts(
                state=extra.get("state", ""),
                count=int(extra.get("count", "0")),
                reasons={
                    reason.get("reason", ""): int(reason.get("count", "0"))
                    for reason in extra.findall("extrareasons")
                },
            )
        )

    match = element.find("os/osmatch")
    if match is not None:
        host.os = match.get("name", "")
        accuracy = match.get("accuracy", "")
        host.os_accuracy = int(accuracy) if accuracy.isdigit() else None
        osclass = match.find("osclass")
        if osclass is not None:
            host.os_type = osclass.get("type", "")

    for hop in element.findall("trace/hop"):
        rtt = hop.get("rtt")
        host.hops.append(
            Hop(
                ttl=int(hop.get("ttl", "0")),
                address=hop.get("ipaddr", ""),
                rtt_ms=float(rtt) if rtt and rtt.replace(".", "", 1).isdigit() else None,
                hostname=hop.get("host", ""),
            )
        )
    return host


def _parse_table(element: ET.Element):
    """NSE structured output (<table>/<elem>) as dicts and lists."""
    children = [child for child in element if child.tag in ("table", "elem")]
    if not children:
        return {}
    keyed = all(child.get("key") for child in children)
    values = []
    for child in children:
        value = _parse_table(child) if child.tag == "table" else (child.text or "")
        values.append((child.get("key"), value))
    return {key: value for key, value in values} if keyed else [value for _, value in values]
