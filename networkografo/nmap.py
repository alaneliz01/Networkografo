"""Run Nmap and turn its XML output into Python objects."""

from __future__ import annotations

import shutil
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field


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


@dataclass
class Host:
    address: str
    state: str
    mac: str = ""
    vendor: str = ""
    hostnames: list[str] = field(default_factory=list)
    ports: list[Port] = field(default_factory=list)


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


def _exclude_args(exclude: list[str] | None) -> list[str]:
    return ["--exclude", ",".join(exclude)] if exclude else []


def run_nmap(args: list[str], target: str | list[str], timeout: int | None = None) -> ScanResult:
    executable = shutil.which("nmap")
    if not executable:
        raise NmapError("Nmap is not installed or not in PATH: https://nmap.org/download")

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
        raise NmapError(f"Nmap did not finish within {timeout} seconds.") from error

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
        host.ports.append(
            Port(
                protocol=port.get("protocol", ""),
                port=int(port.get("portid", "0")),
                state=state.get("state", "") if state is not None else "",
                service=service.get("name", "") if service is not None else "",
                product=service.get("product", "") if service is not None else "",
                version=service.get("version", "") if service is not None else "",
            )
        )
    return host
