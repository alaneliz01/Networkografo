"""Known vulnerabilities per service version, and what changed since the last scan.

Uses Nmap's vulners script: Nmap detects each service version (CPE) and
vulners.com answers with the CVEs and public exploits known for it. Only
software versions are sent, never IP addresses.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path


@dataclass
class Vuln:
    host: str
    port: int
    protocol: str
    service: str
    software: str          # product and version, e.g. "OpenSSH 6.6.1p1"
    cpe: str
    id: str                # CVE-2015-5600, EDB-ID:40888, PACKETSTORM:...
    cvss: float | None
    kind: str              # cve, exploitdb, githubexploit...
    exploit: bool          # a public exploit exists

    @property
    def severity(self) -> str:
        if self.cvss is None:
            return "info"
        if self.cvss >= 9:
            return "critical"
        if self.cvss >= 7:
            return "high"
        if self.cvss >= 4:
            return "medium"
        return "low"

    def to_dict(self) -> dict:
        return {**asdict(self), "severity": self.severity}

    @property
    def key(self) -> tuple[str, int, str]:
        return (self.host, self.port, self.id)


@dataclass
class Changes:
    """What is different from the previous scan of the same hosts."""
    previous: str | None
    new_vulns: list[Vuln] = field(default_factory=list)
    fixed_vulns: list[Vuln] = field(default_factory=list)
    new_ports: list[tuple[str, int]] = field(default_factory=list)
    closed_ports: list[tuple[str, int]] = field(default_factory=list)

    @property
    def anything(self) -> bool:
        return bool(self.new_vulns or self.fixed_vulns or self.new_ports or self.closed_ports)

    def to_dict(self) -> dict:
        return {
            "previous": self.previous,
            "new_vulns": [v.to_dict() for v in self.new_vulns],
            "fixed_vulns": [v.to_dict() for v in self.fixed_vulns],
            "new_ports": [list(p) for p in self.new_ports],
            "closed_ports": [list(p) for p in self.closed_ports],
        }


def vulns_from_scan(scan: dict) -> list[Vuln]:
    """Every vulners entry in a scan, worst first (CVEs with exploits before the rest at the same score)."""
    found: list[Vuln] = []
    for host in scan.get("hosts", []):
        for port in host.get("ports", []):
            data = (port.get("scripts") or {}).get("vulners", {}).get("data") or {}
            if not isinstance(data, dict):
                continue
            software = " ".join(part for part in (port.get("product", ""), port.get("version", "")) if part)
            for cpe, entries in data.items():
                for entry in entries if isinstance(entries, list) else []:
                    if not isinstance(entry, dict) or not entry.get("id"):
                        continue
                    found.append(Vuln(
                        host=host.get("address", ""), port=port.get("port", 0),
                        protocol=port.get("protocol", "tcp"), service=port.get("service", ""),
                        software=software, cpe=cpe, id=entry["id"], cvss=_float(entry.get("cvss")),
                        kind=entry.get("type", ""), exploit=str(entry.get("is_exploit", "")).lower() == "true",
                    ))
    return sorted(found, key=lambda v: (-(v.cvss or 0), not v.exploit, v.host, v.port, v.id))


def open_ports(scan: dict) -> set[tuple[str, int]]:
    return {(host.get("address", ""), port.get("port", 0))
            for host in scan.get("hosts", []) for port in host.get("ports", []) if port.get("state") == "open"}


def previous_scan(output_dir: Path, hosts: set[str], exclude: Path | None = None) -> tuple[Path, dict] | None:
    """The most recent saved vulnerability scan that covered any of these hosts."""
    if not output_dir.is_dir():
        return None
    candidates = sorted(output_dir.glob("vulns-*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    for path in candidates:
        if exclude and path.resolve() == exclude.resolve():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if hosts & {host.get("address") for host in data.get("hosts", []) if isinstance(host, dict)}:
            return path, data
    return None


def compare(current: dict, previous: dict | None, previous_name: str | None = None) -> Changes:
    """New and fixed vulnerabilities, new and closed ports, only for hosts present in both scans."""
    if previous is None:
        return Changes(previous=None)
    hosts = {h.get("address") for h in current.get("hosts", [])} & {h.get("address") for h in previous.get("hosts", [])}
    now = {v.key: v for v in vulns_from_scan(current) if v.host in hosts}
    before = {v.key: v for v in vulns_from_scan(previous) if v.host in hosts}
    ports_now = {p for p in open_ports(current) if p[0] in hosts}
    ports_before = {p for p in open_ports(previous) if p[0] in hosts}
    return Changes(
        previous=previous_name,
        new_vulns=[now[k] for k in now if k not in before],
        fixed_vulns=[before[k] for k in before if k not in now],
        new_ports=sorted(ports_now - ports_before),
        closed_ports=sorted(ports_before - ports_now),
    )


def _float(value) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None
