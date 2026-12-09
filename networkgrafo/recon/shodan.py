"""Is this IP exposed on the internet? Ask Shodan.

- Free, no key: Shodan InternetDB (ports, hostnames, tags, known CVEs).
- With SHODAN_API_KEY: the full Shodan host API (also organization, OS and service banners).

Only public IPs are looked up; private addresses do not exist on the internet.
This is passive: Shodan already scanned the IP, nothing is sent to the target.
"""

from __future__ import annotations

import ipaddress
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from networkgrafo.core.i18n import tr

INTERNETDB_URL = "https://internetdb.shodan.io/{ip}"
SHODAN_HOST_URL = "https://api.shodan.io/shodan/host/{ip}?{query}"
USER_AGENT = "networkgrafo"


class ShodanError(Exception):
    """Shodan is unreachable, the key is wrong, or the IP cannot be looked up."""


@dataclass
class Service:
    port: int
    transport: str = "tcp"
    product: str = ""
    version: str = ""


@dataclass
class Exposure:
    ip: str
    source: str                 # internetdb or shodan
    found: bool
    ports: list[int] = field(default_factory=list)
    hostnames: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    vulns: list[str] = field(default_factory=list)
    cpes: list[str] = field(default_factory=list)
    org: str = ""
    os: str = ""
    last_update: str = ""
    services: list[Service] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)

    def as_scan_host(self) -> dict:
        """The exposure in the shape of a scanned host, so the built-in rules can grade it."""
        by_port = {service.port: service for service in self.services}
        return {
            "address": self.ip,
            "ports": [
                {"port": port, "protocol": by_port[port].transport if port in by_port else "tcp", "state": "open",
                 "service": "", "product": by_port[port].product if port in by_port else "",
                 "version": by_port[port].version if port in by_port else ""}
                for port in self.ports
            ],
        }


def is_public(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_global
    except ValueError:
        return False


def api_key() -> str | None:
    return os.environ.get("SHODAN_API_KEY") or None


def lookup(ip: str, key: str | None = None, timeout: float = 15) -> Exposure:
    if not is_public(ip):
        raise ShodanError(tr("{ip} is not a public IP: Shodan only knows internet-facing addresses.",
                              "{ip} no es una IP pública: Shodan solo conoce direcciones de internet.", ip=ip))
    key = key or api_key()
    return _lookup_api(ip, key, timeout) if key else _lookup_internetdb(ip, timeout)


def _get(url: str, timeout: float) -> dict | None:
    """JSON from a URL, or None on 404 (Shodan has nothing for that IP)."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        if error.code == 401:
            raise ShodanError("Shodan rejected the API key (SHODAN_API_KEY).") from error
        if error.code == 429:
            raise ShodanError(tr("Shodan rate limit reached: wait a moment and try again.",
                                  "Shodan alcanzó su límite: espera un momento y vuelve a intentar.")) from error
        raise ShodanError(f"Shodan answered HTTP {error.code}.") from error
    except (urllib.error.URLError, TimeoutError) as error:
        raise ShodanError(tr("Could not reach Shodan. Check your internet connection or proxy.",
                              "No se pudo conectar con Shodan. Revisa tu internet o tu proxy.")) from error
    except ValueError as error:
        raise ShodanError("Shodan returned something that is not JSON.") from error


def _lookup_internetdb(ip: str, timeout: float) -> Exposure:
    data = _get(INTERNETDB_URL.format(ip=ip), timeout)
    if not data or "detail" in data:
        return Exposure(ip, "internetdb", found=False)
    return Exposure(
        ip, "internetdb", found=True,
        ports=sorted(data.get("ports", [])), hostnames=data.get("hostnames", []),
        tags=data.get("tags", []), vulns=sorted(data.get("vulns", [])), cpes=data.get("cpes", []),
    )


def _lookup_api(ip: str, key: str, timeout: float) -> Exposure:
    query = urllib.parse.urlencode({"key": key, "minify": "false"})
    data = _get(SHODAN_HOST_URL.format(ip=ip, query=query), timeout)
    if not data:
        return Exposure(ip, "shodan", found=False)
    vulns = data.get("vulns", [])
    services = [
        Service(item.get("port", 0), item.get("transport", "tcp"), item.get("product", ""), item.get("version", ""))
        for item in data.get("data", [])
    ]
    return Exposure(
        ip, "shodan", found=True,
        ports=sorted(data.get("ports", [])), hostnames=data.get("hostnames", []), tags=data.get("tags", []),
        vulns=sorted(vulns.keys() if isinstance(vulns, dict) else vulns), cpes=[],
        org=data.get("org") or "", os=data.get("os") or "", last_update=data.get("last_update") or "",
        services=services,
    )


def public_ips_from_results(output_dir: Path) -> list[str]:
    """Public IPs found in saved results: your public IP and every scanned or mapped host."""
    found: list[str] = []

    def add(address: str | None) -> None:
        if address and is_public(address) and address not in found:
            found.append(address)

    if not output_dir.is_dir():
        return found
    for path in sorted(output_dir.glob("*.json"), key=lambda p: p.stat().st_mtime):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        add(data.get("public_ip"))
        for host in data.get("hosts", []) if isinstance(data.get("hosts"), list) else []:
            if isinstance(host, dict) and host.get("state", "up") == "up":
                add(host.get("address"))
    return found
