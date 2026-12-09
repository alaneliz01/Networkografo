"""Routes and hops: how traffic travels from this machine to a target.

Uses Nmap's traceroute when it can (needs packet capture) and falls back to the
system's tracert / traceroute, so it always gives an answer.
"""

from __future__ import annotations

import ipaddress
import platform
import re
import shutil
import subprocess
from dataclasses import asdict, dataclass, field

from networkgrafo.core.nmap import NmapError, traceroute
from networkgrafo.core.i18n import tr

CGNAT = ipaddress.ip_network("100.64.0.0/10")
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
RTT = re.compile(r"(<?\s*\d+(?:\.\d+)?)\s*ms", re.IGNORECASE)


@dataclass
class TraceHop:
    ttl: int
    address: str | None          # None when the hop did not answer (*)
    rtt_ms: float | None = None
    kind: str = ""               # private, cgnat, public or silent

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class TraceResult:
    target: str
    method: str                  # nmap or system
    hops: list[TraceHop]
    reached: bool
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def trace(target: str, max_hops: int = 20) -> TraceResult:
    hops, method = [], "nmap"
    try:
        result = traceroute(target)
        for host in result.hosts:
            hops = [TraceHop(hop.ttl, hop.address or None, hop.rtt_ms) for hop in host.hops]
    except NmapError:
        hops = []
    if not hops:
        method = "system"
        hops = system_trace(target, max_hops)
    return build_result(target, method, hops)


def system_trace(target: str, max_hops: int = 20) -> list[TraceHop]:
    if platform.system() == "Windows":
        command = ["tracert", "-d", "-h", str(max_hops), "-w", "1000", target]
    elif shutil.which("traceroute"):
        command = ["traceroute", "-n", "-m", str(max_hops), "-w", "1", target]
    elif shutil.which("tracepath"):
        command = ["tracepath", "-n", "-m", str(max_hops), target]
    else:
        return []
    try:
        process = subprocess.run(
            command, capture_output=True, text=True, errors="replace", timeout=max_hops * 10
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    return parse_trace_output(process.stdout)


def parse_trace_output(text: str) -> list[TraceHop]:
    """Read tracert / traceroute / tracepath output in any language: hop number, IP, time."""
    hops: dict[int, TraceHop] = {}
    for line in text.splitlines():
        match = re.match(r"^\s*(\d+)[:?]?\s+(.*)$", line)
        if not match:
            continue
        ttl, rest = int(match.group(1)), match.group(2)
        ips = IPV4.findall(rest)
        times = RTT.findall(rest)
        rtt = float(times[0].replace("<", "").strip()) if times else None
        if ttl in hops and hops[ttl].address:
            continue  # tracepath repeats hops; keep the first answer
        hops[ttl] = TraceHop(ttl, ips[-1] if ips else None, rtt)
    return [hops[ttl] for ttl in sorted(hops)]


def build_result(target: str, method: str, hops: list[TraceHop]) -> TraceResult:
    for hop in hops:
        hop.kind = classify(hop.address)
    answered = [hop for hop in hops if hop.address]
    reached = bool(answered) and answered[-1].address == target
    return TraceResult(target, method, hops, reached, path_notes(target, hops, reached))


def classify(address: str | None) -> str:
    if not address:
        return "silent"
    ip = ipaddress.ip_address(address)
    if ip in CGNAT:
        return "cgnat"
    return "private" if ip.is_private else "public"


def path_notes(target: str, hops: list[TraceHop], reached: bool) -> list[str]:
    notes: list[str] = []
    if not hops:
        return [tr("No route information: the trace returned no hops.",
                   "Sin información de ruta: el trazado no devolvió saltos.")]

    # Private hops before the first public one = gateways with NAT in a row.
    leading_private = []
    for hop in hops:
        if hop.kind == "public":
            break
        if hop.kind in ("private", "cgnat"):
            leading_private.append(hop)
    target_is_public = classify(target) == "public"
    if target_is_public and len(leading_private) >= 2:
        chain = " -> ".join(hop.address for hop in leading_private)
        notes.append(tr("{n} private gateways before the internet ({chain}): probable double NAT or an internal "
                        "router layer.", "{n} gateways privados antes de internet ({chain}): probable doble NAT o una "
                        "capa interna de routers.", n=len(leading_private), chain=chain))
    if any(hop.kind == "cgnat" for hop in hops):
        notes.append(tr("A hop in 100.64.0.0/10: the provider uses carrier-grade NAT (CGNAT).",
                        "Un salto en 100.64.0.0/10: tu proveedor usa CGNAT."))

    silent = [hop.ttl for hop in hops if hop.kind == "silent"]
    if silent and reached:
        notes.append(tr("Hops {hops} do not answer: routers that filter ICMP time-exceeded messages. Common and not a "
                        "problem by itself.", "Los saltos {hops} no responden: routers que filtran los mensajes ICMP "
                        "de tiempo excedido. Es común y no es un problema por sí solo.",
                        hops=", ".join(map(str, silent))))
    if not reached:
        answered = [hop for hop in hops if hop.address]
        if answered:
            last = answered[-1]
            notes.append(tr("The trace stops after hop {ttl} ({ip}): something between {ip} and {target} drops the "
                            "probes. Probable firewall.", "El trazado se corta después del salto {ttl} ({ip}): algo "
                            "entre {ip} y {target} descarta las sondas. Probable firewall.",
                            ttl=last.ttl, ip=last.address, target=target))
        else:
            notes.append(tr("No hop answered: probes are filtered right from this network.",
                            "Ningún salto respondió: las sondas se filtran desde esta misma red."))
    elif len(hops) == 1:
        notes.append(tr("The target is one hop away: it is on the same network segment.",
                        "El objetivo está a un salto: está en el mismo segmento de red."))
    return notes
