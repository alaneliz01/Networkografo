"""Infer firewalls between this machine and a target.

A firewall is never seen directly; it shows up in how the target answers:
silence instead of a reset, "administratively prohibited" messages, replies
that arrive with a different TTL, ACK probes that are dropped, a traceroute
that stops early. Each signal adds evidence; the verdict says how strong it is.
"""

from __future__ import annotations

import ipaddress
from dataclasses import asdict, dataclass, field

from networkgrafo.core.i18n import tr
from networkgrafo.recon.trace import TraceResult

# Common services plus ports that are almost never open, so a host without a
# firewall should answer most of them with a reset (closed).
PROBE_PORTS = "21,22,23,25,53,80,110,135,139,143,443,445,993,1433,3306,3389,5432,5900,8080,8443,9999,31337,49151"

VERDICTS = ("none", "possible", "likely", "strong")
REJECT_REASONS = ("admin-prohibited", "host-prohibited", "net-prohibited", "port-unreach",
                  "host-unreach", "net-unreach")


@dataclass
class Signal:
    level: str          # none, possible, likely, strong
    text: str


@dataclass
class FirewallReport:
    target: str
    verdict: str
    location: str
    states: dict[str, int]
    signals: list[Signal] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def assess(target: str, connect_host: dict | None, ack_host: dict | None = None,
           route: TraceResult | None = None) -> FirewallReport:
    """Build the verdict from the connect probes, the ACK probes (optional) and the route (optional)."""
    signals: list[Signal] = []
    states = _count_states(connect_host)
    ports = (connect_host or {}).get("ports", [])
    answered = states.get("open", 0) + states.get("closed", 0)
    filtered = states.get("filtered", 0)
    location = ""

    if not connect_host or sum(states.values()) == 0:
        signals.append(Signal("possible", tr("No answer at all to the probes: the host is down or everything is "
                                             "dropped.", "Ninguna respuesta a las sondas: el equipo está apagado o "
                                             "se descarta todo.")))
    elif filtered and answered:
        signals.append(Signal("likely", tr("{f} ports are dropped silently while {a} answer: a firewall filters per "
                                           "port (only some services are allowed).", "{f} puertos se descartan en "
                                           "silencio y {a} responden: un firewall filtra por puerto (solo deja "
                                           "pasar algunos servicios).", f=filtered, a=answered)))
    elif filtered and not answered:
        signals.append(Signal("likely", tr("All {f} probed ports are dropped silently: a firewall in front of the "
                                           "host (or on it) blocks everything that is not allowed.", "Los {f} puertos "
                                           "probados se descartan en silencio: un firewall delante del equipo (o en "
                                           "él) bloquea todo lo que no está permitido.", f=filtered)))
    elif states.get("closed", 0):
        signals.append(Signal("none", tr("Closed ports answer with a reset (RST): no filtering on the probed ports.",
                                         "Los puertos cerrados responden con un reset (RST): no hay filtrado en los "
                                         "puertos probados.")))

    # Explicit rejections, and who sent them
    rejecters = {}
    for port in ports:
        if port.get("reason") in REJECT_REASONS:
            source = port.get("reason_ip") or target
            rejecters.setdefault(source, set()).add(port.get("reason"))
    for extra in (connect_host or {}).get("extraports", []):
        for reason in extra.get("reasons", {}):
            if any(reason.startswith(r) for r in REJECT_REASONS):
                rejecters.setdefault(target, set()).add(reason)
    for source, reasons in rejecters.items():
        kinds = ", ".join(sorted(reasons))
        if source != target:
            signals.append(Signal("strong", tr("{src} replies with ICMP '{kinds}' on behalf of {target}: that device "
                                               "is a firewall or filtering router.", "{src} responde con ICMP "
                                               "'{kinds}' en nombre de {target}: ese equipo es un firewall o un router "
                                               "que filtra.", src=source, kinds=kinds, target=target)))
            location = tr("at {src}", "en {src}", src=source)
        else:
            signals.append(Signal("strong", tr("The host rejects connections with ICMP '{kinds}': an explicit reject "
                                               "rule (firewall configured to reject, not drop).", "El equipo rechaza "
                                               "conexiones con ICMP '{kinds}': una regla de rechazo explícita "
                                               "(firewall configurado para rechazar, no descartar).", kinds=kinds)))

    # Replies with different TTLs come from different devices
    ttls = sorted({port["reason_ttl"] for port in ports
                   if port.get("reason_ttl") and port.get("state") in ("open", "closed")})
    if len(ttls) > 1:
        signals.append(Signal("likely", tr("Replies arrive with different TTLs ({ttls}): another device (firewall or "
                                           "IPS) answers for some ports.", "Las respuestas llegan con TTL distintos "
                                           "({ttls}): otro equipo (firewall o IPS) responde por algunos puertos.",
                                           ttls=", ".join(map(str, ttls)))))

    # ACK probes: dropped = stateful firewall, answered = no stateful filtering
    if ack_host:
        ack_states = _count_states(ack_host)
        if ack_states.get("filtered", 0) and ack_states.get("unfiltered", 0):
            signals.append(Signal("likely", tr("ACK probes: {d} dropped and {p} pass: a stateful firewall with "
                                               "per-port rules.", "Sondas ACK: {d} descartadas y {p} pasan: un firewall "
                                               "con estado y reglas por puerto.", d=ack_states["filtered"],
                                               p=ack_states["unfiltered"])))
        elif ack_states.get("filtered", 0):
            signals.append(Signal("strong", tr("Every ACK probe is dropped: a stateful firewall tracks connections and "
                                               "discards packets that do not belong to one.", "Todas las sondas ACK se "
                                               "descartan: un firewall con estado sigue las conexiones y tira los "
                                               "paquetes que no pertenecen a una.")))
        elif ack_states.get("unfiltered", 0):
            signals.append(Signal("none", tr("ACK probes pass (unfiltered): no stateful firewall on these ports.",
                                             "Las sondas ACK pasan (sin filtrar): no hay firewall con estado en estos "
                                             "puertos.")))

    # The route
    if route:
        answered_hops = [hop for hop in route.hops if hop.address]
        if not route.reached and answered_hops:
            last = answered_hops[-1]
            signals.append(Signal("possible", tr("The route stops after hop {ttl} ({ip}): probes are dropped between "
                                                 "{ip} and {target}.", "La ruta se corta después del salto {ttl} ({ip}): "
                                                 "las sondas se descartan entre {ip} y {target}.",
                                                 ttl=last.ttl, ip=last.address, target=target)))
            location = location or tr("between {ip} (hop {ttl}) and {target}", "entre {ip} (salto {ttl}) y {target}",
                                      ip=last.address, ttl=last.ttl, target=target)
        elif route.reached and len(route.hops) > 1 and filtered and not location:
            previous = [hop for hop in route.hops[:-1] if hop.address]
            if previous:
                location = tr("between {ip} (hop {ttl}) and {target}, or on the host",
                              "entre {ip} (salto {ttl}) y {target}, o en el propio equipo",
                              ip=previous[-1].address, ttl=previous[-1].ttl, target=target)

    # From a private network, your own outbound firewall filters the same way.
    from_private = route and route.hops and route.hops[0].kind in ("private", "cgnat")
    if from_private and _is_public(target) and any(signal.level != "none" for signal in signals):
        signals.append(Signal("possible", tr("The target is on the internet and you are inside a private network: "
                                             "your own network's outbound firewall can cause the same filtering. Test "
                                             "from another network to tell them apart.", "El objetivo está en internet "
                                             "y tú estás en una red privada: el firewall de salida de tu propia red "
                                             "puede causar el mismo filtrado. Prueba desde otra red para distinguirlos.")))

    verdict = max((signal.level for signal in signals), key=VERDICTS.index, default="none")
    if verdict != "none" and not location:
        location = tr("on the host or right in front of it", "en el equipo o justo delante de él")
    return FirewallReport(target, verdict, location, states, signals)


def _is_public(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_global
    except ValueError:
        return False


def _count_states(host: dict | None) -> dict[str, int]:
    states: dict[str, int] = {}
    if not host:
        return states
    for port in host.get("ports", []):
        states[port.get("state", "")] = states.get(port.get("state", ""), 0) + 1
    for extra in host.get("extraports", []):
        states[extra.get("state", "")] = states.get(extra.get("state", ""), 0) + extra.get("count", 0)
    return states
