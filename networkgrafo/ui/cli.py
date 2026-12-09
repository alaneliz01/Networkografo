"""Command line: nwg context | discover | ports | vulns | trace | firewall | map | shodan | visibility | ...

Running `nwg` alone asks CLI (interactive menu, see menu.py) or GUI (gui.py).
Every message is printed in the user's language through tr(english, spanish).
"""

from __future__ import annotations

import ipaddress
import json
import os
import platform
import subprocess
import sys
from enum import Enum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel
from rich.table import Table

from networkgrafo import __version__
from networkgrafo.analysis.ai import AIError, analyze, claude_configured, ollama_models, resolve_provider
from networkgrafo.analysis.rules import RULES, Finding, analyze_scan, findings_markdown
from networkgrafo.core import settings
from networkgrafo.core.i18n import set_lang, severity, tr
from networkgrafo.core.nmap import (NmapError, ScanResult, ack_probe, discover_hosts, find_nmap, inventory_scan,
                                     probe_filtering, scan_ports, vuln_scan)
from networkgrafo.core.output import AUDIT_LOG, clean_history, history, log_action, write_json, write_text
from networkgrafo.core.scope import ScopeError, check_target, load_scope, local_network, open_target
from networkgrafo.recon.context import NetworkContext, gather_context
from networkgrafo.recon.firewall import PROBE_PORTS, assess
from networkgrafo.recon.geo import (GeoError, GeoMap, Place, device_location, distance_km, geocode,
                                    impossible_distance, latest_route, locate, place_from_saved, resolve)
from networkgrafo.recon.geo import render_html as render_geo
from networkgrafo.recon.shodan import ShodanError, api_key, is_public, lookup, public_ips_from_results
from networkgrafo.recon.trace import trace
from networkgrafo.recon.visibility import assess as assess_visibility
from networkgrafo.recon.visibility import gather as gather_visibility
from networkgrafo.recon.vulns import compare, previous_scan, vulns_from_scan
from networkgrafo.reports.topology import NetworkView, build_topology, render_html, render_mermaid, render_tree
from networkgrafo.ui.banner import print_banner

app = typer.Typer(
    help="Networkgrafo: map the network you are standing on. Only for networks you own or are authorized to test.",
    add_completion=False,
    invoke_without_command=True,
)
console = Console()

SEVERITY_STYLE = {"critical": "bold white on red", "high": "bold red", "medium": "yellow", "low": "cyan", "info": "dim"}
VERDICT_STYLE = {"none": "bold green", "possible": "bold yellow", "likely": "bold dark_orange", "strong": "bold red"}
# The GUI shows the output with Consolas, which has no ✔ ✖ or emoji: they fall back to a wider font and push the
# table columns out of line. For the GUI (NWG_SUMMARY=1) every mark is plain text of a fixed width.
PLAIN = os.environ.get("NWG_SUMMARY") == "1"
SIGNAL_ICON = ({"none": "[green]OK[/]", "possible": "[yellow]? [/]", "likely": "[dark_orange]! [/]", "strong": "[red]!![/]"}
               if PLAIN else
               {"none": "[green]✔[/]", "possible": "[yellow]?[/]", "likely": "[dark_orange]![/]", "strong": "[red]‼[/]"})
LEVEL_STYLE = {"ninja": "bold bright_green", "discreet": "bold green", "visible": "bold yellow", "exposed": "bold red"}
CHECK_ICON = ({"good": "[green]OK[/]", "warn": "[yellow]! [/]", "bad": "[red]X [/]", "info": "[cyan]i [/]"}
              if PLAIN else
              {"good": "[green]✔[/]", "warn": "[yellow]![/]", "bad": "[red]✖[/]", "info": "[cyan]i[/]"})


def icon(emoji: str) -> str:
    """An emoji for titles in the terminal; nothing in the GUI, where it would break the alignment."""
    return "" if PLAIN else emoji + " "
INTERNET_PROBE = "1.1.1.1"
DEFAULT_SCOPE = Path("scope.toml")
DEFAULT_OUTPUT = Path("nwg-output")
STATE = {"scope_enforced": True}
# What the GUI reads when a command finishes (only printed when NWG_SUMMARY=1).
SUMMARY: dict = {}


def verdict_text(verdict: str) -> str:
    return {"none": tr("No firewall detected", "No se detectó firewall"),
            "possible": tr("Possible firewall", "Posible firewall"),
            "likely": tr("Firewall likely", "Firewall probable"),
            "strong": tr("Firewall confirmed", "Firewall confirmado")}[verdict]


def level_text(level: str) -> str:
    return {"ninja": tr("Ninja: very hard to see", "Ninja: muy difícil de ver"), "discreet": tr("Discreet", "Discreto"),
            "visible": tr("Visible", "Visible"), "exposed": tr("Very exposed", "Muy expuesto")}[level]


class AIChoice(str, Enum):
    off = "off"
    auto = "auto"
    ollama = "ollama"
    claude = "claude"


class Language(str, Enum):
    es = "es"
    en = "en"


class Switch(str, Enum):
    on = "on"
    off = "off"


ScopeOption = Annotated[
    Path, typer.Option("--scope", "-s", help="TOML file with the authorized networks (default: scope.toml).")
]
OutputOption = Annotated[Path, typer.Option("--output", "-o", help="Folder for results and the audit log.")]
AIOption = Annotated[
    AIChoice,
    typer.Option("--ai", help="AI analysis on top of the rules: off, auto (Ollama if running, free), "
                              "ollama (local, free) or claude (Anthropic API, paid, anonymized)."),
]
ModelOption = Annotated[str | None, typer.Option("--model", help="Model for the AI provider (default: automatic).")]
YesOption = Annotated[bool, typer.Option("--yes", "-y", help="Do not ask before sending anonymized data to Claude.")]
LangOption = Annotated[
    Language | None, typer.Option("--lang", help="Language of the output and the AI: es or en (default: your setting).")
]
NoPublicIP = Annotated[bool, typer.Option("--no-public-ip", help="Do not ask an external service for the public IP.")]
OptionalTarget = Annotated[
    str | None,
    typer.Argument(help="Network (CIDR), IP or hostname. Default: every network allowed in the scope file."),
]


def _version(value: bool) -> None:
    if value:
        console.print(f"nwg {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    ctx: typer.Context,
    version: Annotated[
        bool, typer.Option("--version", callback=_version, is_eager=True, help="Show the version.")
    ] = False,
    no_banner: Annotated[bool, typer.Option("--no-banner", help="Do not show the start-up banner.")] = False,
    no_scope: Annotated[
        bool, typer.Option("--no-scope", help="Skip the scope check this time (any target; it is logged).")
    ] = False,
) -> None:
    set_lang(None)
    SUMMARY.clear()
    ctx.call_on_close(_emit_summary)
    STATE["scope_enforced"] = settings.scope_enforced() and not no_scope
    if not no_banner:
        print_banner(console)
    quiet = (None, "settings", "doctor", "gui", "clean", "visibility", "context", "shodan")
    if not STATE["scope_enforced"] and ctx.invoked_subcommand not in quiet:
        console.print(tr("[bold yellow]⚠ Scope check is OFF:[/] [yellow]any target is accepted. Use it only on "
                         "networks you own or are authorized to test.[/]",
                         "[bold yellow]⚠ El alcance está DESACTIVADO:[/] [yellow]se acepta cualquier objetivo. Úsalo "
                         "solo en redes tuyas o con autorización.[/]"))
    if ctx.invoked_subcommand is None:
        if not sys.stdin.isatty():
            console.print(ctx.get_help())
            raise typer.Exit()
        from rich.prompt import Prompt
        console.print(tr("[bold bright_green][1][/] CLI  [dim]menu in this terminal[/]    "
                         "[bold bright_green][2][/] GUI  [dim]a window with the same tools[/]",
                         "[bold bright_green][1][/] CLI  [dim]menú en esta terminal[/]    "
                         "[bold bright_green][2][/] GUI  [dim]una ventana con las mismas herramientas[/]"))
        mode = Prompt.ask(f"[bold bright_green]{tr('Mode', 'Modo')}[/]", choices=["1", "2"], default="1")
        if mode == "2":
            gui()
        else:
            from networkgrafo.ui.menu import run_menu
            run_menu()
        raise typer.Exit()


# --- Commands -----------------------------------------------------------------


@app.command()
def context(no_public_ip: NoPublicIP = False, output: OutputOption = DEFAULT_OUTPUT) -> None:
    """Where am I? Local IP, gateway, DNS, public IP and NAT."""
    _context(no_public_ip, output)
    _next("nwg map", tr("draw the whole network you are allowed to scan", "dibuja toda la red que puedes escanear"),
          "nwg trace --internet", tr("see the path from here to the internet", "ve el camino de aquí a internet"))


@app.command()
def discover(
    target: Annotated[str, typer.Argument(help="Network (CIDR), IP or hostname, e.g. 192.168.56.0/24.")],
    scope: ScopeOption = DEFAULT_SCOPE,
    output: OutputOption = DEFAULT_OUTPUT,
) -> None:
    """Find live hosts without scanning ports (ARP on the local network, ping elsewhere)."""
    checked, exclude = _check_scope(scope, target)
    log_action(output, "discover", target=checked, scope_check=_scope_mode(), excluded=exclude, scope=str(scope))
    with console.status(tr("Discovering hosts in {t}...", "Buscando equipos en {t}...", t=checked)):
        result = _run_nmap(lambda: discover_hosts(checked, exclude=exclude))

    live = [host for host in result.hosts if host.state == "up"]
    SUMMARY.update(hosts=len(live))
    table = _table(tr("Live hosts in {t} ({n})", "Equipos vivos en {t} ({n})", t=checked, n=len(live)))
    for column in ("IP", "MAC", tr("Vendor", "Fabricante"), tr("Hostname", "Nombre")):
        table.add_column(column)
    for host in live:
        table.add_row(host.address, host.mac or "-", host.vendor or "-", ", ".join(host.hostnames) or "-")
    console.print(table)
    if live and not any(host.mac for host in live):
        console.print(tr("[dim]No MAC addresses: they only show on the local network and when Nmap runs with admin "
                         "rights.[/]", "[dim]Sin direcciones MAC: solo aparecen en la red local y cuando Nmap corre "
                         "como administrador.[/]"))
    _save(output, "discover", result)
    example = live[0].address if live else "<ip>"
    _next(f"nwg ports {example} --ai auto", tr("services and findings of one host", "servicios y hallazgos de un equipo"),
          f"nwg map {checked}", tr("see what each device is (firewall, switch, server...)",
                                   "ve qué es cada equipo (firewall, switch, servidor...)"))


@app.command()
def ports(
    target: Annotated[str, typer.Argument(help="IP, hostname or network (CIDR).")],
    scope: ScopeOption = DEFAULT_SCOPE,
    all_ports: Annotated[bool, typer.Option("--all-ports", help="Scan all 65535 ports (slow).")] = False,
    ai: AIOption = AIChoice.off,
    model: ModelOption = None,
    lang: LangOption = None,
    yes: YesOption = False,
    output: OutputOption = DEFAULT_OUTPUT,
) -> None:
    """Open ports and service versions, checked against the built-in rules, with optional AI analysis."""
    _use_lang(lang)
    checked, exclude = _check_scope(scope, target)
    log_action(output, "ports", target=checked, scope_check=_scope_mode(), excluded=exclude, scope=str(scope),
               all_ports=all_ports)
    with console.status(tr("Scanning ports on {t}...", "Escaneando puertos de {t}...", t=checked)):
        result = _run_nmap(lambda: scan_ports(checked, all_ports=all_ports, exclude=exclude))

    for host in result.hosts:
        table = _table(f"{host.address} {' '.join(host.hostnames)}".strip())
        for column in (tr("Port", "Puerto"), tr("State", "Estado"), tr("Service", "Servicio"), tr("Version", "Versión")):
            table.add_column(column)
        for port in host.ports:
            version = " ".join(part for part in (port.product, port.version) if part)
            table.add_row(f"{port.port}/{port.protocol}", _state(port.state), port.service or "-", version or "-")
        console.print(table if host.ports else tr("[dim]{ip}: no open ports found.[/]",
                                                  "[dim]{ip}: no se encontraron puertos abiertos.[/]", ip=host.address))
    path = _save(output, "ports", result)
    _analyze_and_report(result.to_dict(), ai, model, _lang(lang), yes, output)
    host_hint = checked.split("/")[0]
    _next(f"nwg vulns {host_hint}", tr("known vulnerabilities of these versions", "vulnerabilidades conocidas de estas "
                                                                                  "versiones"),
          f"nwg analyze {path} --ai auto", tr("analyze this scan again with AI, without scanning",
                                              "analiza este escaneo otra vez con IA, sin escanear"))


@app.command("trace")
def trace_command(
    target: Annotated[str | None, typer.Argument(help="IP or hostname inside the scope.")] = None,
    scope: ScopeOption = DEFAULT_SCOPE,
    internet: Annotated[bool, typer.Option("--internet", help=f"Trace to the internet ({INTERNET_PROBE}) instead.")] = False,
    output: OutputOption = DEFAULT_OUTPUT,
) -> None:
    """Route and hops to a host (or to the internet): gateways, NAT layers and where traffic stops."""
    if internet:
        ip = INTERNET_PROBE
    elif target:
        ip = _single_host(scope, target, "trace")
    else:
        _fail(tr("Give a host inside your scope (nwg trace 192.168.56.101) or use --internet.",
                 "Indica un equipo dentro de tu alcance (nwg trace 192.168.56.101) o usa --internet."))
    log_action(output, "trace", target=ip, scope_check=_scope_mode(), scope=None if internet else str(scope))
    with console.status(tr("Tracing the route to {ip}...", "Trazando la ruta hacia {ip}...", ip=ip)):
        result = trace(ip)
    SUMMARY.update(hops=len(result.hops), reached=result.reached)

    reached = tr("reached", "alcanzado") if result.reached else tr("not reached", "no alcanzado")
    table = _table(tr("Route to {ip} · {r} · via {m}", "Ruta hacia {ip} · {r} · con {m}", ip=ip, r=reached,
                      m=result.method))
    for column in (tr("Hop", "Salto"), "IP", tr("Type", "Tipo"), tr("Time", "Tiempo")):
        table.add_column(column)
    kind_style = {"private": "green", "cgnat": "yellow", "public": "cyan", "silent": "dim"}
    kind_text = {"private": tr("private", "privada"), "cgnat": "cgnat", "public": tr("public", "pública"),
                 "silent": tr("no answer", "sin respuesta")}
    for hop in result.hops:
        table.add_row(str(hop.ttl), hop.address or "*", f"[{kind_style[hop.kind]}]{kind_text[hop.kind]}[/]",
                      f"{hop.rtt_ms:g} ms" if hop.rtt_ms is not None else "-")
    console.print(table)
    for note in result.notes:
        console.print(f"[yellow]•[/] {note}")
    path = write_json(output, "trace", result.to_dict())
    log_action(output, "trace-done", target=ip, hops=len(result.hops), reached=result.reached, result=str(path))
    console.print(tr("\n[dim]Saved to {p}[/]", "\n[dim]Guardado en {p}[/]", p=path))
    if not internet:
        _next(f"nwg firewall {ip}", tr("check what filters the traffic to this host",
                                       "revisa qué filtra el tráfico hacia este equipo"))


@app.command("firewall")
def firewall_command(
    target: Annotated[str, typer.Argument(help="One IP or hostname inside the scope.")],
    scope: ScopeOption = DEFAULT_SCOPE,
    probe_ports: Annotated[str, typer.Option("--ports", help="Ports to probe (comma separated).")] = PROBE_PORTS,
    output: OutputOption = DEFAULT_OUTPUT,
) -> None:
    """Is there a firewall in front of this host? Verdict, evidence and where it probably is."""
    ip = _single_host(scope, target, "firewall")
    log_action(output, "firewall", target=ip, scope_check=_scope_mode(), ports=probe_ports, scope=str(scope))
    with console.status(tr("Tracing the route to {ip}...", "Trazando la ruta hacia {ip}...", ip=ip)):
        route = trace(ip)
    with console.status(tr("Probing {ip} ({n} ports)...", "Probando {ip} ({n} puertos)...", ip=ip,
                           n=len(probe_ports.split(",")))):
        connect = _run_nmap(lambda: probe_filtering(ip, probe_ports))
    ack_host = None
    with console.status(tr("Sending ACK probes...", "Enviando sondas ACK...")):
        try:
            ack = ack_probe(ip, probe_ports)
            ack_host = ack.to_dict()["hosts"][0] if ack.hosts else None
        except NmapError:
            console.print(tr("[dim]ACK probes skipped: Nmap has no packet capture here (Npcap/root).[/]",
                             "[dim]Sondas ACK omitidas: Nmap no tiene captura de paquetes aquí (Npcap/root).[/]"))
    connect_host = connect.to_dict()["hosts"][0] if connect.hosts else None
    report = assess(ip, connect_host, ack_host, route)
    SUMMARY.update(firewall=report.verdict)

    style = VERDICT_STYLE[report.verdict]
    body = [f"[{style}]{verdict_text(report.verdict)}[/]"]
    if report.location:
        body.append(tr("[bold]Where:[/] {w}", "[bold]Dónde:[/] {w}", w=report.location))
    states = ", ".join(f"{count} {_state(state)}" for state, count in report.states.items())
    body.append(tr("[bold]Probed ports:[/] {s}", "[bold]Puertos probados:[/] {s}",
                   s=states or tr("no answer", "sin respuesta")))
    body.append("")
    body += [f"{SIGNAL_ICON[signal.level]} {signal.text}" for signal in report.signals]
    console.print(Panel("\n".join(body), title=icon("🧱") + tr("Firewall check · {ip}", "Revisión de firewall · {ip}", ip=ip),
                        border_style=style.split()[-1]))

    path = write_json(output, "firewall", {**report.to_dict(), "route": route.to_dict()})
    log_action(output, "firewall-done", target=ip, verdict=report.verdict, result=str(path))
    console.print(tr("[dim]Saved to {p}[/]", "[dim]Guardado en {p}[/]", p=path))
    _next(f"nwg ports {ip} --ai auto", tr("see which services get through", "ve qué servicios sí pasan"))


@app.command("map")
def map_command(
    target: OptionalTarget = None,
    scope: ScopeOption = DEFAULT_SCOPE,
    quick: Annotated[bool, typer.Option("--quick", help="Only find hosts (no ports, OS or roles). Faster.")] = False,
    no_public_ip: NoPublicIP = False,
    output: OutputOption = DEFAULT_OUTPUT,
) -> None:
    """Full network map: segments, routes and every device with its role, IP, vendor, OS and services."""
    targets, exclude = _targets(scope, target)
    console.rule(f"[bold bright_green]{tr('Where am I', 'Dónde estoy')}")
    ctx = _context(no_public_ip, output)
    log_action(output, "map", targets=targets, scope_check=_scope_mode(), excluded=exclude, scope=str(scope),
               quick=quick)

    views = []
    for network in targets:
        console.rule(f"[bold bright_green]{network}")
        if quick:
            with console.status(tr("Finding hosts in {n}...", "Buscando equipos en {n}...", n=network)):
                result = _run_nmap(lambda: discover_hosts(network, exclude=exclude))
        else:
            with console.status(tr("Identifying devices in {n} (ports, versions, OS)... this can take a few minutes",
                                   "Identificando equipos en {n} (puertos, versiones, sistema)... puede tardar unos "
                                   "minutos", n=network)):
                result = _run_nmap(lambda: inventory_scan(network, exclude=exclude))
        _save(output, "map-scan", result)
        hosts = [host for host in result.to_dict()["hosts"] if host.get("state") == "up"]
        console.print(tr("{n} live hosts.", "{n} equipos vivos.", n=len(hosts)))
        route = None
        if ctx.local_ip and not _in_network(ctx.local_ip, network) and not _is_loopback(network):
            probe = next((h["address"] for h in hosts if h["address"] != ctx.gateway), None)
            if probe:
                with console.status(tr("Tracing the route to {n} (via {p})...", "Trazando la ruta hacia {n} (por "
                                                                                "{p})...", n=network, p=probe)):
                    route = trace(probe)
        views.append(NetworkView(network, hosts, route))

    topo = build_topology(ctx, views)
    SUMMARY.update(map_hosts=sum(len(view.hosts) for view in views))
    console.rule(f"[bold bright_green]{tr('Network map', 'Mapa de la red')}")
    console.print(render_tree(topo))
    console.print(tr("[dim]Each subnet is shown as a segment (usually one VLAN). Roles are inferred from vendor, OS "
                     "and services.[/]", "[dim]Cada subred se muestra como un segmento (casi siempre una VLAN). Los "
                     "roles se deducen del fabricante, el sistema y los servicios.[/]"))
    json_path = write_json(output, "map", {**topo.to_dict(), "targets": targets})
    mmd_path = write_text(output, "map", render_mermaid(topo), suffix=".mmd")
    html_path = write_text(output, "map", render_html(topo, tr("Networkgrafo map", "Mapa de Networkgrafo")),
                           suffix=".html")
    log_action(output, "map-done", networks=targets, nodes=len(topo.nodes), result=str(html_path))
    console.print(tr("\n[bold green]Interactive map:[/] {p}", "\n[bold green]Mapa interactivo:[/] {p}",
                     p=html_path.resolve()))
    console.print(tr("[dim]Also saved: {j} · {m} (Mermaid)[/]", "[dim]También se guardó: {j} · {m} (Mermaid)[/]",
                     j=json_path, m=mmd_path))
    opener = f"start {html_path}" if platform.system() == "Windows" else f"xdg-open {html_path}"
    _next(opener, tr("open the interactive map", "abre el mapa interactivo"),
          "nwg firewall <ip>", tr("check a firewall or router you found", "revisa un firewall o router que encontraste"),
          "nwg vulns <ip>", tr("known vulnerabilities of a server", "vulnerabilidades conocidas de un servidor"))


@app.command("visibility")
def visibility_command(
    offline: Annotated[bool, typer.Option("--offline", help="Do not ask the internet about your public IP.")] = False,
    output: OutputOption = DEFAULT_OUTPUT,
) -> None:
    """How visible am I? VPN, proxy, firewall, listening services, NAT, IPv6, device name and public IP exposure."""
    with console.status(tr("Checking how visible this machine is...", "Midiendo qué tan visible es este equipo...")):
        report = assess_visibility(gather_visibility(check_internet=not offline))
    facts = report.facts
    SUMMARY.update(visibility={"score": report.score, "level": report.level, "vpn": facts.vpn_interfaces,
                               "proxy": facts.proxies, "firewall": facts.firewall_enabled,
                               "dns": facts.dns_servers[:1]})
    style = LEVEL_STYLE[report.level]
    console.print(Panel(f"[{style}]{icon(report.icon)} {report.score}/100 · {level_text(report.level)}[/]",
                        title=icon("👁️") + tr("Visibility", "Visibilidad"), border_style=style.split()[-1]))
    table = _table(tr("What makes you visible", "Qué te hace visible"))
    for column in ("", tr("Check", "Revisión"), tr("Result", "Resultado"), tr("Tip", "Consejo")):
        table.add_column(column)
    for check in report.checks:
        table.add_row(CHECK_ICON[check.status], check.name, check.detail, check.tip or "-")
    console.print(table)
    path = write_json(output, "visibility", report.to_dict())
    log_action(output, "visibility", score=report.score, level=report.level, internet=not offline, result=str(path))
    console.print(tr("[dim]Higher = harder to see and reach. Saved to {p}[/]",
                     "[dim]Más alto = más difícil de ver y alcanzar. Guardado en {p}[/]", p=path))


@app.command("vulns")
def vulns_command(
    target: Annotated[str, typer.Argument(help="IP, hostname or network (CIDR).")],
    scope: ScopeOption = DEFAULT_SCOPE,
    min_cvss: Annotated[float, typer.Option("--min-cvss", help="Only vulnerabilities with this CVSS or more.")] = 4.0,
    ai: AIOption = AIChoice.off,
    model: ModelOption = None,
    lang: LangOption = None,
    yes: YesOption = False,
    output: OutputOption = DEFAULT_OUTPUT,
) -> None:
    """Known vulnerabilities (CVEs and public exploits) for each service version, and what changed since last time."""
    _use_lang(lang)
    checked, exclude = _check_scope(scope, target)
    log_action(output, "vulns", target=checked, excluded=exclude, min_cvss=min_cvss, scope_check=_scope_mode())
    with console.status(tr("Looking for known vulnerabilities on {t} (versions + vulners)...",
                           "Buscando vulnerabilidades conocidas en {t} (versiones + vulners)...", t=checked)):
        result = _run_nmap(lambda: vuln_scan(checked, min_cvss=min_cvss, exclude=exclude))
    scan = result.to_dict()
    path = _save(output, "vulns", result)
    found = vulns_from_scan(scan)
    exploits = sum(1 for vuln in found if vuln.exploit)
    SUMMARY.update(vulns={"count": len(found), "exploits": exploits})
    if not scan["hosts"]:
        console.print(tr("[yellow]{t} did not answer: it is off, or a firewall drops everything (check with: nwg "
                         "firewall <ip>).[/]", "[yellow]{t} no respondió: está apagado o un firewall lo bloquea todo "
                         "(revísalo con: nwg firewall <ip>).[/]", t=checked))

    if found:
        table = _table(tr("Known vulnerabilities ({n}) · CVSS {c}+", "Vulnerabilidades conocidas ({n}) · CVSS {c}+",
                          n=len(found), c=f"{min_cvss:g}"))
        for column in (tr("Severity", "Severidad"), "IP", tr("Port", "Puerto"), "Software", "ID", "CVSS", "Exploit"):
            table.add_column(column)
        for vuln in found[:30]:
            table.add_row(f"[{SEVERITY_STYLE[vuln.severity]}]{severity(vuln.severity)}[/]", vuln.host,
                          f"{vuln.port}/{vuln.protocol}", vuln.software or vuln.service or "-", vuln.id,
                          f"{vuln.cvss:g}" if vuln.cvss is not None else "-",
                          f"[bold red]{tr('yes', 'sí')}[/]" if vuln.exploit else "-")
        console.print(table)
        if len(found) > 30:
            console.print(tr("[dim]... and {n} more in {p}[/]", "[dim]... y {n} más en {p}[/]", n=len(found) - 30,
                             p=path))
        if exploits:
            console.print(tr("[bold red]{n} have a public exploit:[/] [red]patch those first.[/]",
                             "[bold red]{n} tienen un exploit público:[/] [red]parcha esas primero.[/]", n=exploits))
        console.print(tr("[dim]Matched by software version: confirm each one before reporting it.[/]",
                         "[dim]Relacionadas por versión de software: confirma cada una antes de reportarla.[/]"))
    elif not any("vulners" in (p.get("scripts") or {}) for h in scan["hosts"] for p in h.get("ports", [])):
        console.print(tr("[yellow]vulners returned nothing: it needs internet access, and services with a detected "
                         "version.[/]", "[yellow]vulners no devolvió nada: necesita internet y servicios con versión "
                         "detectada.[/]"))
    else:
        console.print(tr("[green]No known vulnerabilities with CVSS {c}+ for the detected versions.[/]",
                         "[green]No hay vulnerabilidades conocidas con CVSS {c}+ para las versiones detectadas.[/]",
                         c=f"{min_cvss:g}"))

    hosts = {host["address"] for host in scan["hosts"]}
    earlier = previous_scan(output, hosts, exclude=path)
    changes = compare(scan, earlier[1] if earlier else None, earlier[0].name if earlier else None)
    if earlier:
        lines = [tr("[bold]Since {f}:[/]", "[bold]Desde {f}:[/]", f=earlier[0].name)]
        for v in changes.new_vulns[:10]:
            score = f" ({v.cvss:g})" if v.cvss is not None else ""
            lines.append(tr("[red]+ {id}[/]{s} on {h} port {p}", "[red]+ {id}[/]{s} en {h} puerto {p}", id=v.id,
                            s=score, h=v.host, p=v.port))
        lines += [tr("[green]- {id}[/] fixed on {h} port {p}", "[green]- {id}[/] corregida en {h} puerto {p}",
                     id=v.id, h=v.host, p=v.port) for v in changes.fixed_vulns[:10]]
        lines += [tr("[yellow]+ port {p} on {h} is now open[/]", "[yellow]+ el puerto {p} de {h} ahora está "
                     "abierto[/]", h=h, p=p) for h, p in changes.new_ports]
        lines += [tr("[green]- port {p} on {h} is now closed[/]", "[green]- el puerto {p} de {h} ahora está "
                     "cerrado[/]", h=h, p=p) for h, p in changes.closed_ports]
        if not changes.anything:
            lines.append(tr("[green]No changes: same ports and same vulnerabilities.[/]",
                            "[green]Sin cambios: mismos puertos y mismas vulnerabilidades.[/]"))
        console.print(Panel("\n".join(lines), title=icon("🕰️") + tr("Compared with your history", "Comparado con tu historial"),
                            border_style="cyan"))
    write_json(output, "vulns-changes", changes.to_dict())
    log_action(output, "vulns-done", target=checked, vulns=len(found), exploits=exploits,
               new=len(changes.new_vulns), fixed=len(changes.fixed_vulns), result=str(path))

    _analyze_and_report(scan, ai, model, _lang(lang), yes, output)
    _next(f"nwg vulns {checked} --ai auto", tr("let the AI prioritize these vulnerabilities",
                                               "deja que la IA priorice estas vulnerabilidades"))


@app.command("shodan")
def shodan_command(
    ip: Annotated[str | None, typer.Argument(help="A public IP. Default: your public IP and the public IPs in your "
                                                  "results.")] = None,
    output: OutputOption = DEFAULT_OUTPUT,
) -> None:
    """Is it exposed on the internet? Look up public IPs in Shodan (free InternetDB, or the API with SHODAN_API_KEY)."""
    if ip:
        if not is_public(ip):
            _fail(tr("{ip} is not a public IP: Shodan only knows internet-facing addresses.",
                     "{ip} no es una IP pública: Shodan solo conoce direcciones de internet.", ip=ip))
        ips = [ip]
    else:
        ips = public_ips_from_results(output)
        if not ips:
            with console.status(tr("Finding your public IP...", "Buscando tu IP pública...")):
                public = gather_context(check_public_ip=True).public_ip
            ips = [public] if public else []
    if not ips:
        _fail(tr("No public IPs to look up. Give one (nwg shodan 8.8.8.8) or run 'nwg context' first.",
                 "No hay IPs públicas que consultar. Indica una (nwg shodan 8.8.8.8) o corre 'nwg context' primero."))

    source = tr("Shodan API", "API de Shodan") if api_key() else tr("Shodan InternetDB (free)",
                                                                    "Shodan InternetDB (gratis)")
    log_action(output, "shodan", ips=ips, source=source)
    exposures = []
    for address in ips:
        with console.status(tr("Asking {s} about {ip}...", "Preguntando a {s} por {ip}...", s=source, ip=address)):
            try:
                exposures.append(lookup(address))
            except ShodanError as error:
                console.print(f"[bold yellow]{address}:[/] {error}")

    table = _table(tr("Internet exposure · {s}", "Exposición en internet · {s}", s=source))
    for column in ("IP", tr("Open on the internet", "Abierto en internet"), tr("Hostnames", "Nombres"),
                   tr("Tags", "Etiquetas"), tr("Known CVEs", "CVEs conocidos")):
        table.add_column(column)
    for item in exposures:
        if not item.found:
            table.add_row(item.ip, f"[green]{tr('nothing indexed', 'nada indexado')}[/]", "-", "-", "-")
            continue
        if item.vulns:
            cves = f"[bold red]{len(item.vulns)}[/] " + ", ".join(item.vulns[:3]) + (" ..." if len(item.vulns) > 3 else "")
        else:
            cves = "[green]0[/]"
        table.add_row(item.ip, ", ".join(map(str, item.ports)) or "-", ", ".join(item.hostnames[:3]) or "-",
                      ", ".join(item.tags) or "-", cves)
    console.print(table)
    for item in exposures:
        if item.found and (item.org or item.os):
            console.print(f"[dim]{item.ip}: {item.org} {item.os}[/]".strip())
    total_cves = sum(len(e.vulns) for e in exposures)
    SUMMARY.update(cves=total_cves)
    if total_cves:
        console.print(tr("[dim]Shodan matches CVEs by software version: confirm each one before putting it in a "
                         "report.[/]", "[dim]Shodan relaciona CVEs por versión de software: confirma cada uno antes de "
                         "ponerlo en un reporte.[/]"))

    exposed = [item for item in exposures if item.found and item.ports]
    findings = analyze_scan({"hosts": [item.as_scan_host() for item in exposed]})
    if findings:
        console.print(tr("[bold]These services are reachable by anyone on the internet:[/]",
                         "[bold]Estos servicios los puede alcanzar cualquiera en internet:[/]"))
        _print_findings(findings)
    path = write_json(output, "shodan", {"source": source, "exposures": [e.to_dict() for e in exposures],
                                         "findings": [f.to_dict() for f in findings]})
    log_action(output, "shodan-done", ips=len(ips), exposed=len(exposed), cves=total_cves, result=str(path))
    console.print(tr("[dim]Saved to {p}[/]", "[dim]Guardado en {p}[/]", p=path))
    if exposed:
        _next(f"nwg firewall {exposed[0].ip}", tr("see what filters it from where you are",
                                                  "ve qué lo filtra desde donde estás"),
              f"nwg vulns {exposed[0].ip}", tr("check it yourself (must be in your scope)",
                                               "revísalo tú mismo (debe estar en tu alcance)"))


@app.command("geo")
def geo_command(
    targets: Annotated[list[str] | None, typer.Argument(help="Public IPs or hostnames. Default: the public IPs in "
                                                             "your results.")] = None,
    no_route: Annotated[bool, typer.Option("--no-route", help="Do not draw the route of your last 'nwg trace'.")]
    = False,
    output: OutputOption = DEFAULT_OUTPUT,
) -> None:
    """Where is it? Approximate location of you and of public IPs, on a world map (free, passive)."""
    wanted: list[tuple[str, str]] = []
    for item in targets or []:
        try:
            ip = str(ipaddress.ip_address(item))
        except ValueError:
            try:
                ip = resolve(item)
            except GeoError as error:
                console.print(f"[bold yellow]{item}:[/] {error}")
                continue
        wanted.append((ip, "" if ip == item else item))
    if not targets:
        wanted = [(ip, "") for ip in public_ips_from_results(output)]

    log_action(output, "geo", targets=[ip for ip, _ in wanted], route=not no_route)
    try:
        with console.status(tr("Finding where you are...", "Buscando dónde estás...")):
            me, exit_place = _where_am_i()
        places = []
        for ip, label in wanted:
            if me.found and ip == me.ip:
                continue
            with console.status(tr("Locating {ip}...", "Ubicando {ip}...", ip=ip)):
                place = locate(ip)
            place.label = label
            places.append(place)
        route, route_target = [], ""
        saved = None if no_route else latest_route(output)
        if saved:
            route_target, hops = saved
            for hop in hops:
                address = hop.get("address")
                if address and is_public(address) and address != me.ip:
                    with console.status(tr("Locating hop {n}...", "Ubicando salto {n}...", n=hop.get("ttl"))):
                        place = locate(address, role="hop")
                    place.label = tr("hop {n}", "salto {n}", n=hop.get("ttl"))
                    place.rtt_ms = hop.get("rtt_ms")
                    place.anycast = impossible_distance(me, place, place.rtt_ms) is not None
                    route.append(place)
    except GeoError as error:
        _fail(str(error))
    geo = GeoMap(me, places, route, route_target, exit_place)

    table = _table(tr("Where is it? (approximate)", "¿Dónde está? (aproximado)"))
    for column in (tr("Role", "Rol"), "IP", tr("Location", "Ubicación"), tr("Provider", "Proveedor"),
                   tr("Distance", "Distancia")):
        table.add_column(column)
    role_text = {"me": f"[bold green]{tr('You', 'Tú')}[/]",
                 "exit": f"[magenta]{tr('Internet exit', 'Salida a internet')}[/]",
                 "target": f"[cyan]{tr('Target', 'Objetivo')}[/]", "hop": f"[yellow]{tr('Hop', 'Salto')}[/]"}
    for place in [me] + ([exit_place] if exit_place else []) + places + route:
        ip_text = place.ip or "-"
        if place.label:
            ip_text += f"\n[dim]{place.label}[/]"
        where = (f"{'' if PLAIN else place.flag + ' '}{place.where}" if place.found
                 else f"[dim]{tr('private: same place as you', 'privada: mismo lugar que tú')}[/]")
        where += _confidence(place)
        km = distance_km(me, place) if place is not me else None
        table.add_row(role_text[place.role], ip_text, where, place.isp or place.org or "-",
                      f"{km:,.0f} km" if km is not None else "-")
    console.print(table)
    if route:
        console.print(tr("[dim]Route of your last trace to {t}: {n} public hops.[/]",
                         "[dim]Ruta de tu último trace hacia {t}: {n} saltos públicos.[/]", t=route_target,
                         n=len(route)))
    for hop in (p for p in route if p.anycast):
        console.print(tr("[yellow]![/] {ip} answered in {ms:g} ms but is registered {km:,.0f} km away: light cannot "
                         "travel that fast. It is anycast/CDN, the server that answered is close to you.",
                         "[yellow]![/] {ip} respondió en {ms:g} ms pero está registrada a {km:,.0f} km: la luz no "
                         "viaja tan rápido. Es anycast/CDN, el servidor que respondió está cerca de ti.",
                         ip=hop.ip, ms=hop.rtt_ms, km=distance_km(me, hop)))
    if exit_place:
        console.print(tr("[magenta]i[/] Your public IP ({ip}) is registered in {w}, {km:,.0f} km from you: that is "
                         "where your traffic leaves to the internet (office network, VPN or your ISP's hub), not "
                         "where you are.", "[magenta]i[/] Tu IP pública ({ip}) está registrada en {w}, a {km:,.0f} km "
                         "de ti: ahí sale tu tráfico a internet (red de la oficina, VPN o el nodo de tu proveedor), "
                         "no es donde estás.", ip=exit_place.ip, w=exit_place.where,
                         km=distance_km(me, exit_place) or 0))
    if me.source.startswith("ip:"):
        console.print(tr("[yellow]![/] Where you are was guessed from your public IP, it can be another city. Fix it "
                         "once: [cyan]nwg settings --my-location \"Guadalajara, Jalisco\"[/]",
                         "[yellow]![/] Tu ubicación salió de tu IP pública y puede ser otra ciudad. Corrígela una vez: "
                         "[cyan]nwg settings --my-location \"Guadalajara, Jalisco\"[/]"))
    console.print(tr("[dim]IP locations come from registries (several databases vote): city of the ISP or datacenter, "
                     "not an exact address.[/]", "[dim]Las ubicaciones por IP salen de registros (varias bases votan): "
                     "ciudad del ISP o del centro de datos, no una dirección exacta.[/]"))

    json_path = write_json(output, "geo", geo.to_dict())
    html_path = write_text(output, "geomap", render_geo(geo, tr("Networkgrafo · where is it?",
                                                                "Networkgrafo · ¿dónde está?")), suffix=".html")
    SUMMARY.update(geo={"city": me.city, "country": me.country, "places": len(places), "hops": len(route),
                        "exit": exit_place.where if exit_place else "",
                        "map": str(html_path.resolve())})
    log_action(output, "geo-done", located=len(geo.located()), result=str(html_path))
    console.print(tr("\n[bold green]World map:[/] {p}", "\n[bold green]Mapa mundial:[/] {p}", p=html_path.resolve()))
    console.print(tr("[dim]Also saved: {j}[/]", "[dim]También se guardó: {j}[/]", j=json_path))
    opener = f"start {html_path}" if platform.system() == "Windows" else f"xdg-open {html_path}"
    _next(opener, tr("open the world map", "abre el mapa mundial"),
          "nwg trace --internet", tr("trace a route to draw it on the map", "traza una ruta para dibujarla en el mapa"))


@app.command("analyze")
def analyze_command(
    scan_file: Annotated[Path, typer.Argument(help="A ports-*.json file saved by 'nwg ports'.")],
    ai: AIOption = AIChoice.off,
    model: ModelOption = None,
    lang: LangOption = None,
    yes: YesOption = False,
    output: OutputOption = DEFAULT_OUTPUT,
) -> None:
    """Analyze a saved port scan again (rules and AI) without scanning."""
    _use_lang(lang)
    try:
        scan = json.loads(scan_file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        _fail(tr("Could not read {f}: {e}", "No se pudo leer {f}: {e}", f=scan_file, e=error))
    if not isinstance(scan, dict) or not isinstance(scan.get("hosts"), list):
        _fail(tr("{f} is not a port scan saved by 'nwg ports'.", "{f} no es un escaneo guardado por 'nwg ports'.",
                 f=scan_file))
    log_action(output, "analyze", source=str(scan_file))
    _analyze_and_report(scan, ai, model, _lang(lang), yes, output)


@app.command()
def gui() -> None:
    """Open the graphical window (same tools as the CLI)."""
    try:
        from networkgrafo.ui.gui import run_gui
    except ImportError:
        _fail(tr("The GUI needs tkinter. On Kali/Debian: sudo apt install python3-tk",
                 "La GUI necesita tkinter. En Kali/Debian: sudo apt install python3-tk"))
    console.print(tr("[dim]Opening the Networkgrafo window...[/]", "[dim]Abriendo la ventana de Networkgrafo...[/]"))
    run_gui()


@app.command()
def clean(
    older_than: Annotated[float | None, typer.Option("--older-than", help="Only results older than N days.")] = None,
    include_log: Annotated[bool, typer.Option("--include-log", help="Also delete the audit log (evidence!).")] = False,
    yes: Annotated[bool, typer.Option("--yes", "-y", help="Do not ask for confirmation.")] = False,
    output: OutputOption = DEFAULT_OUTPUT,
) -> None:
    """Delete saved results (scans, maps, reports). The audit log is kept unless --include-log."""
    files = history(output, older_than, include_log)
    if not files:
        console.print(tr("[green]Nothing to clean.[/]", "[green]No hay nada que limpiar.[/]"))
        return
    size = sum(path.stat().st_size for path in files)
    kinds: dict[str, int] = {}
    for path in files:
        kind = path.name.split("-")[0] if "-" in path.name else path.name
        kinds[kind] = kinds.get(kind, 0) + 1
    table = _table(tr("History to delete · {n} files · {kb} KB", "Historial a borrar · {n} archivos · {kb} KB",
                      n=len(files), kb=f"{size / 1024:.0f}"))
    table.add_column(tr("Type", "Tipo"))
    table.add_column(tr("Files", "Archivos"), justify="right")
    for kind, count in sorted(kinds.items()):
        table.add_row(kind, str(count))
    console.print(table)
    if include_log:
        console.print(tr("[yellow]{log} is your evidence of what was run and when; it will be deleted too.[/]",
                         "[yellow]{log} es tu evidencia de qué se corrió y cuándo; también se borrará.[/]",
                         log=AUDIT_LOG))
    if not yes and not typer.confirm(tr("Delete them permanently?", "¿Borrarlos para siempre?"), default=False):
        console.print(tr("[dim]Nothing was deleted.[/]", "[dim]No se borró nada.[/]"))
        return
    freed = clean_history(files)
    if not include_log:
        log_action(output, "clean", files=len(files), freed_bytes=freed, older_than_days=older_than)
    console.print(tr("[green]Deleted {n} files ({kb} KB).[/]", "[green]Se borraron {n} archivos ({kb} KB).[/]",
                     n=len(files), kb=f"{freed / 1024:.0f}"))


@app.command()
def doctor() -> None:
    """Check what is installed and which analysis options you have."""
    table = _table(tr("Networkgrafo doctor", "Revisión de Networkgrafo"))
    for column in (tr("Component", "Componente"), tr("Status", "Estado"), tr("Notes", "Notas")):
        table.add_column(column)

    table.add_row("Python", f"[green]{platform.python_version()}[/]", "")
    table.add_row(tr("Built-in rules", "Reglas propias"), f"[green]{len(RULES)} {tr('rules', 'reglas')}[/]",
                  tr("Always available, free, offline", "Siempre disponibles, gratis, sin internet"))
    nmap = find_nmap()
    if nmap:
        table.add_row("Nmap", f"[green]{_nmap_version(nmap)}[/]",
                      tr("Needed by discover, ports, vulns, trace, firewall and map",
                         "Lo usan discover, ports, vulns, trace, firewall y map"))
    else:
        table.add_row("Nmap", f"[red]{tr('missing', 'falta')}[/]",
                      tr("Install it: https://nmap.org/download (the installer can do it)",
                         "Instálalo: https://nmap.org/download (el instalador puede hacerlo)"))
    models = ollama_models()
    ollama = tr("Ollama (free, local AI)", "Ollama (IA local, gratis)")
    if models is None:
        table.add_row(ollama, f"[yellow]{tr('not running', 'no está corriendo')}[/]",
                      tr("Optional. Install or start it to use --ai ollama", "Opcional. Instálalo o inícialo para usar "
                                                                             "--ai ollama"))
    elif not models:
        table.add_row(ollama, f"[yellow]{tr('no models', 'sin modelos')}[/]",
                      tr("Run: ollama pull llama3.2", "Corre: ollama pull llama3.2"))
    else:
        table.add_row(ollama, f"[green]{tr('ready', 'listo')}[/]", ", ".join(models))
    claude = tr("Claude (paid, cloud AI)", "Claude (IA en la nube, de pago)")
    if claude_configured():
        table.add_row(claude, f"[green]{tr('available', 'disponible')}[/]",
                      tr("Optional. Used only with --ai claude", "Opcional. Solo se usa con --ai claude"))
    else:
        table.add_row(claude, f"[dim]{tr('not set up', 'sin configurar')}[/]",
                      tr("Optional: 'ant auth login' or ANTHROPIC_API_KEY", "Opcional: 'ant auth login' o "
                                                                            "ANTHROPIC_API_KEY"))
    if api_key():
        table.add_row("Shodan", f"[green]{tr('API key set', 'clave de API lista')}[/]",
                      tr("Full host data with nwg shodan", "Datos completos con nwg shodan"))
    else:
        table.add_row("Shodan", f"[green]{tr('InternetDB (free)', 'InternetDB (gratis)')}[/]",
                      tr("Optional: set SHODAN_API_KEY for banners and org", "Opcional: define SHODAN_API_KEY para "
                                                                             "banners y organización"))
    table.add_row(tr("Language", "Idioma"), f"[green]{settings.LANGUAGES[settings.language()]}[/]",
                  tr("Change it: nwg settings --lang en", "Cámbialo: nwg settings --lang en"))
    table.add_row("scope.toml", f"[green]{tr('found', 'encontrado')}[/]" if DEFAULT_SCOPE.is_file()
                  else f"[yellow]{tr('missing', 'falta')}[/]",
                  tr("Your authorized networks (copy scope.example.toml)",
                     "Tus redes autorizadas (copia scope.example.toml)"))
    if settings.scope_enforced():
        table.add_row(tr("Scope check", "Alcance"), f"[green]{tr('ON', 'ACTIVADO')}[/]",
                      tr("Only targets in scope.toml", "Solo objetivos de scope.toml"))
    else:
        table.add_row(tr("Scope check", "Alcance"), f"[yellow]{tr('OFF', 'DESACTIVADO')}[/]",
                      tr("Any target accepted and logged. Turn on: nwg settings --scope-check on",
                         "Se acepta cualquier objetivo y queda registrado. Actívalo: nwg settings --scope-check on"))
    console.print(table)


@app.command("settings")
def settings_command(
    lang: LangOption = None,
    scope_check: Annotated[Switch | None, typer.Option("--scope-check", help="on: only targets in scope.toml. "
                                                       "off: any target (logged).")] = None,
    my_location: Annotated[str | None, typer.Option("--my-location", help="Where you are, for the world map: a city "
                                                    "(\"Guadalajara, Jalisco\") or coordinates (20.67,-103.35). "
                                                    "'auto' = guess it again.")] = None,
) -> None:
    """Show or change your preferences: language, the scope check and your location."""
    if my_location:
        if my_location.strip().lower() == "auto":
            data = settings.load()
            data.pop("my_location", None)
            settings.SETTINGS_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")
            console.print(tr("[green]Location: automatic again (device or public IP).[/]",
                             "[green]Ubicación: automática otra vez (del equipo o por IP pública).[/]"))
        else:
            try:
                with console.status(tr("Looking up {q}...", "Buscando {q}...", q=my_location)):
                    found = geocode(my_location)
            except GeoError as error:
                _fail(str(error))
            settings.save({"my_location": found})
            where = ", ".join(part for part in (found["city"], found["region"], found["country"]) if part)
            console.print(tr("[green]Your location: {w} ({lat:.4f}, {lon:.4f}).[/] Run 'nwg geo' to see it on the map.",
                             "[green]Tu ubicación: {w} ({lat:.4f}, {lon:.4f}).[/] Corre 'nwg geo' para verla en el "
                             "mapa.", w=where, lat=found["lat"], lon=found["lon"]))
    if lang:
        settings.save({"lang": lang.value})
        set_lang(lang.value)
        console.print(tr("[green]Language set to {l}.[/]", "[green]Idioma cambiado a {l}.[/]",
                         l=settings.LANGUAGES[lang.value]))
    if scope_check:
        settings.save({"scope_enforced": scope_check is Switch.on})
        if scope_check is Switch.on:
            console.print(tr("Scope check [green]ON[/]: only targets in scope.toml",
                             "Alcance [green]ACTIVADO[/]: solo objetivos de scope.toml"))
        else:
            console.print(tr("Scope check [yellow]OFF[/]: any target is accepted (each run is logged). Only with "
                             "authorization.", "Alcance [yellow]DESACTIVADO[/]: se acepta cualquier objetivo (cada "
                             "uso queda registrado). Solo con autorización."))
    if not lang and not scope_check and not my_location:
        enforced = settings.scope_enforced()
        saved = settings.load().get("my_location")
        console.print(tr("Your location: [bold]{w}[/]", "Tu ubicación: [bold]{w}[/]",
                         w=saved.get("name") if isinstance(saved, dict) else tr("automatic", "automática")))
        console.print(tr("Language: [bold]{l}[/]", "Idioma: [bold]{l}[/]", l=settings.LANGUAGES[settings.language()]))
        console.print(tr("Scope check: [bold]{s}[/]", "Alcance: [bold]{s}[/]",
                         s=tr("ON", "ACTIVADO") if enforced else tr("OFF", "DESACTIVADO")))
        console.print(tr("[dim]Change: nwg settings --lang es|en --scope-check on|off --my-location \"city\" · "
                         "file: {f}[/]", "[dim]Cambiar: nwg settings --lang es|en --scope-check on|off --my-location "
                         "\"ciudad\" · archivo: {f}[/]",
                         f=settings.SETTINGS_FILE))


# --- Helpers ------------------------------------------------------------------


def _where_am_i():
    """(you, your internet exit or None). You: saved location > device location > public IP."""
    public = locate(role="exit")
    saved = settings.load().get("my_location")
    me = None
    if isinstance(saved, dict) and "lat" in saved and "lon" in saved:
        me = place_from_saved(saved, public.ip, "settings")
    else:
        device = device_location()
        if device:
            lat, lon, accuracy = device
            me = Place(public.ip, "me", True, lat=lat, lon=lon, source=f"device:{accuracy:.0f}m",
                       city=tr("this device", "este equipo"))
            nearest = public if (distance_km(me, public) or 1e9) <= 100 else None
            if nearest:
                me.city, me.region, me.country, me.country_code = (nearest.city, nearest.region, nearest.country,
                                                                    nearest.country_code)
    if me is None:
        me = Place(**{**public.to_dict(), "role": "me"})
        me.source = "ip:" + public.source
        return me, None
    me.isp, me.org, me.asn = public.isp, public.org, public.asn
    far = (distance_km(me, public) or 0) > 100 if public.found else False
    return me, public if far else None


def _confidence(place: Place) -> str:
    if place.source == "settings":
        return f" [dim]({tr('saved', 'guardada')})[/]"
    if place.source.startswith("device:"):
        return f" [dim]({tr('device, ±', 'del equipo, ±')}{place.source[7:]})[/]"
    if place.sources < 2:
        return ""
    color = "green" if place.agree == place.sources else "yellow" if place.agree > 1 else "red"
    text = f" [{color}]({place.agree}/{place.sources} {tr('agree', 'coinciden')})[/]"
    if place.others:
        text += f"\n[dim]{tr('others say', 'otras dicen')}: {'; '.join(place.others[:2])}[/]"
    return text


def _emit_summary() -> None:
    """One hidden line the GUI reads to know what happened, whatever the language."""
    if os.environ.get("NWG_SUMMARY") == "1":
        print("##NWG " + json.dumps(SUMMARY, ensure_ascii=False, default=str), flush=True)


def _stage(name: str) -> None:
    if os.environ.get("NWG_SUMMARY") == "1":
        print("##NWG " + json.dumps({"stage": name}), flush=True)


def _use_lang(lang: Language | None) -> None:
    if lang:
        set_lang(lang.value)


def _scope_mode() -> str:
    return "enforced" if STATE["scope_enforced"] else "disabled"


def _state(state: str) -> str:
    return {"open": tr("open", "abierto"), "closed": tr("closed", "cerrado"), "filtered": tr("filtered", "filtrado"),
            "unfiltered": tr("unfiltered", "sin filtrar")}.get(state, state)


def _table(title: str) -> Table:
    # show_lines: a rule between rows, so long cells that wrap never blur into the next row.
    return Table(border_style="green", title_style="bold bright_green", title=title, show_lines=True)


def _next(*pairs: str) -> None:
    """Suggest what to run next: _next(command, why, command, why...)."""
    console.print()
    for command, why in zip(pairs[::2], pairs[1::2]):
        console.print(f"[bold bright_green]{'>' if PLAIN else '➜'}[/] [bold]{command}[/]  [dim]# {why}[/]")


def _lang(lang: Language | None) -> str:
    return lang.value if lang else settings.language()


def _context(no_public_ip: bool, output: Path) -> NetworkContext:
    with console.status(tr("Reading the network context...", "Leyendo el contexto de red...")):
        ctx = gather_context(check_public_ip=not no_public_ip)

    table = _table(tr("Network context", "Contexto de red"))
    table.show_header = False
    table.add_column(style="bold cyan")
    table.add_column()
    nat = {"nat": tr("yes (NAT)", "sí (NAT)"), "none": tr("no", "no"), "unknown": tr("unknown", "desconocido")}
    table.add_row(tr("Hostname", "Nombre del equipo"), ctx.hostname)
    table.add_row(tr("OS", "Sistema"), ctx.os)
    table.add_row(tr("Local IP", "IP local"), ctx.local_ip or "-")
    table.add_row(tr("Gateway", "Puerta de enlace"), ctx.gateway or "-")
    table.add_row("DNS", ", ".join(ctx.dns_servers) or "-")
    table.add_row(tr("Public IP", "IP pública"), ctx.public_ip or "-")
    table.add_row("NAT", nat.get(ctx.nat, ctx.nat))
    console.print(table)
    for note in ctx.notes:
        console.print(f"[yellow]•[/] {note}")

    path = write_json(output, "context", ctx.to_dict())
    log_action(output, "context", public_ip_checked=not no_public_ip, result=str(path))
    console.print(tr("[dim]Saved to {p}[/]", "[dim]Guardado en {p}[/]", p=path))
    return ctx


def _analyze_and_report(scan: dict, ai: AIChoice, model: str | None, lang: str, yes: bool, output: Path) -> list[Finding]:
    findings = analyze_scan(scan)
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    SUMMARY.update(findings=counts)
    _print_findings(findings)
    report = tr("# Networkgrafo report", "# Reporte de Networkgrafo") + "\n\n" + findings_markdown(findings)
    write_json(output, "findings", {"findings": [finding.to_dict() for finding in findings]})

    ai_section = _run_ai(scan, findings, ai, model, lang, yes, output)
    if ai_section:
        report += "\n" + ai_section
    path = write_text(output, "report", report)
    log_action(output, "report", findings=len(findings), ai=ai.value, result=str(path))
    console.print(tr("\n[dim]Report saved to {p}[/]", "\n[dim]Reporte guardado en {p}[/]", p=path))
    return findings


def _print_findings(findings: list[Finding]) -> None:
    if not findings:
        console.print(tr("[dim]No findings: no open ports.[/]", "[dim]Sin hallazgos: no hay puertos abiertos.[/]"))
        return
    table = _table(tr("Findings ({n}) · built-in rules", "Hallazgos ({n}) · reglas propias", n=len(findings)))
    for column in (tr("Severity", "Severidad"), "IP", tr("Port", "Puerto"), tr("Finding", "Hallazgo"),
                   tr("Fix", "Cómo corregirlo")):
        table.add_column(column)
    for finding in findings:
        table.add_row(f"[{SEVERITY_STYLE[finding.severity]}]{severity(finding.severity)}[/]", finding.host,
                      f"{finding.port}/{finding.protocol}", finding.title, finding.fix)
    console.print(table)


def _run_ai(scan: dict, findings: list[Finding], ai: AIChoice, model: str | None, lang: str, yes: bool,
            output: Path) -> str:
    try:
        provider = resolve_provider(ai.value)
    except AIError as error:
        _fail(str(error))
    if provider is None:
        if ai is AIChoice.auto:
            console.print(tr("[dim]Ollama is not running: only the built-in rules were used.[/]",
                             "[dim]Ollama no está corriendo: solo se usaron las reglas propias.[/]"))
        return ""

    if provider == "claude" and not yes:
        console.print(tr("[yellow]Claude is a paid cloud service. IPs, MACs and hostnames are replaced with "
                         "placeholders before sending; services and versions are sent as they are.[/]",
                         "[yellow]Claude es un servicio de pago en la nube. Las IPs, MACs y nombres se reemplazan por "
                         "etiquetas antes de enviar; los servicios y versiones se mandan tal cual.[/]"))
        if not typer.confirm(tr("Send the anonymized scan to Claude?", "¿Enviar el escaneo anonimizado a Claude?"),
                             default=False):
            console.print(tr("[dim]Skipped. The built-in rules findings above are complete.[/]",
                             "[dim]Omitido. Los hallazgos de las reglas de arriba están completos.[/]"))
            return ""

    _stage("ai")
    console.print(tr("[dim]{i}Analyzing with {p} ({l})...[/]", "[dim]{i}Analizando con {p} ({l})...[/]",
                     i=icon("🤖"), p=provider, l=settings.LANGUAGES[lang]))
    try:
        with console.status(tr("Analyzing with {p}...", "Analizando con {p}...", p=provider)):
            result = analyze(scan, findings, provider, model, lang)
    except AIError as error:
        console.print(tr("[bold yellow]AI analysis not available:[/] {e}", "[bold yellow]Análisis con IA no "
                                                                            "disponible:[/] {e}", e=error))
        log_action(output, "ai-analysis-failed", provider=provider, error=str(error))
        return ""

    console.print(Markdown(result.text))
    log_action(output, "ai-analysis", provider=result.provider, model=result.model, lang=lang,
               data_left_host=result.data_left_host, redacted_values=result.redacted_values)
    if result.data_left_host:
        note = tr("_Sent to {p} with {n} values anonymized._", "_Enviado a {p} con {n} valores anonimizados._",
                  p=result.provider, n=result.redacted_values)
    else:
        note = tr("_Analyzed locally; no data left this machine._", "_Analizado localmente; ningún dato salió de "
                                                                     "este equipo._")
    title = tr("## AI analysis ({p} · {m})", "## Análisis con IA ({p} · {m})", p=result.provider, m=result.model)
    return f"{title}\n\n{note}\n\n{result.text}\n"


def _nmap_version(executable: str) -> str:
    try:
        process = subprocess.run([executable, "--version"], capture_output=True, text=True, timeout=10)
        first = process.stdout.splitlines()[0] if process.stdout else ""
    except (OSError, subprocess.TimeoutExpired):
        return "installed"
    return first.replace("Nmap version", "").split("(")[0].strip() or "installed"


def _load_scope(scope_path: Path):
    try:
        return load_scope(scope_path)
    except ScopeError as error:
        hint = tr(" Create it: copy scope.example.toml to scope.toml and list your authorized networks.",
                  " Créalo: copia scope.example.toml como scope.toml y pon tus redes autorizadas.") \
            if not scope_path.is_file() else ""
        _fail(f"{error}{hint}")


def _check_scope(scope_path: Path, target: str) -> tuple[str, list[str]]:
    if not STATE["scope_enforced"]:
        try:
            return open_target(target), []
        except ScopeError as error:
            _fail(str(error))
    scope = _load_scope(scope_path)
    try:
        return check_target(scope, target)
    except ScopeError as error:
        _fail(str(error))


def _single_host(scope_path: Path, target: str, command: str) -> str:
    checked, _ = _check_scope(scope_path, target)
    if "/" in checked:
        if checked.endswith(("/32", "/128")):
            return checked.split("/")[0]
        _fail(tr("'nwg {c}' works on one host. Pick one with: nwg discover {t}",
                 "'nwg {c}' funciona con un solo equipo. Elige uno con: nwg discover {t}", c=command, t=checked))
    return checked


def _targets(scope_path: Path, target: str | None) -> tuple[list[str], list[str]]:
    """The given target, or every allowed network in the scope file."""
    if target:
        checked, exclude = _check_scope(scope_path, target)
        return [checked], exclude
    if not STATE["scope_enforced"] and not scope_path.is_file():
        local_ip = gather_context(check_public_ip=False).local_ip
        if not local_ip:
            _fail(tr("Give a network to map: there is no scope file and no local network was found.",
                     "Indica una red para mapear: no hay archivo de alcance ni se encontró la red local."))
        network = local_network(local_ip)
        console.print(tr("[yellow]No target given: using your current network {n}.[/]",
                         "[yellow]Sin objetivo: uso tu red actual {n}.[/]", n=network))
        return [network], []
    scope = _load_scope(scope_path)
    return [str(net) for net in scope.allowed], [str(net) for net in scope.excluded]


def _is_loopback(network: str) -> bool:
    return ipaddress.ip_network(network, strict=False).is_loopback


def _in_network(address: str, network: str) -> bool:
    try:
        return ipaddress.ip_address(address) in ipaddress.ip_network(network, strict=False)
    except ValueError:
        return False


def _run_nmap(scan) -> ScanResult:
    try:
        return scan()
    except NmapError as error:
        _fail(str(error))


def _save(output: Path, prefix: str, result: ScanResult) -> Path:
    path = write_json(output, prefix, result.to_dict())
    log_action(output, f"{prefix}-done", command=result.command, hosts=len(result.hosts), result=str(path))
    console.print(tr("[dim]Saved to {p}[/]", "[dim]Guardado en {p}[/]", p=path))
    return path


def _fail(message: str) -> None:
    SUMMARY.update(error=message)
    console.print(f"[bold red]Error:[/] {message}")
    raise typer.Exit(code=1)
