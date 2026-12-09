"""Command line: nwg context | discover | ports | trace | firewall | map | analyze | doctor | settings.

Running `nwg` alone opens an interactive menu (see menu.py).
"""

from __future__ import annotations

import ipaddress
import json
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

from networkografo import __version__

from networkografo.core import settings
from networkografo.analysis.ai import AIError, analyze, claude_configured, ollama_models, resolve_provider
from networkografo.ui.banner import print_banner
from networkografo.recon.context import NetworkContext, gather_context
from networkografo.recon.firewall import PROBE_PORTS, assess
from networkografo.core.nmap import (NmapError, ScanResult, ack_probe, discover_hosts, find_nmap, inventory_scan,
                                     probe_filtering, scan_ports, vuln_scan)
from networkografo.core.output import AUDIT_LOG, clean_history, history, log_action, write_json, write_text
from networkografo.analysis.rules import RULES, Finding, analyze_scan, findings_markdown
from networkografo.core.scope import ScopeError, check_target, load_scope, local_network, open_target
from networkografo.recon.shodan import ShodanError, api_key, is_public, lookup, public_ips_from_results
from networkografo.reports.topology import NetworkView, build_topology, render_html, render_mermaid, render_tree
from networkografo.recon.trace import trace
from networkografo.recon.visibility import assess as assess_visibility
from networkografo.recon.visibility import gather as gather_visibility
from networkografo.recon.vulns import compare, previous_scan, vulns_from_scan

app = typer.Typer(
    help="Networkografo: map the network you are standing on. Only for networks you own or are authorized to test.",
    add_completion=False,
    invoke_without_command=True,
)
console = Console()

SEVERITY_STYLE = {"critical": "bold white on red", "high": "bold red", "medium": "yellow", "low": "cyan", "info": "dim"}
VERDICT_STYLE = {"none": "bold green", "possible": "bold yellow", "likely": "bold dark_orange", "strong": "bold red"}
VERDICT_TEXT = {"none": "No firewall detected", "possible": "Possible firewall", "likely": "Firewall likely",
                "strong": "Firewall confirmed"}
SIGNAL_ICON = {"none": "[green]✔[/]", "possible": "[yellow]?[/]", "likely": "[dark_orange]![/]", "strong": "[red]‼[/]"}
INTERNET_PROBE = "1.1.1.1"


class AIChoice(str, Enum):
    off = "off"
    auto = "auto"
    ollama = "ollama"
    claude = "claude"


class Language(str, Enum):
    es = "es"
    en = "en"


DEFAULT_SCOPE = Path("scope.toml")
STATE = {"scope_enforced": True}
DEFAULT_OUTPUT = Path("nwg-output")

ScopeOption = Annotated[
    Path, typer.Option("--scope", "-s", help="TOML file with the authorized networks (default: scope.toml).")
]
OutputOption = Annotated[Path, typer.Option("--output", "-o", help="Folder for results and the audit log.")]
AIOption = Annotated[
    AIChoice,
    typer.Option(
        "--ai",
        help="AI analysis on top of the rules: off, auto (Ollama if running, free), "
        "ollama (local, free) or claude (Anthropic API, paid, anonymized).",
    ),
]
ModelOption = Annotated[str | None, typer.Option("--model", help="Model for the AI provider (default: automatic).")]
YesOption = Annotated[bool, typer.Option("--yes", "-y", help="Do not ask before sending anonymized data to Claude.")]
LangOption = Annotated[
    Language | None, typer.Option("--lang", help="Language of the AI analysis: es or en (default: your setting).")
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
    STATE["scope_enforced"] = settings.scope_enforced() and not no_scope
    if not no_banner:
        print_banner(console)
    if not STATE["scope_enforced"] and ctx.invoked_subcommand not in (None, "settings", "doctor", "gui", "clean", "visibility"):
        console.print("[bold yellow]⚠ Scope check is OFF:[/] [yellow]any target is accepted. "
                      "Use it only on networks you own or are authorized to test.[/]")
    if ctx.invoked_subcommand is None:
        if not sys.stdin.isatty():
            console.print(ctx.get_help())
            raise typer.Exit()
        from rich.prompt import Prompt
        console.print("[bold bright_green][1][/] CLI  [dim]menu in this terminal[/]    "
                      "[bold bright_green][2][/] GUI  [dim]a window with the same tools[/]")
        mode = Prompt.ask("[bold bright_green]Mode[/]", choices=["1", "2"], default="1")
        if mode == "2":
            gui()
        else:
            from networkografo.ui.menu import run_menu
            run_menu()
        raise typer.Exit()


# --- Commands -----------------------------------------------------------------


@app.command()
def context(no_public_ip: NoPublicIP = False, output: OutputOption = DEFAULT_OUTPUT) -> None:
    """Where am I? Local IP, gateway, DNS, public IP and NAT."""
    _context(no_public_ip, output)
    _next("nwg map", "draw the whole network you are allowed to scan",
          "nwg trace --internet", "see the path from here to the internet")


@app.command()
def discover(
    target: Annotated[str, typer.Argument(help="Network (CIDR), IP or hostname, e.g. 192.168.56.0/24.")],
    scope: ScopeOption = DEFAULT_SCOPE,
    output: OutputOption = DEFAULT_OUTPUT,
) -> None:
    """Find live hosts without scanning ports (ARP on the local network, ping elsewhere)."""
    checked, exclude = _check_scope(scope, target)
    log_action(output, "discover", target=checked, scope_check=_scope_mode(), excluded=exclude, scope=str(scope))
    with console.status(f"Discovering hosts in {checked}..."):
        result = _run_nmap(lambda: discover_hosts(checked, exclude=exclude))

    live = [host for host in result.hosts if host.state == "up"]
    table = _table(f"Live hosts in {checked} ({len(live)})")
    for column in ("IP", "MAC", "Vendor", "Hostname"):
        table.add_column(column)
    for host in live:
        table.add_row(host.address, host.mac or "-", host.vendor or "-", ", ".join(host.hostnames) or "-")
    console.print(table)
    if live and not any(host.mac for host in live):
        console.print("[dim]No MAC addresses: they only show on the local network and when Nmap runs with admin rights.[/]")
    _save(output, "discover", result)
    example = live[0].address if live else "<ip>"
    _next(f"nwg ports {example} --ai auto", "services and findings of one host",
          f"nwg map {checked}", "see what each device is (firewall, switch, server...)")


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
    checked, exclude = _check_scope(scope, target)
    log_action(output, "ports", target=checked, scope_check=_scope_mode(), excluded=exclude, scope=str(scope), all_ports=all_ports)
    with console.status(f"Scanning ports on {checked}..."):
        result = _run_nmap(lambda: scan_ports(checked, all_ports=all_ports, exclude=exclude))

    for host in result.hosts:
        table = _table(f"{host.address} {' '.join(host.hostnames)}".strip())
        for column in ("Port", "State", "Service", "Version"):
            table.add_column(column)
        for port in host.ports:
            version = " ".join(part for part in (port.product, port.version) if part)
            table.add_row(f"{port.port}/{port.protocol}", port.state, port.service or "-", version or "-")
        console.print(table if host.ports else f"[dim]{host.address}: no open ports found.[/]")
    path = _save(output, "ports", result)
    _analyze_and_report(result.to_dict(), ai, model, _lang(lang), yes, output)
    host_hint = checked.split("/")[0]
    _next(f"nwg firewall {host_hint}", "is a firewall filtering this host?",
          f"nwg analyze {path} --ai auto", "analyze this scan again with AI, without scanning")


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
        _fail("Give a host inside your scope (nwg trace 192.168.56.101) or use --internet.")
    log_action(output, "trace", target=ip, scope_check=_scope_mode(), scope=None if internet else str(scope))
    with console.status(f"Tracing the route to {ip}..."):
        result = trace(ip)

    table = _table(f"Route to {ip} · {'reached' if result.reached else 'not reached'} · via {result.method}")
    for column in ("Hop", "IP", "Type", "Time"):
        table.add_column(column)
    kind_style = {"private": "green", "cgnat": "yellow", "public": "cyan", "silent": "dim"}
    for hop in result.hops:
        table.add_row(str(hop.ttl), hop.address or "*", f"[{kind_style[hop.kind]}]{hop.kind}[/]",
                      f"{hop.rtt_ms:g} ms" if hop.rtt_ms is not None else "-")
    console.print(table)
    for note in result.notes:
        console.print(f"[yellow]•[/] {note}")
    path = write_json(output, "trace", result.to_dict())
    log_action(output, "trace-done", target=ip, hops=len(result.hops), reached=result.reached, result=str(path))
    console.print(f"\n[dim]Saved to {path}[/]")
    if not internet:
        _next(f"nwg firewall {ip}", "check what filters the traffic to this host")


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
    with console.status(f"Tracing the route to {ip}..."):
        route = trace(ip)
    with console.status(f"Probing {ip} ({len(probe_ports.split(','))} ports)..."):
        connect = _run_nmap(lambda: probe_filtering(ip, probe_ports))
    ack_host = None
    with console.status("Sending ACK probes..."):
        try:
            ack = ack_probe(ip, probe_ports)
            ack_host = ack.to_dict()["hosts"][0] if ack.hosts else None
        except NmapError:
            console.print("[dim]ACK probes skipped: Nmap has no packet capture here (Npcap/root).[/]")
    connect_host = connect.to_dict()["hosts"][0] if connect.hosts else None
    report = assess(ip, connect_host, ack_host, route)

    style = VERDICT_STYLE[report.verdict]
    body = [f"[{style}]{VERDICT_TEXT[report.verdict]}[/]"]
    if report.location:
        body.append(f"[bold]Where:[/] {report.location}")
    states = ", ".join(f"{count} {state}" for state, count in report.states.items())
    body.append(f"[bold]Probed ports:[/] {states or 'no answer'}")
    body.append("")
    body += [f"{SIGNAL_ICON[signal.level]} {signal.text}" for signal in report.signals]
    console.print(Panel("\n".join(body), title=f"🧱 Firewall check · {ip}", border_style=style.split()[-1]))

    path = write_json(output, "firewall", {**report.to_dict(), "route": route.to_dict()})
    log_action(output, "firewall-done", target=ip, verdict=report.verdict, result=str(path))
    console.print(f"[dim]Saved to {path}[/]")
    _next(f"nwg ports {ip} --ai auto", "see which services get through")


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
    console.rule("[bold bright_green]Where am I")
    ctx = _context(no_public_ip, output)
    log_action(output, "map", targets=targets, scope_check=_scope_mode(), excluded=exclude, scope=str(scope), quick=quick)

    views = []
    for network in targets:
        console.rule(f"[bold bright_green]{network}")
        if quick:
            with console.status(f"Finding hosts in {network}..."):
                result = _run_nmap(lambda: discover_hosts(network, exclude=exclude))
        else:
            with console.status(f"Identifying devices in {network} (ports, versions, OS)... this can take a few minutes"):
                result = _run_nmap(lambda: inventory_scan(network, exclude=exclude))
        _save(output, "map-scan", result)
        hosts = [host for host in result.to_dict()["hosts"] if host.get("state") == "up"]
        console.print(f"{len(hosts)} live hosts.")
        route = None
        if ctx.local_ip and not _in_network(ctx.local_ip, network) and not _is_loopback(network):
            probe = next((h["address"] for h in hosts if h["address"] != ctx.gateway), None)
            if probe:
                with console.status(f"Tracing the route to {network} (via {probe})..."):
                    route = trace(probe)
        views.append(NetworkView(network, hosts, route))

    topo = build_topology(ctx, views)
    console.rule("[bold bright_green]Network map")
    console.print(render_tree(topo))
    console.print("[dim]Each subnet is shown as a segment (usually one VLAN). Roles are inferred from vendor, OS and services.[/]")
    json_path = write_json(output, "map", topo.to_dict())
    mmd_path = write_text(output, "map", render_mermaid(topo), suffix=".mmd")
    html_path = write_text(output, "map", render_html(topo), suffix=".html")
    log_action(output, "map-done", networks=targets, nodes=len(topo.nodes), result=str(html_path))
    console.print(f"\n[bold green]Interactive map:[/] {html_path.resolve()}")
    console.print(f"[dim]Also saved: {json_path} · {mmd_path} (Mermaid)[/]")
    _next(f"start {html_path}" if platform.system() == "Windows" else f"xdg-open {html_path}", "open the interactive map",
          "nwg firewall <ip>", "check a firewall or router you found",
          "nwg ports <ip> --ai auto", "dig into a server")


LEVEL_STYLE = {"ninja": "bold bright_green", "discreet": "bold green", "visible": "bold yellow", "exposed": "bold red"}
LEVEL_TEXT = {"ninja": "Ninja: very hard to see", "discreet": "Discreet", "visible": "Visible",
              "exposed": "Very exposed"}
CHECK_ICON = {"good": "[green]✔[/]", "warn": "[yellow]![/]", "bad": "[red]✖[/]", "info": "[cyan]i[/]"}


@app.command("visibility")
def visibility_command(
    offline: Annotated[bool, typer.Option("--offline", help="Do not ask the internet about your public IP.")] = False,
    output: OutputOption = DEFAULT_OUTPUT,
) -> None:
    """How visible am I? VPN, proxy, firewall, listening services, NAT, IPv6, device name and public IP exposure."""
    with console.status("Checking how visible this machine is..."):
        report = assess_visibility(gather_visibility(check_internet=not offline))
    style = LEVEL_STYLE[report.level]
    console.print(Panel(f"[{style}]{report.icon}  {report.score}/100 · {LEVEL_TEXT[report.level]}[/]",
                        title="👁️ Visibility", border_style=style.split()[-1]))
    console.print(f"Visibility score: {report.score}/100 ({report.level})")
    table = _table("What makes you visible")
    for column in ("", "Check", "Result", "Tip"):
        table.add_column(column)
    for check in report.checks:
        table.add_row(CHECK_ICON[check.status], check.name, check.detail, check.tip or "-")
    console.print(table)
    path = write_json(output, "visibility", report.to_dict())
    log_action(output, "visibility", score=report.score, level=report.level, internet=not offline, result=str(path))
    console.print(f"[dim]Higher = harder to see and reach. Saved to {path}[/]")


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
    checked, exclude = _check_scope(scope, target)
    log_action(output, "vulns", target=checked, excluded=exclude, min_cvss=min_cvss, scope_check=_scope_mode())
    with console.status(f"Looking for known vulnerabilities on {checked} (versions + vulners)..."):
        result = _run_nmap(lambda: vuln_scan(checked, min_cvss=min_cvss, exclude=exclude))
    scan = result.to_dict()
    path = _save(output, "vulns", result)
    found = vulns_from_scan(scan)
    if not scan["hosts"]:
        console.print(f"[yellow]{checked} did not answer: it is off, or a firewall drops everything "
                      f"(check with: nwg firewall <ip>).[/]")

    if found:
        table = _table(f"Known vulnerabilities ({len(found)}) · CVSS {min_cvss:g}+")
        for column in ("Severity", "Where", "Software", "ID", "CVSS", "Exploit"):
            table.add_column(column)
        for vuln in found[:30]:
            table.add_row(f"[{SEVERITY_STYLE[vuln.severity]}]{vuln.severity.upper()}[/]",
                          f"{vuln.host}\n{vuln.port}/{vuln.protocol}", vuln.software or vuln.service or "-",
                          vuln.id, f"{vuln.cvss:g}" if vuln.cvss is not None else "-",
                          "[bold red]yes[/]" if vuln.exploit else "-")
        console.print(table)
        if len(found) > 30:
            console.print(f"[dim]... and {len(found) - 30} more in {path}[/]")
        exploits = sum(1 for vuln in found if vuln.exploit)
        if exploits:
            console.print(f"[bold red]{exploits} have a public exploit:[/] [red]patch those first.[/]")
        console.print("[dim]Matched by software version: confirm each one before reporting it.[/]")
    elif not any("vulners" in (p.get("scripts") or {}) for h in scan["hosts"] for p in h.get("ports", [])):
        console.print("[yellow]vulners returned nothing: it needs internet access, and services with a detected "
                      "version.[/]")
    else:
        console.print(f"[green]No known vulnerabilities with CVSS {min_cvss:g}+ for the detected versions.[/]")

    hosts = {host["address"] for host in scan["hosts"]}
    earlier = previous_scan(output, hosts, exclude=path)
    changes = compare(scan, earlier[1] if earlier else None, earlier[0].name if earlier else None)
    if earlier:
        lines = [f"[bold]Since {earlier[0].name}:[/]"]
        lines += [f"[red]+ {v.id}[/] ({v.cvss:g}) on {v.host}:{v.port}" if v.cvss is not None else
                  f"[red]+ {v.id}[/] on {v.host}:{v.port}" for v in changes.new_vulns[:10]]
        lines += [f"[green]- {v.id}[/] fixed on {v.host}:{v.port}" for v in changes.fixed_vulns[:10]]
        lines += [f"[yellow]+ port {h}:{p} is now open[/]" for h, p in changes.new_ports]
        lines += [f"[green]- port {h}:{p} is now closed[/]" for h, p in changes.closed_ports]
        if not changes.anything:
            lines.append("[green]No changes: same ports and same vulnerabilities.[/]")
        console.print(Panel("\n".join(lines), title="🕰️ Compared with your history", border_style="cyan"))
    write_json(output, "vulns-changes", changes.to_dict())
    log_action(output, "vulns-done", target=checked, vulns=len(found), exploits=sum(v.exploit for v in found),
               new=len(changes.new_vulns), fixed=len(changes.fixed_vulns), result=str(path))

    _analyze_and_report(scan, ai, model, _lang(lang), yes, output)
    _next(f"nwg vulns {checked} --ai auto", "let the AI prioritize these vulnerabilities",
          "nwg clean --older-than 30", "clean results older than 30 days")


@app.command("shodan")
def shodan_command(
    ip: Annotated[str | None, typer.Argument(help="A public IP. Default: your public IP and the public IPs in your results.")] = None,
    output: OutputOption = DEFAULT_OUTPUT,
) -> None:
    """Is it exposed on the internet? Look up public IPs in Shodan (free InternetDB, or the API with SHODAN_API_KEY)."""
    if ip:
        if not is_public(ip):
            _fail(f"{ip} is not a public IP: Shodan only knows internet-facing addresses.")
        ips = [ip]
    else:
        ips = public_ips_from_results(output)
        if not ips:
            with console.status("Finding your public IP..."):
                public = gather_context(check_public_ip=True).public_ip
            ips = [public] if public else []
    if not ips:
        _fail("No public IPs to look up. Give one (nwg shodan 8.8.8.8) or run 'nwg context' first.")

    source = "Shodan API" if api_key() else "Shodan InternetDB (free)"
    log_action(output, "shodan", ips=ips, source=source)
    exposures = []
    for address in ips:
        with console.status(f"Asking {source} about {address}..."):
            try:
                exposures.append(lookup(address))
            except ShodanError as error:
                console.print(f"[bold yellow]{address}:[/] {error}")

    table = _table(f"Internet exposure · {source}")
    for column in ("IP", "Open on the internet", "Hostnames", "Tags", "Known CVEs"):
        table.add_column(column)
    for item in exposures:
        if not item.found:
            table.add_row(item.ip, "[green]nothing indexed[/]", "-", "-", "-")
            continue
        cves = f"[bold red]{len(item.vulns)}[/] " + ", ".join(item.vulns[:3]) + (" ..." if len(item.vulns) > 3 else "")             if item.vulns else "[green]0[/]"
        table.add_row(item.ip, ", ".join(map(str, item.ports)) or "-", ", ".join(item.hostnames[:3]) or "-",
                      ", ".join(item.tags) or "-", cves)
    console.print(table)
    for item in exposures:
        if item.found and (item.org or item.os):
            console.print(f"[dim]{item.ip}: {item.org} {item.os}[/]".strip())
    if any(item.vulns for item in exposures):
        console.print("[dim]Shodan matches CVEs by software version: confirm each one before putting it in a report.[/]")

    exposed = [item for item in exposures if item.found and item.ports]
    findings = analyze_scan({"hosts": [item.as_scan_host() for item in exposed]})
    if findings:
        console.print("[bold]These services are reachable by anyone on the internet:[/]")
        _print_findings(findings)
    path = write_json(output, "shodan", {"source": source, "exposures": [e.to_dict() for e in exposures],
                                         "findings": [f.to_dict() for f in findings]})
    log_action(output, "shodan-done", ips=len(ips), exposed=len(exposed),
               cves=sum(len(e.vulns) for e in exposures), result=str(path))
    console.print(f"[dim]Saved to {path}[/]")
    if exposed:
        _next(f"nwg firewall {exposed[0].ip}", "see what filters it from where you are",
              f"nwg ports {exposed[0].ip} --ai auto", "check it yourself (must be in your scope)")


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
    try:
        scan = json.loads(scan_file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        _fail(f"Could not read {scan_file}: {error}")
    if not isinstance(scan, dict) or not isinstance(scan.get("hosts"), list):
        _fail(f"{scan_file} is not a port scan saved by 'nwg ports'.")
    log_action(output, "analyze", source=str(scan_file))
    _analyze_and_report(scan, ai, model, _lang(lang), yes, output)


@app.command()
def gui() -> None:
    """Open the graphical window (same tools as the CLI)."""
    try:
        from networkografo.ui.gui import run_gui
    except ImportError:
        _fail("The GUI needs tkinter. On Kali/Debian: sudo apt install python3-tk")
    console.print("[dim]Opening the Networkografo window...[/]")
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
        console.print("[green]Nothing to clean.[/]")
        return
    size = sum(path.stat().st_size for path in files)
    kinds: dict[str, int] = {}
    for path in files:
        kind = path.name.split("-")[0] if "-" in path.name else path.name
        kinds[kind] = kinds.get(kind, 0) + 1
    table = _table(f"History to delete · {len(files)} files · {size / 1024:.0f} KB")
    table.add_column("Type")
    table.add_column("Files", justify="right")
    for kind, count in sorted(kinds.items()):
        table.add_row(kind, str(count))
    console.print(table)
    if include_log:
        console.print(f"[yellow]{AUDIT_LOG} is your evidence of what was run and when; it will be deleted too.[/]")
    if not yes and not typer.confirm("Delete them permanently?", default=False):
        console.print("[dim]Nothing was deleted.[/]")
        return
    freed = clean_history(files)
    if not include_log:
        log_action(output, "clean", files=len(files), freed_bytes=freed, older_than_days=older_than)
    console.print(f"[green]Deleted {len(files)} files ({freed / 1024:.0f} KB).[/]")


@app.command()
def doctor() -> None:
    """Check what is installed and which analysis options you have."""
    table = _table("Networkografo doctor")
    for column in ("Component", "Status", "Notes"):
        table.add_column(column)

    table.add_row("Python", f"[green]{platform.python_version()}[/]", "")
    table.add_row("Built-in rules", f"[green]{len(RULES)} rules[/]", "Always available, free, offline")

    nmap = find_nmap()
    if nmap:
        table.add_row("Nmap", f"[green]{_nmap_version(nmap)}[/]", "Needed by discover, ports, trace, firewall and map")
    else:
        table.add_row("Nmap", "[red]missing[/]", "Install it: https://nmap.org/download (the installer can do it)")

    models = ollama_models()
    if models is None:
        table.add_row("Ollama (free, local AI)", "[yellow]not running[/]", "Optional. Install or start it to use --ai ollama")
    elif not models:
        table.add_row("Ollama (free, local AI)", "[yellow]no models[/]", "Run: ollama pull llama3.2")
    else:
        table.add_row("Ollama (free, local AI)", "[green]ready[/]", ", ".join(models))

    if claude_configured():
        table.add_row("Claude (paid, cloud AI)", "[green]available[/]", "Optional. Used only with --ai claude")
    else:
        table.add_row("Claude (paid, cloud AI)", "[dim]not set up[/]", "Optional: 'ant auth login' or ANTHROPIC_API_KEY")

    if api_key():
        table.add_row("Shodan", "[green]API key set[/]", "Full host data with nwg shodan")
    else:
        table.add_row("Shodan", "[green]InternetDB (free)[/]", "Optional: set SHODAN_API_KEY for banners and org")
    table.add_row("AI language", f"[green]{settings.LANGUAGES[settings.language()]}[/]", "Change it: nwg settings --lang en")
    scope_state = "[green]found[/]" if DEFAULT_SCOPE.is_file() else "[yellow]missing[/]"
    table.add_row("scope.toml", scope_state, "Your authorized networks (copy scope.example.toml)")
    if settings.scope_enforced():
        table.add_row("Scope check", "[green]ON[/]", "Only targets in scope.toml")
    else:
        table.add_row("Scope check", "[yellow]OFF[/]", "Any target accepted and logged. Turn on: nwg settings --scope-check on")
    console.print(table)


class Switch(str, Enum):
    on = "on"
    off = "off"


@app.command("settings")
def settings_command(
    lang: LangOption = None,
    scope_check: Annotated[Switch | None, typer.Option("--scope-check", help="on: only targets in scope.toml. "
                                                       "off: any target (logged).")] = None,
) -> None:
    """Show or change your preferences: AI language and the scope check."""
    if lang:
        settings.save({"lang": lang.value})
        console.print(f"[green]AI language set to {settings.LANGUAGES[lang.value]}.[/]")
    if scope_check:
        settings.save({"scope_enforced": scope_check is Switch.on})
        state = "[green]ON[/]: only targets in scope.toml" if scope_check is Switch.on else \
            "[yellow]OFF[/]: any target is accepted (each run is logged). Only with authorization."
        console.print(f"Scope check {state}")
    if not lang and not scope_check:
        enforced = settings.scope_enforced()
        console.print(f"AI language: [bold]{settings.LANGUAGES[settings.language()]}[/]")
        console.print(f"Scope check: [bold]{'ON' if enforced else 'OFF'}[/]")
        console.print(f"[dim]Change: nwg settings --lang es|en --scope-check on|off · file: {settings.SETTINGS_FILE}[/]")


# --- Helpers ------------------------------------------------------------------


def _scope_mode() -> str:
    return "enforced" if STATE["scope_enforced"] else "disabled"


def _table(title: str) -> Table:
    return Table(border_style="green", title_style="bold bright_green", title=title)


def _next(*pairs: str) -> None:
    """Suggest what to run next: _next(command, why, command, why...)."""
    console.print()
    for command, why in zip(pairs[::2], pairs[1::2]):
        console.print(f"[bold bright_green]➜[/] [bold]{command}[/]  [dim]# {why}[/]")


def _lang(lang: Language | None) -> str:
    return lang.value if lang else settings.language()


def _context(no_public_ip: bool, output: Path) -> NetworkContext:
    with console.status("Reading the network context..."):
        ctx = gather_context(check_public_ip=not no_public_ip)

    table = _table("Network context")
    table.show_header = False
    table.add_column(style="bold cyan")
    table.add_column()
    table.add_row("Hostname", ctx.hostname)
    table.add_row("OS", ctx.os)
    table.add_row("Local IP", ctx.local_ip or "-")
    table.add_row("Gateway", ctx.gateway or "-")
    table.add_row("DNS", ", ".join(ctx.dns_servers) or "-")
    table.add_row("Public IP", ctx.public_ip or "-")
    table.add_row("NAT", ctx.nat)
    console.print(table)
    for note in ctx.notes:
        console.print(f"[yellow]•[/] {note}")

    path = write_json(output, "context", ctx.to_dict())
    log_action(output, "context", public_ip_checked=not no_public_ip, result=str(path))
    console.print(f"[dim]Saved to {path}[/]")
    return ctx


def _analyze_and_report(scan: dict, ai: AIChoice, model: str | None, lang: str, yes: bool, output: Path) -> list[Finding]:
    findings = analyze_scan(scan)
    _print_findings(findings)
    report = "# Networkografo report\n\n" + findings_markdown(findings)
    write_json(output, "findings", {"findings": [finding.to_dict() for finding in findings]})

    ai_section = _run_ai(scan, findings, ai, model, lang, yes, output)
    if ai_section:
        report += "\n" + ai_section
    path = write_text(output, "report", report)
    log_action(output, "report", findings=len(findings), ai=ai.value, result=str(path))
    console.print(f"\n[dim]Report saved to {path}[/]")
    return findings


def _print_findings(findings: list[Finding]) -> None:
    if not findings:
        console.print("[dim]No findings: no open ports.[/]")
        return
    table = _table(f"Findings ({len(findings)}) · built-in rules")
    for column in ("Severity", "Where", "Finding", "Fix"):
        table.add_column(column)
    for finding in findings:
        table.add_row(
            f"[{SEVERITY_STYLE[finding.severity]}]{finding.severity.upper()}[/]",
            f"{finding.host}\n{finding.port}/{finding.protocol}",
            finding.title,
            finding.fix,
        )
    console.print(table)


def _run_ai(scan: dict, findings: list[Finding], ai: AIChoice, model: str | None, lang: str, yes: bool,
            output: Path) -> str:
    try:
        provider = resolve_provider(ai.value)
    except AIError as error:
        _fail(str(error))
    if provider is None:
        if ai is AIChoice.auto:
            console.print("[dim]Ollama is not running: only the built-in rules were used.[/]")
        return ""

    if provider == "claude" and not yes:
        console.print(
            "[yellow]Claude is a paid cloud service. IPs, MACs and hostnames are replaced with "
            "placeholders before sending; services and versions are sent as they are.[/]"
        )
        if not typer.confirm("Send the anonymized scan to Claude?", default=False):
            console.print("[dim]Skipped. The built-in rules findings above are complete.[/]")
            return ""

    console.print(f"[dim]🤖 Analyzing with {provider} ({settings.LANGUAGES[lang]})...[/]")
    try:
        with console.status(f"Analyzing with {provider} ({settings.LANGUAGES[lang]})..."):
            result = analyze(scan, findings, provider, model, lang)
    except AIError as error:
        console.print(f"[bold yellow]AI analysis not available:[/] {error}")
        log_action(output, "ai-analysis-failed", provider=provider, error=str(error))
        return ""

    console.print(Markdown(result.text))
    log_action(
        output, "ai-analysis", provider=result.provider, model=result.model, lang=lang,
        data_left_host=result.data_left_host, redacted_values=result.redacted_values,
    )
    note = (
        f"\n_Sent to {result.provider} with {result.redacted_values} values anonymized._\n"
        if result.data_left_host else "\n_Analyzed locally; no data left this machine._\n"
    )
    return f"## AI analysis ({result.provider} · {result.model})\n{note}\n{result.text}\n"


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
        hint = " Create it: copy scope.example.toml to scope.toml and list your authorized networks." \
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
        _fail(f"'nwg {command}' works on one host. Pick one with: nwg discover {checked}")
    return checked


def _targets(scope_path: Path, target: str | None) -> tuple[list[str], list[str]]:
    """The given target, or every allowed network in the scope file."""
    if target:
        checked, exclude = _check_scope(scope_path, target)
        return [checked], exclude
    if not STATE["scope_enforced"] and not scope_path.is_file():
        local_ip = gather_context(check_public_ip=False).local_ip
        if not local_ip:
            _fail("Give a network to map: there is no scope file and no local network was found.")
        network = local_network(local_ip)
        console.print(f"[yellow]No target given: using your current network {network}.[/]")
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
    console.print(f"[dim]Saved to {path}[/]")
    return path


def _fail(message: str) -> None:
    console.print(f"[bold red]Error:[/] {message}")
    raise typer.Exit(code=1)
