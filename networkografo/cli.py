"""Command line: nwg context | discover | ports | analyze | doctor."""

from __future__ import annotations

import json
import platform
import shutil
import subprocess
from enum import Enum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.markdown import Markdown
from rich.table import Table

from networkografo import __version__
from networkografo.ai import AIError, analyze, claude_configured, ollama_models, resolve_provider
from networkografo.context import NetworkContext, gather_context
from networkografo.nmap import NmapError, ScanResult, discover_hosts, scan_ports
from networkografo.output import log_action, write_json, write_text
from networkografo.rules import RULES, Finding, analyze_scan, findings_markdown
from networkografo.scope import ScopeError, check_target, load_scope

app = typer.Typer(
    help="Networkografo: map the network you are standing on. Only for networks you own or are authorized to test.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()

SEVERITY_STYLE = {"critical": "bold white on red", "high": "bold red", "medium": "yellow", "low": "cyan", "info": "dim"}


class AIChoice(str, Enum):
    off = "off"
    auto = "auto"
    ollama = "ollama"
    claude = "claude"


ScopeOption = Annotated[
    Path, typer.Option("--scope", "-s", help="TOML file with the authorized networks (see scope.example.toml).")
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
DEFAULT_OUTPUT = Path("nwg-output")


def _version(value: bool) -> None:
    if value:
        console.print(f"nwg {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool, typer.Option("--version", callback=_version, is_eager=True, help="Show the version.")
    ] = False,
) -> None:
    pass


@app.command()
def context(
    no_public_ip: Annotated[
        bool, typer.Option("--no-public-ip", help="Do not ask an external service for the public IP.")
    ] = False,
    output: OutputOption = DEFAULT_OUTPUT,
) -> None:
    """Where am I? Local IP, gateway, DNS, public IP and NAT."""
    _context(no_public_ip, output)


def _context(no_public_ip: bool, output: Path) -> NetworkContext:
    with console.status("Reading the network context..."):
        ctx = gather_context(check_public_ip=not no_public_ip)

    table = Table(title="Network context", show_header=False)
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
    console.print(f"\n[dim]Saved to {path}[/]")
    return ctx


@app.command()
def discover(
    target: Annotated[str, typer.Argument(help="Network (CIDR), IP or hostname, e.g. 192.168.56.0/24.")],
    scope: ScopeOption,
    output: OutputOption = DEFAULT_OUTPUT,
) -> None:
    """Find live hosts without scanning ports (ARP on the local network, ping elsewhere)."""
    checked, exclude = _check_scope(scope, target)
    log_action(output, "discover", target=checked, excluded=exclude, scope=str(scope))
    with console.status(f"Discovering hosts in {checked}..."):
        result = _run_nmap(lambda: discover_hosts(checked, exclude=exclude))

    live = [host for host in result.hosts if host.state == "up"]
    table = Table(title=f"Live hosts in {checked} ({len(live)})")
    for column in ("IP", "MAC", "Vendor", "Hostname"):
        table.add_column(column)
    for host in live:
        table.add_row(host.address, host.mac or "-", host.vendor or "-", ", ".join(host.hostnames) or "-")
    console.print(table)
    if live and not any(host.mac for host in live):
        console.print("[dim]No MAC addresses: they only show on the local network and when Nmap runs with admin rights.[/]")
    _save(output, "discover", result)


@app.command()
def ports(
    target: Annotated[str, typer.Argument(help="IP, hostname or network (CIDR).")],
    scope: ScopeOption,
    all_ports: Annotated[bool, typer.Option("--all-ports", help="Scan all 65535 ports (slow).")] = False,
    ai: AIOption = AIChoice.off,
    model: ModelOption = None,
    yes: YesOption = False,
    output: OutputOption = DEFAULT_OUTPUT,
) -> None:
    """Open ports and service versions, checked against the built-in rules, with optional AI analysis."""
    checked, exclude = _check_scope(scope, target)
    log_action(output, "ports", target=checked, excluded=exclude, scope=str(scope), all_ports=all_ports)
    with console.status(f"Scanning ports on {checked}..."):
        result = _run_nmap(lambda: scan_ports(checked, all_ports=all_ports, exclude=exclude))

    for host in result.hosts:
        table = Table(title=f"{host.address} {' '.join(host.hostnames)}".strip())
        for column in ("Port", "State", "Service", "Version"):
            table.add_column(column)
        for port in host.ports:
            version = " ".join(part for part in (port.product, port.version) if part)
            table.add_row(f"{port.port}/{port.protocol}", port.state, port.service or "-", version or "-")
        console.print(table if host.ports else f"[dim]{host.address}: no open ports found.[/]")
    _save(output, "ports", result)
    _analyze_and_report(result.to_dict(), ai, model, yes, output)


@app.command("analyze")
def analyze_command(
    scan_file: Annotated[Path, typer.Argument(help="A ports-*.json file saved by 'nwg ports'.")],
    ai: AIOption = AIChoice.off,
    model: ModelOption = None,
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
    _analyze_and_report(scan, ai, model, yes, output)


@app.command()
def doctor() -> None:
    """Check what is installed and which analysis options you have."""
    table = Table(title="Networkografo doctor")
    for column in ("Component", "Status", "Notes"):
        table.add_column(column)

    table.add_row("Python", f"[green]{platform.python_version()}[/]", "")
    table.add_row("Built-in rules", f"[green]{len(RULES)} rules[/]", "Always available, free, offline")

    nmap = shutil.which("nmap")
    if nmap:
        table.add_row("Nmap", f"[green]{_nmap_version(nmap)}[/]", "Needed by discover and ports")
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
    console.print(table)


# --- Helpers ------------------------------------------------------------------


def _analyze_and_report(scan: dict, ai: AIChoice, model: str | None, yes: bool, output: Path) -> list[Finding]:
    findings = analyze_scan(scan)
    _print_findings(findings)
    report = "# Networkografo report\n\n" + findings_markdown(findings)
    write_json(output, "findings", {"findings": [finding.to_dict() for finding in findings]})

    ai_section = _run_ai(scan, findings, ai, model, yes, output)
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
    table = Table(title=f"Findings ({len(findings)}) · built-in rules")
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


def _run_ai(scan: dict, findings: list[Finding], ai: AIChoice, model: str | None, yes: bool, output: Path) -> str:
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

    try:
        with console.status(f"Analyzing with {provider}..."):
            result = analyze(scan, findings, provider, model)
    except AIError as error:
        console.print(f"[bold yellow]AI analysis not available:[/] {error}")
        log_action(output, "ai-analysis-failed", provider=provider, error=str(error))
        return ""

    console.print(Markdown(result.text))
    log_action(
        output, "ai-analysis", provider=result.provider, model=result.model,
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


def _check_scope(scope_path: Path, target: str) -> tuple[str, list[str]]:
    try:
        return check_target(load_scope(scope_path), target)
    except ScopeError as error:
        _fail(str(error))


def _run_nmap(scan) -> ScanResult:
    try:
        return scan()
    except NmapError as error:
        _fail(str(error))


def _save(output: Path, prefix: str, result: ScanResult) -> None:
    path = write_json(output, prefix, result.to_dict())
    log_action(output, f"{prefix}-done", command=result.command, hosts=len(result.hosts), result=str(path))
    console.print(f"\n[dim]Saved to {path}[/]")


def _fail(message: str) -> None:
    console.print(f"[bold red]Error:[/] {message}")
    raise typer.Exit(code=1)
