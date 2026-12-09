"""Interactive menu: what `nwg` shows when run without a command, so nobody gets lost."""

from __future__ import annotations

from pathlib import Path

import typer
from rich.prompt import Confirm, Prompt
from rich.table import Table

from networkgrafo.ui import cli

from networkgrafo.core import settings
from networkgrafo.core.scope import ScopeError, load_scope

OPTIONS = [
    ("1", "🌍", "Where am I?", "IP, gateway, DNS, public IP and NAT", "nwg context"),
    ("2", "🗺️", "Full network map", "every device with its role, IP, vendor and OS", "nwg map"),
    ("3", "📡", "Find live hosts", "who is on a network", "nwg discover <net>"),
    ("4", "🔌", "Scan a host", "ports, versions, findings and AI analysis", "nwg ports <ip>"),
    ("5", "🧭", "Trace a route", "hops between you and a host or the internet", "nwg trace <ip>"),
    ("6", "🧱", "Detect a firewall", "is something filtering a host?", "nwg firewall <ip>"),
    ("7", "🛰️", "Shodan exposure", "what the internet sees of your public IPs", "nwg shodan"),
    ("8", "🔁", "Re-analyze a scan", "rules and AI on a saved scan", "nwg analyze <file>"),
    ("9", "🩺", "Check my setup", "Nmap, Ollama, Claude, Shodan, scope", "nwg doctor"),
    ("V", "🐞", "Find vulnerabilities", "known CVEs and exploits + changes since last time", "nwg vulns <ip>"),
    ("I", "👁️", "How visible am I?", "VPN, proxy, firewall, exposure score", "nwg visibility"),
    ("G", "📍", "Where is it?", "you and public IPs on a world map", "nwg geo [ip]"),
    ("L", "🌐", "AI language", "español / English", "nwg settings --lang"),
    ("S", "🔒", "Scope check on/off", "off = any target (logged)", "nwg settings --scope-check"),
    ("0", "🚪", "Exit", "", ""),
]


def run_menu() -> None:
    while True:
        _show()
        choice = Prompt.ask("[bold bright_green]nwg[/] [dim]>[/]", choices=[o[0] for o in OPTIONS] + ["l", "s", "v", "i", "g"], show_choices=False)
        if choice == "0":
            cli.console.print("[dim]Bye. Stay authorized.[/]")
            return
        try:
            _run(choice)
        except typer.Exit:
            pass  # the command already printed its result or error
        except KeyboardInterrupt:
            cli.console.print("\n[yellow]Cancelled.[/]")
        Prompt.ask("\n[dim]Press Enter to go back to the menu[/]", default="", show_default=False)


def _show() -> None:
    networks = _scope_networks()
    table = Table(border_style="green", title="[bold bright_green]What do you want to do?[/]", show_header=False)
    table.add_column(style="bold bright_green", justify="right")
    table.add_column()
    table.add_column(style="bold")
    table.add_column(style="dim")
    table.add_column(style="dim cyan")
    for key, icon, name, what, command in OPTIONS:
        table.add_row(key, icon, name, what, command)
    cli.console.print(table)
    if not settings.scope_enforced():
        scope_text = "[bold yellow]scope check OFF: any target (logged)[/]"
    else:
        scope_text = ", ".join(networks) if networks else "[yellow]no scope.toml yet: copy scope.example.toml[/]"
    cli.console.print(f"[dim]Authorized scope:[/] {scope_text}   [dim]AI language:[/] "
                      f"{settings.LANGUAGES[settings.language()]}")


def _run(choice: str) -> None:
    networks = _scope_networks()
    first = networks[0] if networks else ""
    if choice == "1":
        cli.context(no_public_ip=False, output=cli.DEFAULT_OUTPUT)
    elif choice == "2":
        target = Prompt.ask("Network to map (Enter = all networks in your scope)", default="", show_default=False)
        quick = Confirm.ask("Quick map? (only hosts, no roles)", default=False)
        cli.map_command(target=target or None, scope=cli.DEFAULT_SCOPE, quick=quick, no_public_ip=False,
                        output=cli.DEFAULT_OUTPUT)
    elif choice == "3":
        target = Prompt.ask("Network, IP or hostname", default=first or None)
        cli.discover(target=target, scope=cli.DEFAULT_SCOPE, output=cli.DEFAULT_OUTPUT)
    elif choice == "4":
        target = Prompt.ask("IP or hostname to scan")
        ai = Prompt.ask("AI analysis", choices=["off", "auto", "ollama", "claude"], default="auto")
        all_ports = Confirm.ask("All 65535 ports? (slow)", default=False)
        cli.ports(target=target, scope=cli.DEFAULT_SCOPE, all_ports=all_ports, ai=cli.AIChoice(ai), model=None,
                  lang=None, yes=False, output=cli.DEFAULT_OUTPUT)
    elif choice == "5":
        target = Prompt.ask("IP or hostname (Enter = the internet)", default="", show_default=False)
        cli.trace_command(target=target or None, scope=cli.DEFAULT_SCOPE, internet=not target,
                          output=cli.DEFAULT_OUTPUT)
    elif choice == "6":
        target = Prompt.ask("IP or hostname to check")
        cli.firewall_command(target=target, scope=cli.DEFAULT_SCOPE, probe_ports=cli.PROBE_PORTS,
                             output=cli.DEFAULT_OUTPUT)
    elif choice == "7":
        ip = Prompt.ask("Public IP (Enter = your public IP and the ones in your results)", default="",
                        show_default=False)
        cli.shodan_command(ip=ip or None, output=cli.DEFAULT_OUTPUT)
    elif choice == "8":
        latest = _latest_scan()
        path = Prompt.ask("Saved scan file", default=str(latest) if latest else None)
        ai = Prompt.ask("AI analysis", choices=["off", "auto", "ollama", "claude"], default="auto")
        cli.analyze_command(scan_file=Path(path), ai=cli.AIChoice(ai), model=None, lang=None, yes=False,
                            output=cli.DEFAULT_OUTPUT)
    elif choice == "9":
        cli.doctor()
    elif choice.upper() == "V":
        target = Prompt.ask("IP or hostname")
        ai = Prompt.ask("AI analysis", choices=["off", "auto", "ollama", "claude"], default="auto")
        cli.vulns_command(target=target, scope=cli.DEFAULT_SCOPE, min_cvss=4.0, ai=cli.AIChoice(ai), model=None,
                          lang=None, yes=False, output=cli.DEFAULT_OUTPUT)
    elif choice.upper() == "I":
        cli.visibility_command(offline=False, output=cli.DEFAULT_OUTPUT)
    elif choice.upper() == "G":
        wanted = Prompt.ask("Public IPs or domains (Enter = you and the public IPs in your results)", default="",
                            show_default=False)
        cli.geo_command(targets=wanted.replace(",", " ").split() or None, no_route=False,
                        output=cli.DEFAULT_OUTPUT)
    elif choice.upper() == "S":
        if settings.scope_enforced():
            cli.console.print("[yellow]With the scope check off, any target is accepted and every run is logged. "
                              "Only on networks you own or are authorized to test.[/]")
            if Confirm.ask("Turn the scope check off?", default=False):
                cli.settings_command(lang=None, scope_check=cli.Switch.off)
        else:
            cli.settings_command(lang=None, scope_check=cli.Switch.on)
    elif choice.upper() == "L":
        lang = Prompt.ask("AI language", choices=["es", "en"], default=settings.language())
        cli.settings_command(lang=cli.Language(lang))


def _scope_networks() -> list[str]:
    try:
        return [str(net) for net in load_scope(cli.DEFAULT_SCOPE).allowed]
    except ScopeError:
        return []


def _latest_scan() -> Path | None:
    scans = sorted(cli.DEFAULT_OUTPUT.glob("ports-*.json"), key=lambda p: p.stat().st_mtime)
    return scans[-1] if scans else None
