"""Graphical mode: the same commands as the CLI, in a guided window.

Pick an action, the window explains it and asks only for what it needs, then
runs `nwg <command>` in the background and streams its output. The penguin
guides you: it tells you what to do, what it is doing and what it found.
"""

from __future__ import annotations

import ipaddress
import json
import os
import queue
import random
import re
import subprocess
import sys
import threading
import time
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import messagebox, scrolledtext, ttk

from networkografo import __version__

from networkografo.core import settings
from networkografo.recon.context import primary_local_ip
from networkografo.core.scope import ScopeError, load_scope, local_network

BG, PANEL, CARD, FG, DIM, ACCENT, CYAN, RED, YELLOW = (
    "#050a07", "#0b1410", "#0f1d16", "#b9f6ca", "#5f9c7a", "#00ff9c", "#00e5ff", "#ff5252", "#ffd54a")
MONO = "Consolas"
TEXT = "Segoe UI" if sys.platform == "win32" else "DejaVu Sans"
SCOPE_FILE = Path("scope.toml")
OUTPUT_DIR = Path("nwg-output")
MASCOT_NAMES = ("mascot.gif", "mascota.gif")
PROJECT_ROOT = Path(__file__).resolve().parents[2]
PENGUIN_DIRS = (PROJECT_ROOT / "assets" / "tux", Path.cwd() / "assets" / "tux")
REACTIONS = ("idle", "scanning", "working", "happy", "alert")
ALERT_MARKERS = ("CRITICAL", "HIGH ", "Firewall confirmed", "Firewall likely", "Error:", "CVE-")

# key, icon, what it needs (none / host / network / optional), options it shows
ACTIONS = [
    ("context", "🌍", "none", ()),
    ("map", "🗺️", "optional", ("quick",)),
    ("discover", "📡", "network", ()),
    ("ports", "🔌", "host", ("ai", "all_ports")),
    ("vulns", "🐞", "host", ("ai",)),
    ("firewall", "🧱", "host", ()),
    ("trace", "🧭", "optional", ()),
    ("shodan", "🛰️", "optional", ()),
    ("visibility", "👁", "none", ()),
    ("analyze", "🔁", "none", ("ai",)),
    ("doctor", "🩺", "none", ()),
]
# Run from buttons, not from the action list.
HIDDEN_ACTIONS = [("clean", "🧹", "none", ())]

TEXTS = {
    "es": {
        "subtitle": "mapea la red en la que estás parado",
        "authorized": "[!] solo objetivos autorizados",
        "actions": "¿QUÉ QUIERES HACER?",
        "scope": "Alcance autorizado", "no_scope": "sin alcance todavía", "edit_scope": "✏️ Editar alcance",
        "language": "Idioma",
        "target": "Objetivo", "example": "Ejemplo", "run": "▶  EJECUTAR", "stop": "■ Detener", "clear": "Limpiar",
        "ai": "Análisis con IA", "all_ports": "Todos los puertos (lento)", "quick": "Rápido (solo equipos)",
        "ai_off": "sin IA", "ai_auto": "auto (gratis si hay Ollama)", "ai_ollama": "Ollama (local, gratis)",
        "ai_claude": "Claude (de pago, anonimizado)",
        "open_map": "🌐 Abrir mapa", "open_report": "📄 Abrir reporte", "open_folder": "📂 Abrir resultados",
        "console": "SALIDA", "needs_none": "No necesita objetivo: solo dale a Ejecutar.",
        "needs_optional": "Opcional. Vacío = {empty}.", "needs_required": "Obligatorio.",
        "context.title": "¿Dónde estoy?", "context.desc": "Tu IP, gateway, DNS, IP pública y si hay NAT. No escanea nada.",
        "map.title": "Mapa completo de la red",
        "map.desc": "Encuentra cada equipo de tus redes autorizadas y dice qué es (firewall, switch, servidor, "
                    "impresora...), con IP, fabricante y sistema. Guarda un mapa interactivo.",
        "map.example": "192.168.1.0/24", "map.empty": "todas las redes de tu alcance",
        "discover.title": "Buscar equipos", "discover.desc": "Quién está conectado en una red, con su MAC y fabricante.",
        "discover.example": "192.168.1.0/24",
        "ports.title": "Escanear un equipo",
        "ports.desc": "Puertos abiertos y versiones, calificados con reglas de seguridad. La IA puede priorizar y "
                      "sugerir siguientes pasos.", "ports.example": "192.168.1.20",
        "firewall.title": "¿Hay un firewall?",
        "firewall.desc": "Prueba si algo filtra el tráfico hacia un equipo, con evidencia y dónde está.",
        "firewall.example": "192.168.1.20",
        "trace.title": "Ruta hacia un equipo", "trace.desc": "Los saltos entre tú y un equipo (o internet): "
                                                            "doble NAT, CGNAT y dónde se corta.",
        "trace.example": "192.168.1.20", "trace.empty": "ruta hacia internet",
        "shodan.title": "¿Expuesto en internet?",
        "shodan.desc": "Pregunta a Shodan qué ve internet de una IP pública: puertos, etiquetas y CVEs. Pasivo.",
        "shodan.example": "45.33.32.156", "shodan.empty": "tu IP pública y las de tus resultados",
        "analyze.title": "Re-analizar el último escaneo",
        "analyze.desc": "Vuelve a pasar reglas e IA sobre tu último escaneo de puertos, sin escanear.",
        "doctor.title": "Revisar mi equipo", "doctor.desc": "Revisa si tienes Nmap, Ollama, Claude, Shodan y alcance.",
        "vulns.title": "Buscar vulnerabilidades",
        "vulns.desc": "Cruza la versión de cada servicio con CVEs y exploits públicos conocidos (vulners) y te dice "
                      "qué cambió desde el último escaneo de ese equipo.", "vulns.example": "192.168.1.20",
        "visibility.title": "¿Qué tan visible soy?",
        "visibility.desc": "Mide qué tan expuesto e identificable eres: VPN, proxy, firewall, servicios abiertos, "
                           "NAT, IPv6, nombre del equipo y qué ve internet de tu IP pública.",
        "clean.title": "Limpiar historial",
        "vis.title": "👁 Tu visibilidad", "vis.none": "sin medir", "vis.measure": "Medir",
        "vis.ninja": "Ninja", "vis.discreet": "Discreto", "vis.visible": "Visible", "vis.exposed": "Muy expuesto",
        "clean_button": "🧹 Limpiar historial",
        "clean.ask": "Se borrarán los escaneos, mapas y reportes guardados en nwg-output. La bitácora se "
                     "conserva. ¿Continuar?",
        "scope.title": "Alcance autorizado",
        "scope.help": "Una red o IP por línea (ej. 192.168.1.0/24 o 10.0.0.5). Solo redes tuyas o con permiso "
                      "por escrito.",
        "scope.allowed": "Redes permitidas", "scope.excluded": "Nunca tocar (opcional)",
        "scope.save": "Guardar", "scope.cancel": "Cancelar", "scope.invalid": "No es una red válida: {value}",
        "scope.empty": "Agrega al menos una red permitida.",
        "scope.on": "🔒 Alcance: activado", "scope.off": "🔓 Alcance: desactivado", "scope.any": "cualquier objetivo",
        "scope.disable_ask": "Al desactivar el alcance, Networkografo acepta cualquier IP o red. Cada uso queda "
                             "en la bitácora. Úsalo solo en redes tuyas o con permiso por escrito. ¿Desactivar?",
        "scope.my_network": "📍 Usar mi red actual", "map.empty_off": "tu red actual", "tux": "Tux 🐧",
        "claude.ask": "Claude es un servicio de pago en la nube. Las IPs, MACs y nombres se reemplazan por "
                      "etiquetas antes de enviar. ¿Enviar el escaneo anonimizado?",
        "nothing_to_open": "Todavía no hay nada que abrir.",
    },
    "en": {
        "subtitle": "map the network you are standing on",
        "authorized": "[!] authorized targets only",
        "actions": "WHAT DO YOU WANT TO DO?",
        "scope": "Authorized scope", "no_scope": "no scope yet", "edit_scope": "✏️ Edit scope",
        "language": "Language",
        "target": "Target", "example": "Example", "run": "▶  RUN", "stop": "■ Stop", "clear": "Clear",
        "ai": "AI analysis", "all_ports": "All ports (slow)", "quick": "Quick (hosts only)",
        "ai_off": "no AI", "ai_auto": "auto (free if Ollama runs)", "ai_ollama": "Ollama (local, free)",
        "ai_claude": "Claude (paid, anonymized)",
        "open_map": "🌐 Open map", "open_report": "📄 Open report", "open_folder": "📂 Open results",
        "console": "OUTPUT", "needs_none": "No target needed: just press Run.",
        "needs_optional": "Optional. Empty = {empty}.", "needs_required": "Required.",
        "context.title": "Where am I?", "context.desc": "Your IP, gateway, DNS, public IP and NAT. Scans nothing.",
        "map.title": "Full network map",
        "map.desc": "Finds every device in your authorized networks and tells what it is (firewall, switch, "
                    "server, printer...), with IP, vendor and OS. Saves an interactive map.",
        "map.example": "192.168.1.0/24", "map.empty": "every network in your scope",
        "discover.title": "Find devices", "discover.desc": "Who is connected to a network, with MAC and vendor.",
        "discover.example": "192.168.1.0/24",
        "ports.title": "Scan a device",
        "ports.desc": "Open ports and versions, graded by security rules. The AI can prioritize and suggest "
                      "next steps.", "ports.example": "192.168.1.20",
        "firewall.title": "Is there a firewall?",
        "firewall.desc": "Tests whether something filters traffic to a device, with evidence and where it is.",
        "firewall.example": "192.168.1.20",
        "trace.title": "Route to a device", "trace.desc": "The hops between you and a device (or the internet): "
                                                          "double NAT, CGNAT and where it stops.",
        "trace.example": "192.168.1.20", "trace.empty": "route to the internet",
        "shodan.title": "Exposed on the internet?",
        "shodan.desc": "Asks Shodan what the internet sees of a public IP: ports, tags and CVEs. Passive.",
        "shodan.example": "45.33.32.156", "shodan.empty": "your public IP and the ones in your results",
        "analyze.title": "Re-analyze the last scan",
        "analyze.desc": "Runs the rules and AI again on your last port scan, without scanning.",
        "doctor.title": "Check my setup", "doctor.desc": "Checks Nmap, Ollama, Claude, Shodan and your scope.",
        "vulns.title": "Find vulnerabilities",
        "vulns.desc": "Matches each service version with known CVEs and public exploits (vulners) and tells you what "
                      "changed since that device's last scan.", "vulns.example": "192.168.1.20",
        "visibility.title": "How visible am I?",
        "visibility.desc": "Measures how exposed and identifiable you are: VPN, proxy, firewall, open services, NAT, "
                           "IPv6, device name and what the internet sees of your public IP.",
        "clean.title": "Clean history",
        "vis.title": "👁 Your visibility", "vis.none": "not measured", "vis.measure": "Measure",
        "vis.ninja": "Ninja", "vis.discreet": "Discreet", "vis.visible": "Visible", "vis.exposed": "Very exposed",
        "clean_button": "🧹 Clean history",
        "clean.ask": "Saved scans, maps and reports in nwg-output will be deleted. The audit log is kept. Continue?",
        "scope.title": "Authorized scope",
        "scope.help": "One network or IP per line (e.g. 192.168.1.0/24 or 10.0.0.5). Only networks you own or "
                      "have written permission to test.",
        "scope.allowed": "Allowed networks", "scope.excluded": "Never touch (optional)",
        "scope.save": "Save", "scope.cancel": "Cancel", "scope.invalid": "Not a valid network: {value}",
        "scope.empty": "Add at least one allowed network.",
        "scope.on": "🔒 Scope check: on", "scope.off": "🔓 Scope check: off", "scope.any": "any target",
        "scope.disable_ask": "With the scope check off, Networkografo accepts any IP or network. Every run is "
                             "logged. Use it only on networks you own or have written permission to test. Turn it off?",
        "scope.my_network": "📍 Use my current network", "map.empty_off": "your current network", "tux": "Tux 🐧",
        "claude.ask": "Claude is a paid cloud service. IPs, MACs and hostnames are replaced with placeholders "
                      "before sending. Send the anonymized scan?",
        "nothing_to_open": "Nothing to open yet.",
    },
}


# What Tux says. Several lines per situation, picked at random, so it does not repeat itself.
SAY = {
    "es": {
        "hello": ["¡Hola! Soy Tux 🐧. Elige a la izquierda qué quieres hacer y yo te ayudo.",
                  "¡Qué onda! Tux al habla. Escoge una acción a la izquierda y le damos.",
                  "Tux reportándose 🐧. ¿Qué red vamos a explorar hoy?"],
        "no_scope": ["Antes de escanear, dime qué redes puedes revisar (✏️ Editar alcance), o desactiva "
                     "el alcance si ya tienes permiso."],
        "pick": ["{title}: {desc}"],
        "need_target": ["Me falta el objetivo, compa. Escribe algo como {example}.",
                        "¿Y a quién le echo el catalejo? Escribe algo como {example}."],
        "no_scan": ["Todavía no hay escaneo guardado. Primero usa 'Escanear un equipo'."],
        "running": ["Sacando el catalejo... {what}", "Echando un vistazo... {what}", "Tux en acción: {what}",
                    "Patitas a la obra: {what}"],
        "error": ["¡Ups! Tux se resbaló en el hielo: {message}", "Uy, algo salió mal: {message}"],
        "findings": ["¡Santo cielo! Encontré {critical} crítico(s) y {high} alto(s). Esto hay que reportarlo.",
                     "¡Agárrate, que hay hallazgos! {critical} crítico(s) y {high} alto(s). Revisa la tabla.",
                     "¡Recórcholis! {critical} crítico(s) y {high} alto(s). Aquí hay chamba."],
        "firewall_yes": ["¡Ay, carambolas! Este tiene firewall. {verdict}.",
                         "¡Recórcholis! Hay un muro de fuego en el camino. {verdict}.",
                         "Uy, aquí alguien sí hizo su tarea: {verdict}."],
        "firewall_maybe": ["Mmm... huele a firewall, pero no lo puedo jurar. {verdict}.",
                           "Algo raro hay en el camino... {verdict}."],
        "firewall_no": ["Ni un firewall a la vista. ¡Camino libre! (y eso no siempre es buena noticia).",
                        "Cero firewalls por aquí. Pasa sin tocar la puerta."],
        "cves": ["¡Zas! Shodan ve {count} CVEs conocidos. Hay que confirmarlos antes de reportar.",
                 "¡Órale! {count} CVEs según Shodan. Toca confirmarlos uno por uno."],
        "minor": ["Todo tranquilo: {total} hallazgo(s) menores ({medium} medio(s), {low} bajo(s), {info} info).",
                  "Nada grave, solo {total} detallito(s): {medium} medio(s), {low} bajo(s), {info} info."],
        "map": ["¡Tierra a la vista! {hosts} equipos en el radar. Dale a 🌐 Abrir mapa.",
                "¡Mapa listo! {hosts} equipos mapeados. Dale a 🌐 Abrir mapa."],
        "done": ["¡Listo! Todo quedó guardado en nwg-output.", "¡Misión cumplida! Resultados en nwg-output."],
        "stopped": ["Detenido. Tux se toma un descanso 🐧.", "Frenamos. Cuando quieras seguimos."],
        "vis_ninja": ["¡Modo ninja! Ni yo te encuentro 🥷 ({score}/100).",
                      "{score}/100: invisible como pingüino en la nieve."],
        "vis_discreet": ["{score}/100: andas discreto, pero se te ve la colita. Mira los consejos.",
                         "Nada mal, {score}/100. Unos ajustes y quedas en modo ninja."],
        "vis_visible": ["{score}/100: se te ve desde lejos. Revisa la tabla de consejos.",
                        "Hmm, {score}/100. Estás bastante a la vista, compa."],
        "vis_exposed": ["¡Ay, carambolas! {score}/100: estás más expuesto que pingüino en playa. Revisa los consejos.",
                        "{score}/100... te ven hasta desde la Antártida. Mejoremos eso."],
        "vulns_found": ["¡Cuidado! {count} vulnerabilidades conocidas y {exploits} con exploit público. "
                        "Parchea esas primero.", "¡Órale! {count} vulnerabilidades ({exploits} con exploit). Toca parchar."],
        "vulns_none": ["Ninguna vulnerabilidad conocida para esas versiones. ¡Bien parchado!"],
        "cleaned": ["¡Rechinando de limpio! Borré {files} archivo(s).", "Historial limpio: {files} archivo(s) fuera."],
        "scope_off": ["Alcance desactivado: puedes usar cualquier IP. Recuerda, solo con permiso 😉."],
        "scope_on": ["Alcance activado: solo toco las redes de tu lista."],
    },
    "en": {
        "hello": ["Hi! I'm Tux 🐧. Pick what you want to do on the left and I'll help.",
                  "Tux here! Choose an action on the left and let's go.",
                  "Tux reporting for duty 🐧. Which network are we exploring today?"],
        "no_scope": ["Before scanning, tell me which networks you may test (✏️ Edit scope), or turn the scope "
                     "check off if you already have permission."],
        "pick": ["{title}: {desc}"],
        "need_target": ["I need a target. Type something like {example}.",
                        "Where should I point the spyglass? Type something like {example}."],
        "no_scan": ["There is no saved scan yet. Use 'Scan a device' first."],
        "running": ["Spyglass out... {what}", "Taking a look... {what}", "Tux in action: {what}"],
        "error": ["Oops! Tux slipped on the ice: {message}", "Something went wrong: {message}"],
        "findings": ["Holy smokes! {critical} critical and {high} high. This needs a report.",
                     "Heads up! {critical} critical and {high} high. Check the table."],
        "firewall_yes": ["Well, golly! This one has a firewall. {verdict}.",
                         "There's a wall of fire in the way! {verdict}.",
                         "Someone did their homework here: {verdict}."],
        "firewall_maybe": ["Hmm... smells like a firewall, but I can't swear to it. {verdict}."],
        "firewall_no": ["No firewall in sight. The road is open! (not always good news)."],
        "cves": ["Whoa! Shodan sees {count} known CVEs. Confirm them before reporting."],
        "minor": ["All calm: {total} minor finding(s) ({medium} medium, {low} low, {info} info)."],
        "map": ["Land ho! {hosts} devices on the radar. Press 🌐 Open map.",
                "Map ready! {hosts} devices mapped. Press 🌐 Open map."],
        "done": ["Done! Everything was saved in nwg-output.", "Mission accomplished! Results in nwg-output."],
        "stopped": ["Stopped. Tux is taking a break 🐧."],
        "vis_ninja": ["Ninja mode! Even I can't find you 🥷 ({score}/100)."],
        "vis_discreet": ["{score}/100: discreet, but your tail shows. Check the tips."],
        "vis_visible": ["{score}/100: you can be seen from afar. Check the tips table."],
        "vis_exposed": ["Well, golly! {score}/100: more exposed than a penguin on a beach. Check the tips."],
        "vulns_found": ["Careful! {count} known vulnerabilities, {exploits} with a public exploit. Patch those first."],
        "vulns_none": ["No known vulnerabilities for those versions. Nicely patched!"],
        "cleaned": ["Squeaky clean! Deleted {files} file(s)."],
        "scope_off": ["Scope check off: any IP works now. Only with permission 😉."],
        "scope_on": ["Scope check on: I only touch the networks on your list."],
    },
}


def say(lang: str, key: str, rng: random.Random | None = None, **values: object) -> str:
    lines = SAY.get(lang, SAY["es"]).get(key) or SAY["en"][key]
    return plain((rng or random).choice(lines).format(**values))


def plain(value: str) -> str:
    """Drop the invisible emoji variation selector: Tk measures it badly and it shifts the text."""
    return value.replace("️", "")


def text(lang: str, key: str, **values: object) -> str:
    table = TEXTS.get(lang, TEXTS["es"])
    return plain(table.get(key, TEXTS["en"].get(key, key)).format(**values))


# --- Logic shared with the tests -------------------------------------------------


def build_command(action: str, target: str, ai: str, lang: str, all_ports: bool, quick: bool,
                  latest_scan: Path | None) -> list[str] | str:
    """The nwg arguments for an action, or an error message to show instead."""
    base = [sys.executable, "-m", "networkografo", "--no-banner"]
    if action in {"ports", "firewall"} and not target:
        return "Write an IP or hostname in Target first."
    if action == "context":
        return base + ["context"]
    if action == "map":
        return base + ["map"] + ([target] if target else []) + (["--quick"] if quick else [])
    if action == "discover":
        return base + ["discover", target] if target else "Write a network (e.g. 192.168.56.0/24) in Target first."
    if action == "ports":
        args = base + ["ports", target, "--ai", ai, "--lang", lang]
        return args + (["--all-ports"] if all_ports else [])
    if action == "trace":
        return base + ["trace", target] if target else base + ["trace", "--internet"]
    if action == "firewall":
        return base + ["firewall", target]
    if action == "shodan":
        return base + ["shodan"] + ([target] if target else [])
    if action == "analyze":
        if not latest_scan:
            return "There is no saved scan yet: run 'Scan a host' first."
        return base + ["analyze", str(latest_scan), "--ai", ai, "--lang", lang]
    if action == "vulns":
        return base + ["vulns", target, "--ai", ai, "--lang", lang] if target else "Write an IP first."
    if action == "visibility":
        return base + ["visibility"]
    if action == "clean":
        return base + ["clean", "--yes"]
    if action == "doctor":
        return base + ["doctor"]
    return f"Unknown action {action}."


def reaction_for(action: str) -> str:
    """What the penguin does while an action runs."""
    return "working" if action in ("analyze", "doctor", "clean") else "scanning"


def is_alert(line: str) -> bool:
    return any(marker in line for marker in ALERT_MARKERS)


def summarize(lines: list[str], code: int, lang: str, rng: random.Random | None = None) -> tuple[str, str]:
    """(Tux's reaction, what Tux says) from a finished command's output."""
    output = "".join(lines)
    error = next((line[len("Error:"):].strip() for line in lines if line.startswith("Error:")), None)
    if code != 0 or error:
        return "alert", say(lang, "error", rng, message=error or f"exit code {code}")
    visibility = re.search(r"Visibility score: (\d+)/100 \((\w+)\)", output)
    if visibility:
        score, level = int(visibility.group(1)), visibility.group(2)
        return ("happy" if level in ("ninja", "discreet") else "alert"), say(lang, f"vis_{level}", rng, score=score)
    cleaned = re.search(r"Deleted (\d+) files", output)
    if cleaned:
        return "happy", say(lang, "cleaned", rng, files=int(cleaned.group(1)))
    known = re.search(r"Known vulnerabilities \((\d+)\)", output)
    if known:
        exploits = re.search(r"(\d+) have a public exploit", output)
        return "alert", say(lang, "vulns_found", rng, count=int(known.group(1)),
                            exploits=int(exploits.group(1)) if exploits else 0)
    if "No known vulnerabilities with CVSS" in output:
        return "happy", say(lang, "vulns_none", rng)
    critical = len(re.findall(r"│\s*CRITICAL\s*│", output))
    high = len(re.findall(r"│\s*HIGH\s*│", output))
    if critical or high:
        return "alert", say(lang, "findings", rng, critical=critical, high=high)
    verdicts = {"Firewall confirmed": ("alert", "firewall_yes", "firewall confirmado"),
                "Firewall likely": ("alert", "firewall_yes", "firewall probable"),
                "Possible firewall": ("happy", "firewall_maybe", "posible firewall"),
                "No firewall detected": ("happy", "firewall_no", "sin firewall")}
    for verdict, (mood, key, spanish) in verdicts.items():
        if verdict in output:
            shown = spanish.capitalize() if lang == "es" else verdict
            return mood, say(lang, key, rng, verdict=shown)
    cves = len(set(re.findall(r"CVE-\d{4}-\d+", output)))
    counted = re.search(r"│\s*(\d+)\s+CVE-", output)
    if counted:
        cves = max(cves, int(counted.group(1)))
    if cves:
        return "alert", say(lang, "cves", rng, count=cves)
    minor = {level: len(re.findall(rf"│\s*{level}\s*│", output)) for level in ("MEDIUM", "LOW", "INFO")}
    if sum(minor.values()):
        return "happy", say(lang, "minor", rng, total=sum(minor.values()), medium=minor["MEDIUM"],
                            low=minor["LOW"], info=minor["INFO"])
    if "Network map" in output or "Interactive map" in output:
        hosts = sum(int(n) for n in re.findall(r"^(\d+) live hosts\.", output, re.MULTILINE))
        return "happy", say(lang, "map", rng, hosts=hosts)
    return "happy", say(lang, "done", rng)


def mascot_path() -> Path | None:
    for folder in (PROJECT_ROOT / "assets", Path.cwd() / "assets"):
        for name in MASCOT_NAMES:
            if (folder / name).is_file():
                return folder / name
    return None


def _latest(folder: Path, pattern: str, since: float = 0) -> Path | None:
    files = [p for p in folder.glob(pattern) if p.stat().st_mtime >= since] if folder.is_dir() else []
    return max(files, key=lambda p: p.stat().st_mtime) if files else None


def _last_visibility() -> tuple[int | None, str | None]:
    latest = _latest(OUTPUT_DIR, "visibility-*.json")
    if not latest:
        return None, None
    try:
        data = json.loads(latest.read_text(encoding="utf-8"))
        return int(data["score"]), str(data["level"])
    except (OSError, ValueError, KeyError, TypeError):
        return None, None


def write_scope(allowed: list[str], excluded: list[str], path: Path = SCOPE_FILE) -> None:
    name = "my-scope"
    try:
        name = load_scope(path).name
    except ScopeError:
        pass
    quote = lambda items: ", ".join(f'"{item}"' for item in items)  # noqa: E731
    path.write_text(
        "# Networkografo only touches the networks listed here. Edited from the GUI.\n"
        f'name = "{name}"\nallowed = [{quote(allowed)}]\nexcluded = [{quote(excluded)}]\n',
        encoding="utf-8",
    )


def parse_networks(raw: str) -> tuple[list[str], str | None]:
    """Networks from a text box, one per line. Returns (networks, first invalid value)."""
    networks = []
    for value in (line.strip() for line in raw.replace(",", "\n").splitlines()):
        if not value:
            continue
        try:
            networks.append(str(ipaddress.ip_network(value, strict=False)))
        except ValueError:
            return networks, value
    return networks, None


# --- The penguin ------------------------------------------------------------------


class Penguin:
    """Tux: one animation per reaction, loaded from assets/tux/<reaction>.gif."""

    def __init__(self, root: tk.Tk, parent: tk.Widget) -> None:
        self.root = root
        self.animations: dict[str, tuple[list[tk.PhotoImage], list[int]]] = {}
        folder = next((d for d in PENGUIN_DIRS if (d / "idle.gif").is_file()), None)
        timing = {}
        if folder and (folder / "timing.json").is_file():
            try:
                timing = json.loads((folder / "timing.json").read_text(encoding="utf-8"))
            except ValueError:
                timing = {}
        for reaction in REACTIONS:
            if folder and (folder / f"{reaction}.gif").is_file():
                frames = _load_frames(folder / f"{reaction}.gif")
                if frames:
                    delays = timing.get(reaction) or [90] * len(frames)
                    self.animations[reaction] = (frames, [max(30, int(d)) for d in delays])
        self.label = tk.Label(parent, bg=BG)
        self.current, self.index, self.job, self.back_to_idle = "", 0, None, None

    @property
    def available(self) -> bool:
        return "idle" in self.animations

    def set(self, reaction: str, seconds: float | None = None) -> None:
        if reaction not in self.animations:
            reaction = "idle"
        if self.back_to_idle:
            self.root.after_cancel(self.back_to_idle)
            self.back_to_idle = None
        if seconds:
            self.back_to_idle = self.root.after(int(seconds * 1000), lambda: self.set("idle"))
        if reaction == self.current:
            return
        self.current, self.index = reaction, 0
        if self.job:
            self.root.after_cancel(self.job)
        self._tick()

    def _tick(self) -> None:
        frames, delays = self.animations[self.current]
        self.label.configure(image=frames[self.index])
        if len(frames) > 1:
            delay = delays[self.index % len(delays)]
            self.index = (self.index + 1) % len(frames)
            self.job = self.root.after(delay, self._tick)
        else:
            self.job = None


def _load_frames(path: Path) -> list[tk.PhotoImage]:
    frames, index = [], 0
    while True:
        try:
            frames.append(tk.PhotoImage(file=str(path), format=f"gif -index {index}"))
        except tk.TclError:
            return frames
        index += 1


# --- The window -------------------------------------------------------------------


class App:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.lang = settings.language()
        self.process: subprocess.Popen | None = None
        self.lines: queue.Queue[str | None] = queue.Queue()
        self.output_lines: list[str] = []
        self.started = 0.0
        self.action = "context"
        self.penguin: Penguin | None = None
        self.fallback_frames: list[tk.PhotoImage] = []
        root.title(f"Networkografo v{__version__}")
        root.configure(bg=BG)
        root.geometry("1320x840")
        root.minsize(1120, 700)
        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure("TCombobox", fieldbackground=CARD, background=CARD, foreground=ACCENT, arrowcolor=ACCENT,
                        insertcolor=ACCENT, bordercolor="#123d28", lightcolor=CARD, darkcolor=CARD)
        style.map("TCombobox", fieldbackground=[("readonly", CARD), ("!disabled", CARD)],
                  foreground=[("readonly", FG), ("!disabled", ACCENT)],
                  selectbackground=[("!disabled", CARD)], selectforeground=[("!disabled", ACCENT)])
        root.option_add("*TCombobox*Listbox.background", CARD)
        root.option_add("*TCombobox*Listbox.foreground", FG)
        root.option_add("*TCombobox*Listbox.selectBackground", ACCENT)
        root.option_add("*TCombobox*Listbox.selectForeground", BG)
        self.build()
        root.after(60, self._drain)

    def t(self, key: str, **values: object) -> str:
        return text(self.lang, key, **values)

    def tux(self, key: str, **values: object) -> str:
        return say(self.lang, key, **values)

    # --- layout -----------------------------------------------------------------

    def build(self) -> None:
        for child in self.root.winfo_children():
            child.destroy()
        self._header()
        body = tk.Frame(self.root, bg=BG)
        body.pack(fill="both", expand=True, padx=14, pady=(0, 12))
        self._actions(body)
        self._penguin_column(body)
        self._task(body)
        self.root.bind("<Return>", lambda _: self.run())
        self.select(self.action, speak=False)
        ready = self.scope_networks() or not settings.scope_enforced()
        self.say(self.tux("hello") if ready else self.tux("no_scope"))

    def _header(self) -> None:
        header = tk.Frame(self.root, bg=BG)
        header.pack(fill="x", padx=16, pady=(12, 10))
        brand = tk.Frame(header, bg=BG)
        brand.pack(side="left")
        tk.Label(brand, text="N W G", font=(MONO, 26, "bold"), fg=ACCENT, bg=BG).pack(side="left")
        words = tk.Frame(brand, bg=BG)
        words.pack(side="left", padx=14)
        tk.Label(words, text="N E T W O R K O G R A F O", font=(MONO, 12, "bold"), fg=CYAN, bg=BG).pack(anchor="w")
        tk.Label(words, text=self.t("subtitle"), font=(MONO, 9, "italic"), fg=DIM, bg=BG).pack(anchor="w")
        tk.Label(words, text=self.t("authorized"), font=(MONO, 9, "bold"), fg=RED, bg=BG).pack(anchor="w")

        right = tk.Frame(header, bg=BG)
        right.pack(side="right")
        tk.Label(right, text=self.t("language"), font=(TEXT, 9), fg=DIM, bg=BG).pack(side="right", padx=(6, 0))
        self.lang_box = ttk.Combobox(right, values=["es", "en"], width=4, state="readonly")
        self.lang_box.set(self.lang)
        self.lang_box.bind("<<ComboboxSelected>>", self._change_language)
        self.lang_box.pack(side="right")
        self._button(right, self.t("edit_scope"), self.edit_scope, fg=YELLOW).pack(side="right", padx=(6, 12))
        enforced = settings.scope_enforced()
        switch = self._button(right, self.t("scope.on" if enforced else "scope.off"), self.toggle_scope,
                              fg=ACCENT if enforced else YELLOW)
        switch.pack(side="right", padx=6)
        if enforced:  # with the check off, the switch already says so
            networks = self.scope_networks()
            shown = ", ".join(networks[:2]) + (f" +{len(networks) - 2}" if len(networks) > 2 else "")
            self.scope_label = tk.Label(right, font=(MONO, 10), bg=BG, fg=ACCENT if networks else YELLOW,
                                        text=shown or self.t("no_scope"))
            self.scope_label.pack(side="right")

    def _actions(self, parent: tk.Frame) -> None:
        column = tk.Frame(parent, bg=PANEL, highlightbackground="#123d28", highlightthickness=1)
        column.pack(side="left", fill="y", padx=(0, 12))
        tk.Label(column, text=self.t("actions"), font=(MONO, 10, "bold"), fg=ACCENT, bg=PANEL).pack(pady=(12, 8))
        self.action_cards: dict[str, tk.Frame] = {}
        for key, icon, _, _ in ACTIONS:
            card = tk.Frame(column, bg=PANEL, cursor="hand2")
            card.pack(fill="x", padx=8, pady=2)
            # The icon gets its own fixed-width cell so every title starts at the same column.
            mark = tk.Label(card, text=plain(icon), font=(TEXT, 12), fg=FG, bg=PANEL, width=3, anchor="center")
            mark.pack(side="left", padx=(6, 0), pady=6)
            title = tk.Label(card, text=self.t(key + ".title"), font=(TEXT, 11), fg=FG, bg=PANEL,
                             anchor="w", padx=4, pady=8, width=24)
            title.pack(side="left", fill="x")
            for widget in (card, mark, title):
                widget.bind("<Button-1>", lambda _, k=key: self.select(k))
                widget.bind("<Double-Button-1>", lambda _, k=key: (self.select(k), self.run()))
            self.action_cards[key] = card

    def _task(self, parent: tk.Frame) -> None:
        middle = tk.Frame(parent, bg=BG)
        middle.pack(side="left", fill="both", expand=True)

        task = tk.Frame(middle, bg=PANEL, highlightbackground="#123d28", highlightthickness=1)
        task.pack(fill="x")
        self.task_title = tk.Label(task, font=(TEXT, 16, "bold"), fg=ACCENT, bg=PANEL, anchor="w")
        self.task_title.pack(fill="x", padx=16, pady=(12, 0))
        self.task_desc = tk.Label(task, font=(TEXT, 10), fg=FG, bg=PANEL, anchor="w", justify="left",
                                  wraplength=620)
        self.task_desc.pack(fill="x", padx=16, pady=(2, 10))

        self.target_row = tk.Frame(task, bg=PANEL)
        self.target_row.pack(fill="x", padx=16)
        tk.Label(self.target_row, text=self.t("target"), font=(TEXT, 10, "bold"), fg=DIM, bg=PANEL).pack(anchor="w")
        recent = settings.load().get("recent_targets", [])
        self.target = ttk.Combobox(self.target_row, values=recent, font=(MONO, 13))
        self.target.pack(fill="x", pady=(2, 2))
        self.target_hint = tk.Label(self.target_row, font=(TEXT, 9), fg=DIM, bg=PANEL, anchor="w")
        self.target_hint.pack(fill="x")

        self.options_row = tk.Frame(task, bg=PANEL)
        self.options_row.pack(fill="x", padx=16, pady=(8, 0))
        self.ai_frame = tk.Frame(self.options_row, bg=PANEL)
        tk.Label(self.ai_frame, text=self.t("ai"), font=(TEXT, 10, "bold"), fg=DIM, bg=PANEL).pack(side="left")
        self.ai_labels = {self.t(f"ai_{v}"): v for v in ("off", "auto", "ollama", "claude")}
        self.ai = ttk.Combobox(self.ai_frame, values=list(self.ai_labels), width=28, state="readonly")
        self.ai.set(self.t("ai_auto"))
        self.ai.pack(side="left", padx=8)
        self.all_ports = tk.BooleanVar()
        self.quick = tk.BooleanVar()
        self.all_ports_box = self._check(self.options_row, self.t("all_ports"), self.all_ports)
        self.quick_box = self._check(self.options_row, self.t("quick"), self.quick)

        buttons = tk.Frame(task, bg=PANEL)
        buttons.pack(fill="x", padx=16, pady=14)
        self.run_button = tk.Button(buttons, text=self.t("run"), font=(MONO, 13, "bold"), fg=BG, bg=ACCENT,
                                    activebackground=CYAN, activeforeground=BG, relief="flat", padx=26, pady=8,
                                    cursor="hand2", command=self.run)
        self.run_button.pack(side="left")
        self.stop_button = self._button(buttons, self.t("stop"), self.stop, fg=RED)
        self.stop_button.configure(state="disabled")
        self.stop_button.pack(side="left", padx=10)

        console_head = tk.Frame(middle, bg=BG)
        console_head.pack(fill="x", pady=(12, 2))
        tk.Label(console_head, text=self.t("console"), font=(MONO, 9, "bold"), fg=DIM, bg=BG).pack(side="left")
        self._button(console_head, self.t("clear"), self.clear, fg=DIM).pack(side="right")
        self.output = scrolledtext.ScrolledText(middle, font=(MONO, 10), fg=FG, bg="#020503", relief="flat",
                                                wrap="none", insertbackground=ACCENT,
                                                highlightbackground="#123d28", highlightthickness=1)
        self.output.pack(fill="both", expand=True)
        self.output.tag_configure("cmd", foreground=CYAN)
        self.output.tag_configure("bad", foreground=RED)
        self.output.tag_configure("good", foreground=ACCENT)

    def _penguin_column(self, parent: tk.Frame) -> None:
        column = tk.Frame(parent, bg=BG, width=300)
        column.pack(side="right", fill="y", padx=(12, 0))
        column.pack_propagate(False)

        bubble = tk.Frame(column, bg=CARD, highlightbackground=ACCENT, highlightthickness=2)
        bubble.pack(fill="x", pady=(4, 0))
        self.bubble = tk.Label(bubble, font=(TEXT, 11), fg=FG, bg=CARD, wraplength=260, justify="left",
                               anchor="w", padx=12, pady=10)
        self.bubble.pack(fill="x")
        tail = tk.Canvas(column, width=300, height=18, bg=BG, highlightthickness=0)
        tail.pack()
        tail.create_polygon(130, 0, 170, 0, 150, 16, fill=CARD, outline=ACCENT, width=2)
        tail.create_line(132, 1, 168, 1, fill=CARD, width=3)

        holder = tk.Frame(column, bg=BG)
        holder.pack()
        penguin = Penguin(self.root, holder)
        if penguin.available:
            self.penguin = penguin
            penguin.label.pack()
            tk.Label(holder, text=self.t("tux"), font=(MONO, 10, "bold"), fg=ACCENT, bg=BG).pack()
            penguin.set("idle")
        else:
            self._fallback_art(holder)

        card = tk.Frame(column, bg=PANEL, highlightbackground="#123d28", highlightthickness=1)
        card.pack(fill="x", pady=(10, 0))
        tk.Label(card, text=self.t("vis.title"), font=(MONO, 10, "bold"), fg=DIM, bg=PANEL).pack(anchor="w", padx=10,
                                                                                                 pady=(8, 0))
        row = tk.Frame(card, bg=PANEL)
        row.pack(fill="x", padx=10, pady=(0, 8))
        self.vis_value = tk.Label(row, font=(MONO, 18, "bold"), fg=DIM, bg=PANEL)
        self.vis_value.pack(side="left")
        self._button(row, self.t("vis.measure"), lambda: self.run("visibility"), fg=CYAN).pack(side="right")
        self._show_visibility(*_last_visibility())

        results = tk.Frame(column, bg=BG)
        results.pack(fill="x", side="bottom", pady=(10, 0))
        self.open_map = self._button(results, self.t("open_map"), lambda: self._open("map-*.html"), fg=CYAN)
        self.open_report = self._button(results, self.t("open_report"), lambda: self._open("report-*.md"), fg=CYAN)
        self.open_folder = self._button(results, self.t("open_folder"), self._open_folder, fg=CYAN)
        self.clean_button = self._button(results, self.t("clean_button"), self.clean_history, fg=YELLOW)
        for button in (self.open_map, self.open_report, self.open_folder, self.clean_button):
            button.pack(fill="x", pady=2)
        self._refresh_result_buttons()

    def _fallback_art(self, parent: tk.Frame) -> None:
        path = mascot_path()
        if path:
            self.fallback_frames = _load_frames(path)
            if self.fallback_frames:
                tk.Label(parent, image=self.fallback_frames[0], bg=BG).pack()
                return
        canvas = tk.Canvas(parent, width=240, height=170, bg=BG, highlightthickness=0)
        canvas.pack()
        canvas.create_oval(30, 30, 140, 140, outline=ACCENT, width=2)
        for dy in (-33, 0, 33):
            canvas.create_line(36, 85 + dy, 134, 85 + dy, fill=DIM)
        canvas.create_oval(62, 30, 108, 140, outline=DIM)
        canvas.create_oval(100, 22, 200, 122, outline=CYAN, width=4, fill=PANEL)
        canvas.create_line(108, 72, 192, 72, fill=CYAN)
        canvas.create_line(150, 30, 150, 114, fill=CYAN)
        canvas.create_text(150, 72, text="(@)", fill=RED, font=(MONO, 10, "bold"))
        canvas.create_line(188, 112, 232, 160, fill=YELLOW, width=9)

    def _button(self, parent: tk.Widget, label: str, command, fg: str = FG) -> tk.Button:
        return tk.Button(parent, text=label, font=(TEXT, 10), fg=fg, bg=PANEL, activebackground=CARD,
                         activeforeground=ACCENT, relief="flat", padx=10, pady=5, cursor="hand2", command=command)

    def _check(self, parent: tk.Widget, label: str, var: tk.BooleanVar) -> tk.Checkbutton:
        return tk.Checkbutton(parent, text=label, variable=var, font=(TEXT, 10), fg=FG, bg=PANEL, selectcolor=BG,
                              activebackground=PANEL, activeforeground=ACCENT)

    # --- interaction ------------------------------------------------------------

    def select(self, key: str, speak: bool = True) -> None:
        if self.process:
            return
        self.action = key
        for name, card in self.action_cards.items():
            color = CARD if name == key else PANEL
            card.configure(bg=color, highlightbackground=ACCENT if name == key else PANEL,
                           highlightthickness=1 if name == key else 0)
            for child in card.winfo_children():
                child.configure(bg=color, fg=ACCENT if name == key else FG)
        _, _, needs, options = next(a for a in ACTIONS if a[0] == key)
        self.task_title.configure(text=self.t(f"{key}.title"))
        self.task_desc.configure(text=self.t(f"{key}.desc"))

        if needs == "none":
            self.target_row.pack_forget()
        else:
            self.target_row.pack(fill="x", padx=16, before=self.options_row)
            example = self.t(f"{key}.example")
            rule = self.t("needs_required") if needs in ("host", "network") else \
                self.t("needs_optional", empty=self.t("map.empty_off" if key == "map" and not
                                                      settings.scope_enforced() else f"{key}.empty"))
            self.target_hint.configure(text=f"{rule}  {self.t('example')}: {example}")
        for widget, name in ((self.ai_frame, "ai"), (self.all_ports_box, "all_ports"), (self.quick_box, "quick")):
            if name in options:
                widget.pack(side="left", padx=(0, 18))
            else:
                widget.pack_forget()
        if speak:
            self.say(self.tux("pick", title=self.t(f"{key}.title"), desc=self.t(f"{key}.desc")))

    def run(self, action: str | None = None) -> None:
        if self.process:
            return
        key = action or self.action
        _, _, needs, _ = next(a for a in ACTIONS + HIDDEN_ACTIONS if a[0] == key)
        target = self.target.get().strip() if needs != "none" else ""
        if needs in ("host", "network") and not target:
            self.say(self.tux("need_target", example=self.t(f"{key}.example")), "alert", 4)
            self.target.focus_set()
            return
        ai = self.ai_labels.get(self.ai.get(), "auto")
        latest = _latest(OUTPUT_DIR, "ports-*.json")
        if key == "analyze" and not latest:
            self.say(self.tux("no_scan"), "alert", 4)
            return
        if ai == "claude" and key in ("ports", "analyze") and not messagebox.askyesno("Claude", self.t("claude.ask")):
            return
        command = build_command(key, target, ai, self.lang, self.all_ports.get(), self.quick.get(), latest)
        if isinstance(command, str):
            self.say(command, "alert", 4)
            return
        if ai == "claude" and key in ("ports", "analyze"):
            command.append("--yes")
        if target:
            self._remember(target)

        self.output_lines = []
        self.started = time.time()
        self._write("\n$ nwg " + " ".join(command[4:]) + "\n", "cmd")
        self._busy(True)
        self.say(self.tux("running", what=self.t(f"{key}.title") + (f" → {target}" if target else "")),
                 reaction_for(key))
        env = {**os.environ, "COLUMNS": "130", "NO_COLOR": "1", "PYTHONIOENCODING": "utf-8"}
        flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
        self.process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                        stdin=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace",
                                        env=env, creationflags=flags)
        threading.Thread(target=self._read, daemon=True).start()

    def stop(self) -> None:
        if self.process:
            self.process.terminate()
            self.stopped = True

    def say(self, message: str, reaction: str | None = None, seconds: float | None = None) -> None:
        self.bubble.configure(text=message)
        if self.penguin and reaction:
            self.penguin.set(reaction, seconds)

    def clear(self) -> None:
        self.output.delete("1.0", "end")

    def edit_scope(self) -> None:
        dialog = tk.Toplevel(self.root, bg=PANEL)
        dialog.title(self.t("scope.title"))
        dialog.geometry("520x470")
        dialog.transient(self.root)
        dialog.grab_set()
        tk.Label(dialog, text=self.t("scope.help"), font=(TEXT, 10), fg=FG, bg=PANEL, wraplength=480,
                 justify="left").pack(padx=16, pady=(14, 8), anchor="w")
        try:
            scope = load_scope(SCOPE_FILE)
            allowed, excluded = [str(n) for n in scope.allowed], [str(n) for n in scope.excluded]
        except ScopeError:
            allowed, excluded = [], []
        boxes = []
        for label, values, height in ((self.t("scope.allowed"), allowed, 8), (self.t("scope.excluded"), excluded, 4)):
            tk.Label(dialog, text=label, font=(TEXT, 10, "bold"), fg=ACCENT, bg=PANEL).pack(padx=16, anchor="w")
            box = tk.Text(dialog, height=height, font=(MONO, 11), fg=ACCENT, bg=BG, insertbackground=ACCENT,
                          relief="flat")
            box.insert("1.0", "\n".join(values))
            box.pack(fill="x", padx=16, pady=(2, 10))
            boxes.append(box)

        def save() -> None:
            allowed_new, bad = parse_networks(boxes[0].get("1.0", "end"))
            excluded_new, bad_excluded = parse_networks(boxes[1].get("1.0", "end"))
            if bad or bad_excluded:
                messagebox.showerror(self.t("scope.title"), self.t("scope.invalid", value=bad or bad_excluded),
                                     parent=dialog)
                return
            if not allowed_new:
                messagebox.showerror(self.t("scope.title"), self.t("scope.empty"), parent=dialog)
                return
            write_scope(allowed_new, excluded_new)
            dialog.destroy()
            self.build()

        def use_my_network() -> None:
            local_ip = primary_local_ip()
            if local_ip:
                network = local_network(local_ip)
                if network not in boxes[0].get("1.0", "end"):
                    current = boxes[0].get("1.0", "end").strip()
                    boxes[0].delete("1.0", "end")
                    boxes[0].insert("1.0", (current + "\n" if current else "") + network)

        row = tk.Frame(dialog, bg=PANEL)
        row.pack(fill="x", padx=16, pady=6)
        self._button(row, self.t("scope.my_network"), use_my_network, fg=CYAN).pack(side="left")
        tk.Button(row, text=self.t("scope.save"), font=(TEXT, 10, "bold"), fg=BG, bg=ACCENT, relief="flat",
                  padx=16, pady=4, command=save).pack(side="right")
        self._button(row, self.t("scope.cancel"), dialog.destroy, fg=DIM).pack(side="right", padx=8)

    def toggle_scope(self) -> None:
        if settings.scope_enforced():
            if not messagebox.askyesno(self.t("scope.title"), self.t("scope.disable_ask")):
                return
            settings.save({"scope_enforced": False})
            message = "scope_off"
        else:
            settings.save({"scope_enforced": True})
            message = "scope_on"
        self.build()
        self.say(self.tux(message), "alert" if message == "scope_off" else "happy", 5)

    def clean_history(self) -> None:
        if self.process or not messagebox.askyesno(self.t("clean.title"), self.t("clean.ask")):
            return
        self.run("clean")

    def _show_visibility(self, score: int | None, level: str | None) -> None:
        if score is None or level is None:
            self.vis_value.configure(text=self.t("vis.none"), fg=DIM, font=(MONO, 11))
            return
        color = {"ninja": ACCENT, "discreet": ACCENT, "visible": YELLOW, "exposed": RED}.get(level, FG)
        self.vis_value.configure(text=f"{score}/100 · {self.t('vis.' + level)}", fg=color, font=(MONO, 14, "bold"))

    def scope_networks(self) -> list[str]:
        try:
            return [str(n) for n in load_scope(SCOPE_FILE).allowed]
        except ScopeError:
            return []

    # --- internals --------------------------------------------------------------

    def _change_language(self, _event=None) -> None:
        self.lang = self.lang_box.get()
        settings.save({"lang": self.lang})
        self.build()

    def _remember(self, target: str) -> None:
        recent = [target] + [t for t in settings.load().get("recent_targets", []) if t != target]
        settings.save({"recent_targets": recent[:10]})
        self.target.configure(values=recent[:10])

    def _open(self, pattern: str) -> None:
        latest = _latest(OUTPUT_DIR, pattern)
        if latest:
            webbrowser.open(latest.resolve().as_uri())
        else:
            self.say(self.t("nothing_to_open"), "alert", 3)

    def _open_folder(self) -> None:
        OUTPUT_DIR.mkdir(exist_ok=True)
        webbrowser.open(OUTPUT_DIR.resolve().as_uri())

    def _refresh_result_buttons(self) -> None:
        self.open_map.configure(state="normal" if _latest(OUTPUT_DIR, "map-*.html") else "disabled")
        self.open_report.configure(state="normal" if _latest(OUTPUT_DIR, "report-*.md") else "disabled")

    def _read(self) -> None:
        process = self.process
        assert process and process.stdout
        for line in process.stdout:
            self.lines.put(line)
        process.wait()
        self.lines.put(None)

    def _drain(self) -> None:
        try:
            while True:
                line = self.lines.get_nowait()
                if line is None:
                    self._finished()
                else:
                    self.output_lines.append(line)
                    if self.penguin and "Analyzing with" in line:
                        self.penguin.set("working")
                    self._write(line, "bad" if line.startswith("Error:") else None)
        except queue.Empty:
            pass
        self.root.after(60, self._drain)

    def _finished(self) -> None:
        code = self.process.returncode if self.process else 0
        stopped = getattr(self, "stopped", False)
        self.process, self.stopped = None, False
        self._busy(False)
        self._refresh_result_buttons()
        if stopped:
            self._write("\n[stopped]\n", "bad")
            self.say(self.tux("stopped"), "idle")
            return
        mood, message = summarize(self.output_lines, code, self.lang)
        measured = re.search(r"Visibility score: (\d+)/100 \((\w+)\)", "".join(self.output_lines))
        if measured:
            self._show_visibility(int(measured.group(1)), measured.group(2))
        self._write("\n✔ done\n" if code == 0 else f"\n✖ exit code {code}\n", "good" if code == 0 else "bad")
        self.say(message, mood, 8)

    def _write(self, line: str, tag: str | None = None) -> None:
        self.output.insert("end", line, tag or ())
        self.output.see("end")

    def _busy(self, busy: bool) -> None:
        self.run_button.configure(state="disabled" if busy else "normal", bg=DIM if busy else ACCENT)
        self.stop_button.configure(state="normal" if busy else "disabled")


def run_gui() -> None:
    if sys.platform == "win32":
        try:  # sharp text on scaled Windows screens instead of a blurry, stretched window
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except (AttributeError, OSError):
            pass
    root = tk.Tk()
    App(root)
    root.mainloop()
