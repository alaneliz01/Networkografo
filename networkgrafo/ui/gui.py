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
import subprocess
import sys
import threading
import time
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import font as tkfont
from tkinter import messagebox, scrolledtext, ttk

from networkgrafo import __version__

from networkgrafo.core import settings
from networkgrafo.ui import tux_sprite
from networkgrafo.ui.views import GeoView, TopologyView, describe_geo, describe_topology, history
from networkgrafo.recon.context import primary_local_ip
from networkgrafo.core.scope import ScopeError, load_scope, local_network

BG, PANEL, CARD, FG, DIM, ACCENT, CYAN, RED, YELLOW = (
    "#050a07", "#0b1410", "#0f1d16", "#b9f6ca", "#5f9c7a", "#00ff9c", "#00e5ff", "#ff5252", "#ffd54a")
MONO = "Consolas"
TEXT = "Segoe UI" if sys.platform == "win32" else "DejaVu Sans"
SCOPE_FILE = Path("scope.toml")
OUTPUT_DIR = Path("nwg-output")
PROJECT_ROOT = Path(__file__).resolve().parents[2]
TUX_SCALE = 4
MAP_FILES, GEO_FILES = "map-[0-9]*.json", "geo-[0-9]*.json"
REACTIONS = ("idle", "scanning", "working", "drinking", "happy", "alert", "error", "judging")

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
    ("geo", "📍", "optional", ()),
    ("visibility", "👁", "none", ()),
    ("analyze", "🔁", "none", ("ai",)),
    ("doctor", "🩺", "none", ()),
]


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
        "open_topo": "🕸 Topología", "open_geo": "🌍 Mapa", "open_report": "📄 Reporte", "open_folder": "📂 Resultados",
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
        "geo.title": "¿Dónde está?",
        "geo.desc": "Ubica en un mapa mundial dónde estás tú y dónde están IPs públicas o dominios, con la ruta de tu último trace. Pasivo y gratis.",
        "geo.example": "scanme.nmap.org", "geo.empty": "tú y las IPs públicas de tus resultados",
        "analyze.title": "Re-analizar el último escaneo",
        "analyze.desc": "Vuelve a pasar reglas e IA sobre tu último escaneo de puertos, sin escanear.",
        "doctor.title": "Revisar mi equipo", "doctor.desc": "Revisa si tienes Nmap, Ollama, Claude, Shodan y alcance.",
        "vulns.title": "Buscar vulnerabilidades",
        "vulns.desc": "Cruza la versión de cada servicio con CVEs y exploits públicos conocidos (vulners) y te dice "
                      "qué cambió desde el último escaneo de ese equipo.", "vulns.example": "192.168.1.20",
        "visibility.title": "¿Qué tan visible soy?",
        "visibility.desc": "Mide qué tan expuesto e identificable eres: VPN, proxy, firewall, servicios abiertos, "
                           "NAT, IPv6, nombre del equipo y qué ve internet de tu IP pública.",
        "vis.title": "👁 Tu visibilidad", "vis.none": "sin medir", "vis.measure": "Medir",
        "vis.ninja": "Ninja", "vis.discreet": "Discreto", "vis.visible": "Visible", "vis.exposed": "Muy expuesto",
        "vis.vpn": "VPN", "vis.proxy": "Proxy", "vis.fw": "Firewall", "vis.dns": "DNS", "vis.no_vpn": "ninguna",
        "vis.no_proxy": "ninguno", "vis.fw_on": "activo", "vis.fw_off": "apagado",
        "scope.title": "Alcance autorizado",
        "scope.help": "Una red o IP por línea (ej. 192.168.1.0/24 o 10.0.0.5). Solo redes tuyas o con permiso "
                      "por escrito.",
        "scope.allowed": "Redes permitidas", "scope.excluded": "Nunca tocar (opcional)",
        "scope.save": "Guardar", "scope.cancel": "Cancelar", "scope.invalid": "No es una red válida: {value}",
        "scope.empty": "Agrega al menos una red permitida.",
        "scope.on": "🔒 Alcance: activado", "scope.off": "🔓 Alcance: desactivado", "scope.any": "cualquier objetivo",
        "scope.disable_ask": "Al desactivar el alcance, Networkgrafo acepta cualquier IP o red. Cada uso queda "
                             "en la bitácora. Úsalo solo en redes tuyas o con permiso por escrito. ¿Desactivar?",
        "scope.my_network": "📍 Usar mi red actual", "map.empty_off": "tu red actual", "tux": "Tux 🐧",
        "claude.ask": "Claude es un servicio de pago en la nube. Las IPs, MACs y nombres se reemplazan por "
                      "etiquetas antes de enviar. ¿Enviar el escaneo anonimizado?",
        "nothing_to_open": "Todavía no hay nada que abrir.",
        "tab.out": "SALIDA", "tab.topo": "🕸 TOPOLOGÍA", "tab.geo": "🌍 MAPA", "fit": "⟳ Ajustar",
        "history": "🕘 Historial", "history.none": "sin historial todavía",
        "png": "💾 PNG", "png_saved": "Guardé la topología en {path}",
        "topo.help": "Clic en un equipo = sus detalles · arrastra para mover · rueda = zoom",
        "geo.help": "Clic en un punto = detalles · arrastra para moverte · rueda o +/− = zoom",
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
        "open_topo": "🕸 Topology", "open_geo": "🌍 Map", "open_report": "📄 Report", "open_folder": "📂 Results",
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
        "geo.title": "Where is it?",
        "geo.desc": "Shows on a world map where you are and where public IPs or domains are, with the route of your last trace. Passive and free.",
        "geo.example": "scanme.nmap.org", "geo.empty": "you and the public IPs in your results",
        "analyze.title": "Re-analyze the last scan",
        "analyze.desc": "Runs the rules and AI again on your last port scan, without scanning.",
        "doctor.title": "Check my setup", "doctor.desc": "Checks Nmap, Ollama, Claude, Shodan and your scope.",
        "vulns.title": "Find vulnerabilities",
        "vulns.desc": "Matches each service version with known CVEs and public exploits (vulners) and tells you what "
                      "changed since that device's last scan.", "vulns.example": "192.168.1.20",
        "visibility.title": "How visible am I?",
        "visibility.desc": "Measures how exposed and identifiable you are: VPN, proxy, firewall, open services, NAT, "
                           "IPv6, device name and what the internet sees of your public IP.",
        "vis.title": "👁 Your visibility", "vis.none": "not measured", "vis.measure": "Measure",
        "vis.ninja": "Ninja", "vis.discreet": "Discreet", "vis.visible": "Visible", "vis.exposed": "Very exposed",
        "vis.vpn": "VPN", "vis.proxy": "Proxy", "vis.fw": "Firewall", "vis.dns": "DNS", "vis.no_vpn": "none",
        "vis.no_proxy": "none", "vis.fw_on": "on", "vis.fw_off": "off",
        "scope.title": "Authorized scope",
        "scope.help": "One network or IP per line (e.g. 192.168.1.0/24 or 10.0.0.5). Only networks you own or "
                      "have written permission to test.",
        "scope.allowed": "Allowed networks", "scope.excluded": "Never touch (optional)",
        "scope.save": "Save", "scope.cancel": "Cancel", "scope.invalid": "Not a valid network: {value}",
        "scope.empty": "Add at least one allowed network.",
        "scope.on": "🔒 Scope check: on", "scope.off": "🔓 Scope check: off", "scope.any": "any target",
        "scope.disable_ask": "With the scope check off, Networkgrafo accepts any IP or network. Every run is "
                             "logged. Use it only on networks you own or have written permission to test. Turn it off?",
        "scope.my_network": "📍 Use my current network", "map.empty_off": "your current network", "tux": "Tux 🐧",
        "claude.ask": "Claude is a paid cloud service. IPs, MACs and hostnames are replaced with placeholders "
                      "before sending. Send the anonymized scan?",
        "nothing_to_open": "Nothing to open yet.",
        "tab.out": "OUTPUT", "tab.topo": "🕸 TOPOLOGY", "tab.geo": "🌍 MAP", "fit": "⟳ Fit",
        "history": "🕘 History", "history.none": "no history yet",
        "png": "💾 PNG", "png_saved": "Topology saved to {path}",
        "topo.help": "Click a device = its details · drag to move · wheel = zoom",
        "geo.help": "Click a point = details · drag to move · wheel or +/− = zoom",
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
        "need_target": ["¿Y el objetivo? 🤨 Así no se puede, compa. Escribe algo como {example}.",
                        "¿Escanear... la nada? 🤨 Te estoy juzgando. Escribe algo como {example}.",
                        "Mmm. Sin objetivo no hay paraíso. Prueba con {example}."],
        "no_scan": ["¿Re-analizar qué? 🤨 Todavía no hay escaneo. Primero usa 'Escanear un equipo'."],
        "running": ["Sacando la lupa... {what}", "Echando un vistazo... {what}", "Tux en acción: {what}",
                    "Patitas a la obra: {what}"],
        "ai": ["La IA está pensando... y yo tomando agua como loco 💧. Esta cosa tiene sed.",
               "Analizando con IA. Cada respuesta cuesta su vasito de agua 💧, glu glu glu.",
               "La IA piensa, yo me hidrato por los dos 💧."],
        "error": ["¡Error! Se me trabó la laptop 💥: {message}", "Uy, algo tronó: {message}",
                  "Esto no estaba en el plan 😵: {message}"],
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
        "map": ["¡Tierra a la vista! {hosts} equipos en el radar. Míralos en la pestaña 🕸 Topología.",
                "¡Mapa listo! {hosts} equipos mapeados. Está en la pestaña 🕸 Topología."],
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
        "geo": ["¡Te encontré! Andas por {city}, {country}. Míralo en la pestaña 🌍 Mapa.",
                "Según el radar estás en {city}, {country}. Está en la pestaña 🌍 Mapa."],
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
        "need_target": ["And the target? 🤨 I'm judging you. Type something like {example}.",
                        "Scan... nothing? 🤨 Type something like {example}."],
        "no_scan": ["Re-analyze what? 🤨 There is no saved scan yet. Use 'Scan a device' first."],
        "running": ["Magnifier out... {what}", "Taking a look... {what}", "Tux in action: {what}"],
        "ai": ["The AI is thinking... and I'm chugging water 💧. This thing is thirsty.",
               "AI at work. Every answer costs a glass of water 💧, glug glug."],
        "error": ["Error! My laptop froze 💥: {message}", "Something broke: {message}"],
        "findings": ["Holy smokes! {critical} critical and {high} high. This needs a report.",
                     "Heads up! {critical} critical and {high} high. Check the table."],
        "firewall_yes": ["Well, golly! This one has a firewall. {verdict}.",
                         "There's a wall of fire in the way! {verdict}.",
                         "Someone did their homework here: {verdict}."],
        "firewall_maybe": ["Hmm... smells like a firewall, but I can't swear to it. {verdict}."],
        "firewall_no": ["No firewall in sight. The road is open! (not always good news)."],
        "cves": ["Whoa! Shodan sees {count} known CVEs. Confirm them before reporting."],
        "minor": ["All calm: {total} minor finding(s) ({medium} medium, {low} low, {info} info)."],
        "map": ["Land ho! {hosts} devices on the radar. See them in the 🕸 Topology tab.",
                "Map ready! {hosts} devices mapped. It is in the 🕸 Topology tab."],
        "done": ["Done! Everything was saved in nwg-output.", "Mission accomplished! Results in nwg-output."],
        "stopped": ["Stopped. Tux is taking a break 🐧."],
        "vis_ninja": ["Ninja mode! Even I can't find you 🥷 ({score}/100)."],
        "vis_discreet": ["{score}/100: discreet, but your tail shows. Check the tips."],
        "vis_visible": ["{score}/100: you can be seen from afar. Check the tips table."],
        "vis_exposed": ["Well, golly! {score}/100: more exposed than a penguin on a beach. Check the tips."],
        "vulns_found": ["Careful! {count} known vulnerabilities, {exploits} with a public exploit. Patch those first."],
        "vulns_none": ["No known vulnerabilities for those versions. Nicely patched!"],
        "geo": ["Found you! You are around {city}, {country}. See the 🌍 Map tab."],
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
    base = [sys.executable, "-m", "networkgrafo", "--no-banner"]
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
    if action == "geo":
        return base + ["geo"] + target.replace(",", " ").split()
    if action == "analyze":
        if not latest_scan:
            return "There is no saved scan yet: run 'Scan a host' first."
        return base + ["analyze", str(latest_scan), "--ai", ai, "--lang", lang]
    if action == "vulns":
        return base + ["vulns", target, "--ai", ai, "--lang", lang] if target else "Write an IP first."
    if action == "visibility":
        return base + ["visibility"]
    if action == "doctor":
        return base + ["doctor"]
    return f"Unknown action {action}."


def reaction_for(action: str) -> str:
    """What the penguin does while an action runs."""
    return {"analyze": "drinking", "doctor": "working"}.get(action, "scanning")


def summarize(summary: dict, code: int, lang: str, rng: random.Random | None = None) -> tuple[str, str]:
    """(Tux's reaction, what Tux says) from the hidden summary a command prints when it finishes."""
    error = summary.get("error")
    if code != 0 or error:
        return "error", say(lang, "error", rng, message=error or f"exit code {code}")
    visibility = summary.get("visibility")
    if visibility:
        level = visibility.get("level", "visible")
        mood = "happy" if level in ("ninja", "discreet") else "alert"
        return mood, say(lang, f"vis_{level}", rng, score=visibility.get("score", 0))
    vulns = summary.get("vulns")
    if vulns and vulns.get("count"):
        return "alert", say(lang, "vulns_found", rng, count=vulns["count"], exploits=vulns.get("exploits", 0))
    findings = summary.get("findings") or {}
    critical, high = findings.get("critical", 0), findings.get("high", 0)
    if critical or high:
        return "alert", say(lang, "findings", rng, critical=critical, high=high)
    verdict = summary.get("firewall")
    if verdict:
        names = {"strong": ("Firewall confirmed", "Firewall confirmado"), "likely": ("Firewall likely",
                                                                                    "Firewall probable"),
                 "possible": ("Possible firewall", "Posible firewall"), "none": ("No firewall", "Sin firewall")}
        key = {"strong": "firewall_yes", "likely": "firewall_yes", "possible": "firewall_maybe",
               "none": "firewall_no"}[verdict]
        english, spanish = names[verdict]
        mood = "alert" if verdict in ("strong", "likely") else "happy"
        return mood, say(lang, key, rng, verdict=spanish if lang == "es" else english)
    if summary.get("cves"):
        return "alert", say(lang, "cves", rng, count=summary["cves"])
    if vulns is not None:
        return "happy", say(lang, "vulns_none", rng)
    minor = {level: findings.get(level, 0) for level in ("medium", "low", "info")}
    if sum(minor.values()):
        return "happy", say(lang, "minor", rng, total=sum(minor.values()), medium=minor["medium"], low=minor["low"],
                            info=minor["info"])
    geo = summary.get("geo")
    if geo:
        return "happy", say(lang, "geo", rng, city=geo.get("city") or "?", country=geo.get("country") or "?")
    if "map_hosts" in summary:
        return "happy", say(lang, "map", rng, hosts=summary["map_hosts"])
    return "happy", say(lang, "done", rng)


def _latest(folder: Path, pattern: str, since: float = 0) -> Path | None:
    files = [p for p in folder.glob(pattern) if p.stat().st_mtime >= since] if folder.is_dir() else []
    return max(files, key=lambda p: p.stat().st_mtime) if files else None


def _last_visibility() -> dict | None:
    """The last saved visibility measurement, in the same shape as the command's summary."""
    latest = _latest(OUTPUT_DIR, "visibility-*.json")
    if not latest:
        return None
    try:
        data = json.loads(latest.read_text(encoding="utf-8"))
        facts = data.get("facts", {})
        return {"score": int(data["score"]), "level": str(data["level"]), "vpn": facts.get("vpn_interfaces", []),
                "proxy": facts.get("proxies", {}), "firewall": facts.get("firewall_enabled"),
                "dns": facts.get("dns_servers", [])[:1]}
    except (OSError, ValueError, KeyError, TypeError):
        return None


def write_scope(allowed: list[str], excluded: list[str], path: Path = SCOPE_FILE) -> None:
    name = "my-scope"
    try:
        name = load_scope(path).name
    except ScopeError:
        pass
    quote = lambda items: ", ".join(f'"{item}"' for item in items)  # noqa: E731
    path.write_text(
        "# Networkgrafo only touches the networks listed here. Edited from the GUI.\n"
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
    """Tux: original pixel art (tux_sprite.py), one animation per reaction."""

    def __init__(self, root: tk.Tk, parent: tk.Widget) -> None:
        self.root = root
        self.animations: dict[str, tuple[list[tk.PhotoImage], list[int]]] = {}
        for reaction in REACTIONS:
            images, delays = [], []
            for rows, delay in tux_sprite.frames(reaction):
                image = tk.PhotoImage(width=len(rows[0]) * TUX_SCALE, height=len(rows) * TUX_SCALE)
                image.put(tux_sprite.photo_rows(rows, TUX_SCALE, BG))
                images.append(image)
                delays.append(delay)
            self.animations[reaction] = (images, delays)
        self.label = tk.Label(parent, bg=BG)
        self.current, self.index, self.job, self.back_to_idle = "", 0, None, None

    def icon(self) -> tk.PhotoImage:
        """A small Tux for the window icon."""
        rows = tux_sprite.draw(tux_sprite.BASE)
        image = tk.PhotoImage(width=len(rows[0]), height=len(rows))
        image.put(tux_sprite.photo_rows(rows, 1, BG))
        return image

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
        if not self.label.winfo_exists():   # the window was rebuilt (language change)
            self.job = None
            return
        frames, delays = self.animations[self.current]
        self.label.configure(image=frames[self.index])
        if len(frames) > 1:
            delay = delays[self.index % len(delays)]
            self.index = (self.index + 1) % len(frames)
            self.job = self.root.after(delay, self._tick)
        else:
            self.job = None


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
        self.icon_image: tk.PhotoImage | None = None
        root.title(f"Networkgrafo v{__version__}")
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
        tk.Label(words, text="N E T W O R K G R A F O", font=(MONO, 12, "bold"), fg=CYAN, bg=BG).pack(anchor="w")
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

        head = tk.Frame(middle, bg=BG)
        head.pack(fill="x", pady=(12, 4))
        self.tab_buttons: dict[str, tk.Button] = {}
        for key in ("out", "topo", "geo"):
            button = tk.Button(head, text=self.t(f"tab.{key}"), font=(MONO, 9, "bold"), relief="flat", padx=14,
                               pady=4, cursor="hand2", command=lambda k=key: self.show_tab(k))
            button.pack(side="left", padx=(0, 4))
            self.tab_buttons[key] = button
        self.tools: dict[str, tk.Frame] = {key: tk.Frame(head, bg=BG) for key in ("out", "topo", "geo")}
        self._button(self.tools["out"], self.t("clear"), self.clear, fg=DIM).pack(side="right")
        self._button(self.tools["topo"], self.t("png"), self._export_topology, fg=FG).pack(side="right", padx=2)
        self._button(self.tools["topo"], self.t("fit"), lambda: self.topology.fit(), fg=FG).pack(side="right", padx=2)
        self._button(self.tools["geo"], self.t("fit"), lambda: self.geo.fit(), fg=FG).pack(side="right", padx=2)
        self._button(self.tools["geo"], "−", lambda: self.geo.zoom_by(-1), fg=FG).pack(side="right", padx=2)
        self._button(self.tools["geo"], "+", lambda: self.geo.zoom_by(1), fg=FG).pack(side="right", padx=2)
        self.history_boxes: dict[str, ttk.Combobox] = {}
        self.history_files: dict[str, list[Path]] = {"topo": [], "geo": []}
        for key in ("topo", "geo"):
            box = ttk.Combobox(self.tools[key], state="readonly", width=42, font=(MONO, 9))
            box.set(self.t("history"))
            box.bind("<<ComboboxSelected>>", lambda _e, k=key: self._pick_history(k))
            box.pack(side="right", padx=(0, 8))
            self.history_boxes[key] = box

        body = tk.Frame(middle, bg=BG)
        body.pack(fill="both", expand=True)
        self.output = scrolledtext.ScrolledText(body, font=(MONO, 10), fg=FG, bg="#020503", relief="flat",
                                                wrap="none", insertbackground=ACCENT,
                                                highlightbackground="#123d28", highlightthickness=1)
        self.topology = TopologyView(body)
        self.geo = GeoView(body)
        self.tab_help = tk.Label(middle, font=(MONO, 9), fg=DIM, bg=BG, anchor="w")
        self.tab_views = {"out": self.output, "topo": self.topology.canvas, "geo": self.geo.canvas}
        self.tab = ""
        self.show_tab("out")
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
        self.penguin = Penguin(self.root, holder)
        self.penguin.label.pack()
        tk.Label(holder, text=self.t("tux"), font=(MONO, 10, "bold"), fg=ACCENT, bg=BG).pack()
        self.penguin.set("idle")
        if self.icon_image is None:
            self.icon_image = self.penguin.icon()
            self.root.iconphoto(True, self.icon_image)

        card = tk.Frame(column, bg=PANEL, highlightbackground="#123d28", highlightthickness=1)
        card.pack(fill="x", pady=(10, 0))
        tk.Label(card, text=self.t("vis.title"), font=(MONO, 10, "bold"), fg=DIM, bg=PANEL).pack(anchor="w", padx=10,
                                                                                                 pady=(8, 0))
        row = tk.Frame(card, bg=PANEL)
        row.pack(fill="x", padx=10, pady=(0, 8))
        self.vis_value = tk.Label(row, font=(MONO, 18, "bold"), fg=DIM, bg=PANEL)
        self.vis_value.pack(side="left")
        self._button(row, self.t("vis.measure"), lambda: self.run("visibility"), fg=CYAN).pack(side="right")
        self.vis_lines = {}
        for key in ("vpn", "proxy", "fw", "dns"):
            label = tk.Label(card, font=(TEXT, 10), fg=FG, bg=PANEL, anchor="w", justify="left", wraplength=270)
            label.pack(fill="x", padx=10, pady=(0, 2))
            self.vis_lines[key] = label
        tk.Frame(card, bg=PANEL, height=6).pack()
        self._show_visibility(_last_visibility())

        results = tk.Frame(column, bg=BG)
        results.pack(fill="x", side="bottom", pady=(10, 0))
        self.open_topo = self._button(results, self.t("open_topo"), lambda: self.show_tab("topo"), fg=CYAN)
        self.open_geo = self._button(results, self.t("open_geo"), lambda: self.show_tab("geo"), fg=CYAN)
        self.open_report = self._button(results, self.t("open_report"), lambda: self._open("report-*.md"), fg=CYAN)
        self.open_folder = self._button(results, self.t("open_folder"), self._open_folder, fg=CYAN)
        for index, button in enumerate((self.open_topo, self.open_geo, self.open_report, self.open_folder)):
            button.grid(row=index // 2, column=index % 2, sticky="ew", padx=2, pady=2)
        results.columnconfigure((0, 1), weight=1, uniform="results")
        self._refresh_result_buttons()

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
        _, _, needs, _ = next(a for a in ACTIONS if a[0] == key)
        target = self.target.get().strip() if needs != "none" else ""
        if needs in ("host", "network") and not target:
            self.say(self.tux("need_target", example=self.t(f"{key}.example")), "judging", 5)
            self.target.focus_set()
            return
        ai = self.ai_labels.get(self.ai.get(), "auto")
        latest = _latest(OUTPUT_DIR, "ports-*.json")
        if key == "analyze" and not latest:
            self.say(self.tux("no_scan"), "judging", 5)
            return
        if ai == "claude" and key in ("ports", "analyze") and not messagebox.askyesno("Claude", self.t("claude.ask")):
            return
        command = build_command(key, target, ai, self.lang, self.all_ports.get(), self.quick.get(), latest)
        if isinstance(command, str):
            self.say(command, "judging", 5)
            return
        if ai == "claude" and key in ("ports", "analyze"):
            command.append("--yes")
        if target:
            self._remember(target)

        self.show_tab("out")
        self.output.update_idletasks()
        self.output_lines = []
        self.summary = {}
        self.started = time.time()
        self._write("\n$ nwg " + " ".join(command[4:]) + "\n", "cmd")
        self._busy(True)
        self.say(self.tux("running", what=self.t(f"{key}.title") + (f" → {target}" if target else "")),
                 reaction_for(key))
        env = {**os.environ, "COLUMNS": str(self._output_columns()), "NO_COLOR": "1", "PYTHONIOENCODING": "utf-8",
               "NWG_SUMMARY": "1"}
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

    def _output_columns(self) -> int:
        """How many characters fit in the output panel, so tables are drawn to its real width."""
        self.root.update_idletasks()
        char_width = tkfont.Font(font=self.output.cget("font")).measure("0") or 8
        return max(80, int(self.output.winfo_width() / char_width) - 3)

    def _hidden(self, payload: str) -> None:
        """A ##NWG line: a stage change (the AI starts) or the final summary of the command."""
        try:
            data = json.loads(payload)
        except ValueError:
            return
        if data.get("stage") == "ai":
            self.say(self.tux("ai"), "drinking")
        else:
            self.summary = data

    def _show_visibility(self, data: dict | None) -> None:
        """Score, level and what protects you: VPN, proxy, firewall and DNS."""
        if not data or data.get("score") is None:
            self.vis_value.configure(text=self.t("vis.none"), fg=DIM, font=(MONO, 11))
            for label in self.vis_lines.values():
                label.configure(text="")
            return
        level = data.get("level", "visible")
        color = {"ninja": ACCENT, "discreet": ACCENT, "visible": YELLOW, "exposed": RED}.get(level, FG)
        self.vis_value.configure(text=f"{data['score']}/100 · {self.t('vis.' + level)}", fg=color,
                                 font=(MONO, 14, "bold"))
        vpn = ", ".join(data.get("vpn") or []) or self.t("vis.no_vpn")
        proxies = data.get("proxy") or {}
        proxy = ", ".join(sorted(set(proxies.values()))) if proxies else self.t("vis.no_proxy")
        firewall = data.get("firewall")
        fw_text = self.t("vis.fw_on") if firewall else self.t("vis.fw_off") if firewall is False else "?"
        dns = ", ".join(data.get("dns") or []) or "-"
        values = {"vpn": (vpn, ACCENT if data.get("vpn") else YELLOW),
                  "proxy": (proxy, ACCENT if proxies else DIM),
                  "fw": (fw_text, ACCENT if firewall else RED if firewall is False else DIM),
                  "dns": (dns, FG)}
        for key, (value, value_color) in values.items():
            self.vis_lines[key].configure(text=f"{self.t('vis.' + key)}: {value}", fg=value_color)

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
            self.say(self.t("nothing_to_open"), "judging", 3)

    def show_tab(self, key: str) -> None:
        if key == self.tab:
            return
        for name, view in self.tab_views.items():
            view.pack_forget()
            self.tools[name].pack_forget()
        self.tab_views[key].pack(fill="both", expand=True)
        self.tools[key].pack(side="right")
        for name, button in self.tab_buttons.items():
            on = name == key
            new = button.cget("text").endswith("●")
            button.configure(fg=BG if on else YELLOW if new else DIM, bg=ACCENT if on else PANEL,
                             activebackground=CYAN if on else CARD)
        self.tab_help.pack_forget()
        if key != "out":
            self.tab_help.configure(text=self.t(f"{key}.help"))
            self.tab_help.pack(fill="x", pady=(4, 0))
        self.tab = key
        self.tab_buttons[key].configure(text=self.t(f"tab.{key}"))      # seen: no more "new" dot
        if key in self.history_boxes:
            self._refresh_history(key)
            view = self.topology if key == "topo" else self.geo
            self.root.after(50, view.fit)

    def _refresh_history(self, key: str) -> None:
        pattern, describe = (MAP_FILES, describe_topology) if key == "topo" else (GEO_FILES, describe_geo)
        items = history(OUTPUT_DIR, pattern, describe)
        self.history_files[key] = [path for _, path in items]
        box = self.history_boxes[key]
        box.configure(values=[label for label, _ in items] or [self.t("history.none")])

    def _pick_history(self, key: str) -> None:
        index = self.history_boxes[key].current()
        if 0 <= index < len(self.history_files[key]):
            self._load_result(key, self.history_files[key][index])

    def _load_result(self, key: str, path: Path | None) -> None:
        if key == "topo":
            scans = sorted(OUTPUT_DIR.glob("map-scan-*.json"), key=lambda p: p.stat().st_mtime) \
                if OUTPUT_DIR.is_dir() else []
            self.topology.load(path, scans)
        else:
            self.geo.load(path)

    def _new_result(self, key: str) -> None:
        """A command just made a new topology or world map: load it and mark its tab until you look."""
        self._refresh_history(key)
        if not self.history_files[key]:
            return
        self._load_result(key, self.history_files[key][0])
        self.history_boxes[key].current(0)
        if self.tab != key:
            self.tab_buttons[key].configure(text=self.t(f"tab.{key}") + "  ●", fg=YELLOW)

    def _export_topology(self) -> None:
        if not self.topology.topo:
            self.say(self.t("nothing_to_open"), "judging", 3)
            return
        OUTPUT_DIR.mkdir(exist_ok=True)
        path = OUTPUT_DIR / f"topology-{time.strftime('%Y%m%dT%H%M%S')}.png"
        if self.topology.export_png(path):
            self.say(self.t("png_saved", path=path), "happy", 5)

    def _open_folder(self) -> None:
        OUTPUT_DIR.mkdir(exist_ok=True)
        webbrowser.open(OUTPUT_DIR.resolve().as_uri())

    def _refresh_result_buttons(self) -> None:
        self.open_topo.configure(state="normal" if _latest(OUTPUT_DIR, MAP_FILES) else "disabled")
        self.open_geo.configure(state="normal" if _latest(OUTPUT_DIR, GEO_FILES) else "disabled")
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
                    if line.startswith("##NWG "):
                        self._hidden(line[6:])
                        continue
                    self.output_lines.append(line)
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
        mood, message = summarize(self.summary, code, self.lang)
        if self.summary.get("visibility"):
            self._show_visibility(self.summary["visibility"])
        if code == 0 and "map_hosts" in self.summary:
            self._new_result("topo")
        if code == 0 and self.summary.get("geo"):
            self._new_result("geo")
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
