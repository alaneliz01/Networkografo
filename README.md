<div align="center">

![Networkgrafo banner: a planet under a giant magnifying glass](docs/banner.svg)

# 🗺️ Networkgrafo

**Map the network you are standing on.**

A command-line tool for **authorized** security audits and pentests that shows where you are in a network, how it reaches the internet, what lives around you and which services are exposed. Every scan is checked against **built-in security rules**, with optional AI analysis that is **free and local by default**.

![Python](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)
![Nmap](https://img.shields.io/badge/powered%20by-Nmap-4682B4)
![AI](https://img.shields.io/badge/AI-rules%20%7C%20Ollama%20%7C%20Claude-8A2BE2)
![Status](https://img.shields.io/badge/status-v0.1%20in%20development-orange)
![License](https://img.shields.io/badge/license-MIT-green)

[Features](#-features) •
[Quick start](#-quick-start) •
[Usage](#-usage) •
[AI analysis](#-ai-analysis-three-layers) •
[How it works](#%EF%B8%8F-how-it-works) •
[Safety](#%EF%B8%8F-safety-by-design) •
[Roadmap](#%EF%B8%8F-roadmap)

</div>

---

## 💡 Why

When you plug into a network for an audit or an internal pentest, the first questions are always the same: *Where am I? How does this network reach the internet? What is around me? What is filtering the traffic?*

Answering them means juggling `ipconfig`, `route`, `nslookup`, Nmap and a notebook. **Networkgrafo (`nwg`)** brings those answers together in one tool, flags risky services with built-in rules, keeps evidence of every step and, if you want, lets an AI explain the results and suggest next steps.

> Formerly **IAnmap** (Nmap + local AI). Networkgrafo keeps that idea and grows it into a full network mapper.

## ✨ Features

| | Command | What you get | Status |
| --- | --- | --- | :---: |
| 🧭 | `nwg` | Asks **CLI or GUI**: an interactive menu in the terminal, or a window with the same tools | ✅ |
| 📍 | `nwg context` | Local IP, gateway, DNS, public egress IP, NAT and carrier-grade NAT detection | ✅ |
| 🗺️ | `nwg map` | **Full network map**: segments, routes and every device with its role (firewall, router, switch, server, domain controller, printer, camera...), IP, vendor, OS and services. Terminal tree + interactive HTML + Mermaid | ✅ |
| 📡 | `nwg discover` | Live hosts with MAC address and vendor, without touching ports | ✅ |
| 🔌 | `nwg ports` | Open ports and service versions, checked against the built-in rules | ✅ |
| 🛤️ | `nwg trace` | Route and hops to a host or the internet; spots double NAT, CGNAT and where traffic stops | ✅ |
| 🧱 | `nwg firewall` | Is a firewall filtering a host? Verdict, evidence (dropped ports, ICMP rejects, TTLs, ACK probes) and where it is | ✅ |
| 🛰️ | `nwg shodan` | What the internet sees of your public IPs: open ports, hostnames, tags and known CVEs (free Shodan InternetDB, or the full API with `SHODAN_API_KEY`), graded by the built-in rules | ✅ |
| 🐞 | `nwg vulns` | Known CVEs and public exploits for each service version (Nmap's vulners script), and **what changed since the last scan** of the same host | ✅ |
| 📍 | `nwg geo` | Where is it? You, public IPs and the hops of your last trace on a dark world map, with distance and an anycast/CDN check (a hop that answers faster than light could travel). Four free databases vote (ipwho.is, ip-api.com, ipinfo.io, ipapi.co); offline fallback map | ✅ |
| 👁️ | `nwg visibility` | How visible am I? A 0-100 score from VPN, proxy, local firewall, listening services, NAT, IPv6, device name, DNS and what Shodan sees of your public IP | ✅ |
| 🧹 | `nwg clean` | Delete saved results (optionally only older ones); the audit log is kept | ✅ |
| 🛡️ | Built-in rules | 22 rules: backdoors, clear-text protocols, exposed databases and admin services, with severity and fix | ✅ |
| 🤖 | `--ai` / `--lang` | Prioritization, attack chains and next steps from Ollama (free, local) or Claude (paid, anonymized), in Spanish or English | ✅ |
| 🔁 | `nwg analyze` | Re-analyze a saved scan without scanning again | ✅ |
| 🩺 | `nwg doctor` | Shows what is installed and which analysis options you have | ✅ |
| 🔦 | VLANs and switch config | Read VLANs and switch ports passively (CDP/LLDP) or by SNMP with authorized credentials | 🔜 v0.3 |

## 🚀 Quick start

One script installs everything: the virtual environment, Networkgrafo and, if you accept, Nmap, Ollama and a free local model. You only need **Python 3.11+**.

```powershell
git clone https://github.com/alaneliz01/Networkografo.git networkgrafo
cd networkgrafo
powershell -ExecutionPolicy Bypass -File .\install.ps1      # Windows
```

```bash
bash install.sh                                            # Linux (Kali, Debian, Ubuntu) / macOS
```

Add `-Yes` (Windows) or `--yes` (Linux) to accept every optional step. Then:

```bash
.\nwg                              # Windows: no need to activate .venv (works even if PowerShell blocks scripts)
source .venv/bin/activate && nwg   # Linux / macOS
```

`nwg` asks whether you want the **CLI** (an interactive menu, so you never have to remember a command) or the **GUI**: a guided window in Spanish or English where you pick an action, it explains it and asks only for what it needs, and **Tux**, the hoodie-wearing penguin, tells you what it is doing and what it found in plain words (with a sense of humor in Spanish). Results stay inside the window, and nothing opens by itself: a tab gets a ● when a command leaves something new in it, and its **🕘 History** list loads any earlier topology or map without scanning again. An **Output** tab, a **Topology** tab (the device map, colored by role: click a device for its details, drag, zoom, export to PNG) and a **Map** tab (the world map of `nwg geo` on dark tiles, cached, with a grid when offline). The scope can be edited from the window. Every command also ends by suggesting what to run next.

<p align="center"><img src="docs/tux-reactions.gif" alt="Tux reactions: idle, scanning, working, drinking, happy, alert, error, judging" width="820"></p>

Tux is original pixel art drawn by code (`networkgrafo/ui/tux_sprite.py`): no image files, one drawing shared by the GUI, the window icon and the docs. He wears a black hoodie and carries his laptop. Eight reactions: idle, scanning (magnifier at his eye), working (typing, screen facing him), drinking (the AI is thinking, so he chugs water: AI is thirsty), happy, alert ("!"), error (X_X eyes and a red screen) and judging (arms crossed, eyebrow up, when you press Run without the data it needs).

## 🧑‍💻 Usage

### 1. Define your authorized scope

Every command that touches other machines needs a scope file. Copy the example and list the networks you are allowed to test:

```bash
cp scope.example.toml scope.toml
```

```toml
name = "home-lab"
allowed  = ["192.168.56.0/24", "10.10.10.0/24"]   # what you may scan
excluded = ["192.168.56.1/32"]                    # never touch these
```

### 2. Where am I?

```bash
nwg context
```

```text
      Network context
┌───────────┬────────────────┐
│ Hostname  │ kali           │
│ OS        │ Linux 6.12     │
│ Local IP  │ 192.168.56.10  │
│ Gateway   │ 192.168.56.1   │
│ DNS       │ 192.168.56.1   │
│ Public IP │ 203.0.113.25   │
│ NAT       │ nat            │
└───────────┴────────────────┘
• Outbound traffic is translated (NAT): hosts on this network appear on the internet as 203.0.113.25.
```

<sub>Example output from a lab. Add `--no-public-ip` to skip the only external request.</sub>

### 3. Map the whole network

```bash
nwg map                     # every network in scope.toml: segments, routes and devices with their roles
nwg map 192.168.56.0/24     # one network
nwg map --quick             # only hosts, faster
```

```text
🖥️ This machine 192.168.56.10
└── 🚪 Gateway 192.168.56.1 · Firewall · Fortinet
    ├── 🌐 Internet 203.0.113.25 · NAT: nat
    ├── 🖧 192.168.56.0/24 your segment (probable VLAN) · 1 firewall · 1 switch · 1 domain controller · 1 server · 2 workstations
    │   ├── 🔀 192.168.56.2 Switch / network device · Cisco Systems
    │   ├── 🏛️ 192.168.56.5 Domain controller · dc01.lab.local · Microsoft Windows Server 2019
    │   ├── 🗄️ 192.168.56.20 Server (web, database, ssh) · web01 · Linux 5.x
    │   └── 💻 192.168.56.101 Workstation · Dell · Microsoft Windows 11
    └── 🔀 Hop 2 10.0.0.1
        └── ❔ Hop 3 no answer
            └── 🖧 10.10.20.0/24 segment (probable VLAN) · 1 camera · 1 storage / nas
```

It also saves an interactive HTML map ([example](docs/map-example.html)) and a Mermaid diagram. `--scope` defaults to `scope.toml`, so you rarely need to type it.

### 4. Routes and firewalls

```bash
nwg trace 192.168.56.20      # hops to a host
nwg trace --internet         # hops to the internet: double NAT, CGNAT
nwg firewall 192.168.56.20   # verdict + evidence + where the firewall probably is
```

### 5. Is it exposed on the internet?

```bash
nwg shodan                   # your public IP and the public IPs in your results
nwg shodan 45.33.32.156      # one IP
```

Passive: Shodan already scanned those IPs, nothing is sent to the target. Free by default (InternetDB, no key); set `SHODAN_API_KEY` for banners, organization and OS.

### Where is it?

```bash
nwg geo                          # you + the public IPs in your results + your last trace
nwg geo scanme.nmap.org 8.8.8.8  # IPs or domains
```

Saves `geomap-*.html`: a world map with you (green), targets (cyan) and the route of your last `nwg trace` (yellow). Locations are approximate (city of the ISP or datacenter). If a hop answers faster than light could reach its registered city, it is flagged as anycast/CDN.

Your public IP is where your traffic *leaves* to the internet: in an office, with a VPN or behind your ISP's hub it can be another city. Save where you really are once and it is shown apart from your internet exit:

```bash
nwg settings --my-location "Guadalajara, Jalisco"   # or coordinates: 20.67,-103.35 (not sent anywhere)
```

### 6. What does a host expose?

```bash
nwg ports 192.168.56.101 --scope scope.toml                  # top 1000 ports + rules
nwg ports 192.168.56.101 --scope scope.toml --ai auto        # + free local AI if available
nwg analyze nwg-output/ports-20261208T120000Z.json --ai claude   # re-analyze, no new scan
```

```text
                         Findings (3) · built-in rules
┌──────────┬────────────────┬───────────────────────────────┬──────────────────────────────┐
│ Severity │ Where          │ Finding                       │ Fix                          │
├──────────┼────────────────┼───────────────────────────────┼──────────────────────────────┤
│ CRITICAL │ 192.168.56.101 │ vsftpd 2.3.4 backdoor         │ Replace vsftpd 2.3.4 with a  │
│          │ 21/tcp         │ (CVE-2011-2523)               │ current version.             │
│ HIGH     │ 192.168.56.101 │ FTP without encryption        │ Use SFTP or FTPS and disable │
│          │ 21/tcp         │                               │ anonymous access.            │
│ INFO     │ 192.168.56.101 │ SSH exposed                   │ Use key-based logins.        │
└──────────┴────────────────┴───────────────────────────────┴──────────────────────────────┘
```

<sub>Example from a Metasploitable lab.</sub>

Results are saved in `nwg-output/` (or the folder given with `--output`): the scan as JSON, the findings as JSON and a Markdown report with the rules and the AI analysis.

## 🤖 AI analysis: three layers

| Layer | When | Cost | Privacy |
| --- | --- | --- | --- |
| **1. Built-in rules** | Always, on every scan | Free | Offline |
| **2. Ollama** | `--ai ollama`, or `--ai auto` when Ollama is running | Free | Local: nothing leaves your machine |
| **3. Claude** (Anthropic API) | Only with `--ai claude`, after you confirm | Paid per use | IPs, MACs and hostnames are replaced with placeholders before sending |

- The rules are the ground truth: exact, repeatable and offline. The AI adds what rules cannot: priorities, attack chains between services and next steps.
- `--ai auto` never picks Claude: paid, cloud analysis is always an explicit choice.
- Ollama uses `llama3.2` if it is installed, or whatever model you have. Choose one with `--model`.
- Claude uses `claude-opus-5-5`. Sign in once with `ant auth login` (Claude Console account) or set `ANTHROPIC_API_KEY`. If Claude declines (pentest content can trip safety filters), the API retries on a fallback model; if that also declines, you still have the rules.

## ⚙️ How it works

```mermaid
flowchart LR
    A[nwg command] --> B{Target in scope?}
    B -- no --> X[Refused]
    B -- yes --> C[Audit log entry]
    C --> D[Nmap, XML output]
    D --> E[Parsed hosts and ports]
    E --> F[Terminal table + JSON]
    E --> R[Built-in rules: findings]
    R --> F
    R -. "--ai ollama" .-> G[Ollama on localhost]
    R -. "--ai claude" .-> Z[Anonymize] --> C[Claude API] --> U[Restore real values]
    G --> H[Markdown report]
    U --> H
```

Nmap runs with XML output (`-oX -`), which is stable across versions and easy to parse, instead of scraping its human-readable text.

## 🛡️ Safety by design

| Guardrail | Why it matters |
| --- | --- |
| **Scope check** | On by default: targets outside the scope file are refused and `excluded` hosts are skipped with Nmap's `--exclude`. It can be switched off (`nwg settings --scope-check off`, `--no-scope`, or the GUI switch) for networks you are authorized to test: every run then shows a warning and is logged as `scope_check: disabled`. |
| **Resolve once, scan the same IP** | Hostnames are resolved before the check, and that IP is what gets scanned, so DNS cannot redirect the scan. |
| **Audit log** | Every action is appended to `audit-log.jsonl` with a UTC timestamp: evidence of what ran and when. |
| **Free and local by default** | Rules and Ollama run on your machine. Claude is opt-in, asks before sending and anonymizes IPs, MACs and hostnames. |
| **AI logged** | The audit log records which AI provider received data and how many values were anonymized. |
| **Sensible defaults** | `-T4` and the top 1000 ports; full scans are opt-in with `--all-ports`. |

## 🔭 Known limits

- It only sees what is reachable from where it runs.
- Firewalls are inferred ("probable"), never confirmed.
- Layer 2 switches are invisible without SNMP or LLDP.
- The public IP is the network's egress address (NAT), not each host's.
- AI output can be wrong: always verify it before it goes into a report. The rules findings come first for that reason.

## 🗺️ Roadmap

- [x] **Foundations:** package, `nwg` command, scope, audit log, `context`, `discover`, `ports`
- [x] **Analysis:** built-in rules, Ollama and Claude with anonymization, `analyze`, `doctor`, one-step installers
- [x] **v0.2:** `trace`, `firewall`, full `map` with device roles, interactive menu, GUI, AI in Spanish or English
- [ ] **v0.3:** VLANs and switch details (passive CDP/LLDP, authorized SNMP), export to a pentest report generator
- [ ] **v1.0:** device roles, passive mode, release on PyPI

## 🧱 Project layout

```text
networkgrafo/
├── core/       # scope, Nmap runner/parser, results and audit log, settings
├── recon/      # context, trace, firewall, shodan, geo, vulns, visibility
├── analysis/   # built-in rules, device roles, AI (Ollama/Claude), anonymizer
├── reports/    # topology: terminal tree, Mermaid, HTML
└── ui/         # CLI, interactive menu, GUI, Tux (pixel art drawn by code), banner
tests/          # pytest suite with saved Nmap outputs, no network needed
docs/           # architecture (Spanish), banner, example map
tools/          # export_tux.py: Tux as SVG and an animated GIF for the docs
```

Each layer only uses the ones below it. The full architecture, file by file and library by library, is in [docs/ARQUITECTURA.md](docs/ARQUITECTURA.md) (Spanish); the user guide is in [DOCUMENTACION.txt](DOCUMENTACION.txt).

## 🧪 Development

```bash
pip install -e ".[dev]"
pytest
```

## ⚖️ Legal

Networkgrafo is for education and for networks you own or have **written authorization** to test. Scanning networks without permission may be illegal; responsibility lies entirely with the user.

## 📜 License

[MIT](LICENSE) © 2026 alaneliz01
