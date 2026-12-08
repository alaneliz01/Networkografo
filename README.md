<div align="center">

# 🗺️ Networkografo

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

Answering them means juggling `ipconfig`, `route`, `nslookup`, Nmap and a notebook. **Networkografo (`nwg`)** brings those answers together in one tool, flags risky services with built-in rules, keeps evidence of every step and, if you want, lets an AI explain the results and suggest next steps.

> Formerly **IAnmap** (Nmap + local AI). Networkografo keeps that idea and grows it into a full network mapper.

## ✨ Features

| | Command | What you get | Status |
| --- | --- | --- | :---: |
| 📍 | `nwg context` | Local IP, gateway, DNS, public egress IP, NAT and carrier-grade NAT detection | ✅ |
| 📡 | `nwg discover` | Live hosts with MAC address and vendor, without touching ports | ✅ |
| 🔌 | `nwg ports` | Open ports and service versions, checked against the built-in rules | ✅ |
| 🛡️ | Built-in rules | 22 rules: backdoors, clear-text protocols, exposed databases and admin services, with severity and fix | ✅ |
| 🤖 | `--ai` | Prioritization, attack chains and next steps from Ollama (free, local) or Claude (paid, anonymized) | ✅ |
| 🔁 | `nwg analyze` | Re-analyze a saved scan without scanning again | ✅ |
| 🩺 | `nwg doctor` | Shows what is installed and which analysis options you have | ✅ |
| 🧭 | `nwg trace` | Routes and hops to every subnet and to the internet | 🔜 v0.2 |
| 🧱 | `nwg firewall` | Infers firewalls between hops (ACK scan, ICMP replies, TTL, firewalking) | 🔜 v0.2 |
| 🕸️ | `nwg map` | Interactive network topology (HTML), PNG and Mermaid | 🔜 v0.2 |

## 🚀 Quick start

One script installs everything: the virtual environment, Networkografo and, if you accept, Nmap, Ollama and a free local model. You only need **Python 3.11+**.

```powershell
git clone https://github.com/alaneliz01/IAnmap.git networkografo
cd networkografo
powershell -ExecutionPolicy Bypass -File .\install.ps1      # Windows
```

```bash
bash install.sh                                            # Linux (Kali, Debian, Ubuntu) / macOS
```

Add `-Yes` (Windows) or `--yes` (Linux) to accept every optional step. Then just enter the environment and use it:

```bash
.venv\Scripts\activate          # Windows
source .venv/bin/activate        # Linux / macOS
nwg doctor
```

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

### 3. What is around me?

```bash
nwg discover 192.168.56.0/24 --scope scope.toml
```

### 4. What do they expose?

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
| **Mandatory scope** | Targets outside the scope file are refused; `excluded` hosts inside a network are skipped with Nmap's `--exclude`. |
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
- [ ] **v0.1:** lab validation, basic HTML topology, demo GIF
- [ ] **v0.2:** `trace`, `firewall` and `map`
- [ ] **v0.3:** `report` and export of findings to a pentest report generator
- [ ] **v1.0:** device roles, passive mode, release on PyPI

## 🧱 Project layout

```text
networkografo/
├── cli.py       # nwg commands, tables and errors
├── scope.py     # authorized scope (the safety core)
├── context.py   # local IP, gateway, DNS, public IP, NAT
├── nmap.py      # runs Nmap and parses its XML
├── rules.py     # built-in security rules (layer 1)
├── ai.py        # Ollama and Claude providers (layers 2 and 3)
├── redact.py    # anonymizes data before it goes to Claude
└── output.py    # JSON results, reports and audit log
tests/           # pytest suite, no Nmap, Ollama or network needed
install.ps1      # one-step installer for Windows
install.sh       # one-step installer for Linux / macOS
```

A full guide in Spanish, file by file, is in [DOCUMENTACION.txt](DOCUMENTACION.txt).

## 🧪 Development

```bash
pip install -e ".[dev]"
pytest
```

## ⚖️ Legal

Networkografo is for education and for networks you own or have **written authorization** to test. Scanning networks without permission may be illegal; responsibility lies entirely with the user.

## 📜 License

[MIT](LICENSE) © 2026 alaneliz01
