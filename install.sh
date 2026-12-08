#!/usr/bin/env bash
# Networkografo installer for Linux (Kali, Debian, Ubuntu) and macOS.
# Run it from the project folder:   bash install.sh
# Add --yes to accept every optional step (Nmap, Ollama and its model).

set -euo pipefail
cd "$(dirname "$0")"

YES=0
OLLAMA_MODEL="llama3.2"
for arg in "$@"; do
  case "$arg" in
    --yes|-y) YES=1 ;;
    --model=*) OLLAMA_MODEL="${arg#*=}" ;;
  esac
done

step() { printf '\n\033[36m==> %s\033[0m\n' "$1"; }
warn() { printf '\033[33m%s\033[0m\n' "$1"; }
confirm() {
  [ "$YES" -eq 1 ] && return 0
  read -r -p "$1 [y/N] " answer
  [[ "$answer" =~ ^([yY]|[yY]es|[sS]|[sS]i)$ ]]
}
have() { command -v "$1" >/dev/null 2>&1; }

# 1. Python
step "Checking Python 3.11+"
PYTHON=""
for candidate in python3 python; do
  if have "$candidate" && "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
    PYTHON="$candidate"; break
  fi
done
if [ -z "$PYTHON" ]; then
  echo "Python 3.11 or newer is required (on Kali/Debian: sudo apt install python3 python3-venv)." >&2
  exit 1
fi
echo "Using $PYTHON ($("$PYTHON" --version))"

# 2. Virtual environment and Networkografo
step "Creating the virtual environment (.venv) and installing Networkografo"
[ -x .venv/bin/python ] || "$PYTHON" -m venv .venv
.venv/bin/python -m pip install --quiet --upgrade pip
.venv/bin/python -m pip install --quiet -e .
echo "Networkografo installed."

# 2b. tkinter for the GUI (nwg gui)
if ! .venv/bin/python -c "import tkinter" 2>/dev/null; then
  if have apt-get && confirm "The GUI needs tkinter. Install python3-tk with apt (needs sudo)?"; then
    sudo apt-get install -y python3-tk
  else
    warn "Without python3-tk the GUI will not open; the CLI works anyway."
  fi
fi

# 3. Nmap
step "Checking Nmap"
if have nmap; then
  echo "Nmap is installed."
elif have apt-get && confirm "Nmap is missing. Install it with apt (needs sudo)?"; then
  sudo apt-get update && sudo apt-get install -y nmap
elif have brew && confirm "Nmap is missing. Install it with Homebrew?"; then
  brew install nmap
else
  warn "Install Nmap (https://nmap.org/download) to use discover and ports."
fi

# 4. Ollama (free local AI)
step "Checking Ollama (free local AI, optional)"
if ! have ollama && confirm "Install Ollama for free local AI analysis (official script from ollama.com)?"; then
  curl -fsSL https://ollama.com/install.sh | sh
fi
if have ollama; then
  if ollama list 2>/dev/null | grep -q "$OLLAMA_MODEL"; then
    echo "Model $OLLAMA_MODEL is ready."
  elif confirm "Download the model $OLLAMA_MODEL (about 2 GB)?"; then
    ollama pull "$OLLAMA_MODEL"
  fi
else
  warn "Skipped. The built-in rules work without AI."
fi

# 5. Scope file
step "Preparing scope.toml"
if [ ! -f scope.toml ]; then
  cp scope.example.toml scope.toml
  echo "Created scope.toml: edit it with the networks you are authorized to test."
else
  echo "scope.toml already exists."
fi

# 6. Summary
step "Done"
.venv/bin/nwg doctor
printf '\n\033[32mTo use it, enter the environment and run nwg:\033[0m\n'
echo "    source .venv/bin/activate"
echo "    nwg            # asks CLI or GUI"
