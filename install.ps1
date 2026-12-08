# Networkografo installer for Windows.
# Run it from the project folder:   powershell -ExecutionPolicy Bypass -File .\install.ps1
# Add -Yes to accept every optional step (Nmap, Ollama and its model).

param(
    [switch]$Yes,
    [string]$OllamaModel = "llama3.2"
)

$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

function Write-Step($text) { Write-Host "`n==> $text" -ForegroundColor Cyan }
function Confirm-Step($question) {
    if ($Yes) { return $true }
    $answer = Read-Host "$question [y/N]"
    return $answer -match '^(y|yes|s|si)$'
}
function Test-Command($name) { return $null -ne (Get-Command $name -ErrorAction SilentlyContinue) }

# 1. Python
Write-Step "Checking Python 3.11+"
$python = $null
foreach ($candidate in @("py", "python")) {
    if (Test-Command $candidate) {
        $version = & $candidate -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null
        if ($version -and [version]$version -ge [version]"3.11") { $python = $candidate; break }
    }
}
if (-not $python) {
    Write-Host "Python 3.11 or newer is required: https://www.python.org/downloads/" -ForegroundColor Red
    exit 1
}
Write-Host "Using $python ($version)"

# 2. Virtual environment and Networkografo
Write-Step "Creating the virtual environment (.venv) and installing Networkografo"
if (-not (Test-Path ".venv\Scripts\python.exe")) { & $python -m venv .venv }
& .venv\Scripts\python.exe -m pip install --quiet --upgrade pip
& .venv\Scripts\python.exe -m pip install --quiet -e .
Write-Host "Networkografo installed."

# 3. Nmap
Write-Step "Checking Nmap"
if (Test-Command "nmap") {
    Write-Host "Nmap is installed."
} elseif ((Test-Command "winget") -and (Confirm-Step "Nmap is missing. Install it with winget?")) {
    winget install --exact --id Insecure.Nmap --accept-package-agreements --accept-source-agreements
    Write-Host "If discover shows no hosts, install Npcap too (it comes with the Nmap installer from nmap.org)." -ForegroundColor Yellow
} else {
    Write-Host "Install Nmap from https://nmap.org/download to use discover and ports." -ForegroundColor Yellow
}

# 4. Ollama (free local AI)
Write-Step "Checking Ollama (free local AI, optional)"
if (-not (Test-Command "ollama")) {
    if ((Test-Command "winget") -and (Confirm-Step "Install Ollama for free local AI analysis?")) {
        winget install --exact --id Ollama.Ollama --accept-package-agreements --accept-source-agreements
        $env:Path = [Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [Environment]::GetEnvironmentVariable("Path", "User")
    }
}
if (Test-Command "ollama") {
    $models = (& ollama list 2>$null) -join "`n"
    if ($models -match [regex]::Escape($OllamaModel)) {
        Write-Host "Model $OllamaModel is ready."
    } elseif (Confirm-Step "Download the model $OllamaModel (about 2 GB)?") {
        & ollama pull $OllamaModel
    }
} else {
    Write-Host "Skipped. The built-in rules work without AI." -ForegroundColor Yellow
}

# 5. Scope file
Write-Step "Preparing scope.toml"
if (-not (Test-Path "scope.toml")) {
    Copy-Item "scope.example.toml" "scope.toml"
    Write-Host "Created scope.toml: edit it with the networks you are authorized to test."
} else {
    Write-Host "scope.toml already exists."
}

# 6. Summary
Write-Step "Done"
& .venv\Scripts\nwg.exe doctor
Write-Host "`nReady. From this folder, run:" -ForegroundColor Green
Write-Host "    .\nwg            # asks CLI or GUI"
Write-Host "(.\nwg works without activating .venv, even if PowerShell blocks scripts.)"
