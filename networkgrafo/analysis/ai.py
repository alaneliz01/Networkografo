"""AI analysis on top of the built-in rules.

- ollama: local and free. Nothing leaves the machine.
- claude: Anthropic's API. Better analysis, paid per use, opt-in only.
  IPs, MACs and hostnames are replaced with placeholders before sending.
"""

from __future__ import annotations

import json
import os
import shutil
import urllib.error
import urllib.request
from dataclasses import dataclass

from networkgrafo.analysis.redact import Redactor
from networkgrafo.analysis.rules import Finding
from networkgrafo.core.i18n import tr

OLLAMA_URL = "http://localhost:11434"
DEFAULT_OLLAMA_MODEL = "llama3.2"
DEFAULT_CLAUDE_MODEL = "claude-opus-5-5"
CHOICES = ("off", "auto", "ollama", "claude")

SYSTEM_PROMPTS = {
    "es": (
        "Eres un experto en ciberseguridad y auditoría de redes. Analizas resultados de una "
        "auditoría o pentest autorizado de forma objetiva, precisa y profesional. "
        "Responde siempre en español y en Markdown."
    ),
    "en": (
        "You are a cybersecurity and network audit expert. You analyze results from an authorized "
        "audit or pentest objectively, precisely and professionally. "
        "Always answer in English, in Markdown."
    ),
}

ANALYSIS_PROMPT = """Abajo vienen los resultados de un escaneo (JSON de Nmap) y los hallazgos que ya
detectaron las reglas de Networkgrafo. Esos hallazgos están verificados: no los repitas uno por uno.
Complementalos con:

1. Prioridad: qué atender primero y por qué, viendo el conjunto (no puerto por puerto).
2. Riesgos combinados: cadenas de ataque posibles entre servicios o equipos.
3. Siguientes pasos del pentest autorizado: qué enumerar o probar a continuación, con comandos.
4. Cualquier servicio o versión riesgosa que las reglas no hayan marcado.

Si un dato no viene en los resultados, dilo en lugar de suponerlo. Si ves etiquetas como IP_1,
MAC_1 o HOST_1, úsalas tal cual: son datos anonimizados.

IDIOMA DE LA RESPUESTA / ANSWER LANGUAGE: {language}

--- HALLAZGOS DE LAS REGLAS ---
{findings}

--- RESULTADOS DEL ESCANEO ---
{scan}
"""


class AIError(Exception):
    """The AI provider is unavailable or declined the request."""


@dataclass
class AIResult:
    provider: str
    model: str
    text: str
    data_left_host: bool
    redacted_values: int = 0


# --- Availability -------------------------------------------------------------


def ollama_models(url: str = OLLAMA_URL, timeout: float = 2.0) -> list[str] | None:
    """Installed Ollama models, or None if Ollama is not running."""
    try:
        with urllib.request.urlopen(f"{url}/api/tags", timeout=timeout) as response:
            data = json.load(response)
    except (OSError, ValueError):
        return None
    return [model.get("name", "") for model in data.get("models", []) if model.get("name")]


def pick_ollama_model(installed: list[str], preferred: str | None = None) -> str | None:
    """The requested model (None if it is not installed), else the default, else the first installed."""

    def find(wanted: str) -> str | None:
        return next((name for name in installed if name == wanted or name.split(":")[0] == wanted), None)

    if preferred:
        return find(preferred)
    return find(DEFAULT_OLLAMA_MODEL) or (installed[0] if installed else None)


def claude_configured() -> bool:
    """True when a Claude credential is visible (API key, token or an `ant auth login` profile)."""
    if os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"):
        return True
    return shutil.which("ant") is not None


def resolve_provider(choice: str) -> str | None:
    """Turn --ai into a provider. 'auto' only picks free, local Ollama; never Claude."""
    if choice not in CHOICES:
        raise AIError(f"Unknown AI option '{choice}'. Use one of: {', '.join(CHOICES)}.")
    if choice == "off":
        return None
    if choice == "auto":
        installed = ollama_models()
        return "ollama" if installed else None
    return choice


# --- Analysis -----------------------------------------------------------------


def analyze(scan: dict, findings: list[Finding], provider: str, model: str | None = None,
            lang: str = "es") -> AIResult:
    lang = lang if lang in SYSTEM_PROMPTS else "es"
    if provider == "ollama":
        return _analyze_ollama(scan, findings, model, lang)
    if provider == "claude":
        return _analyze_claude(scan, findings, model or DEFAULT_CLAUDE_MODEL, lang)
    raise AIError(f"Unknown provider '{provider}'.")


def build_prompt(scan: dict, findings: list[dict], lang: str = "es") -> str:
    language = "English" if lang == "en" else "español"
    return ANALYSIS_PROMPT.format(
        findings=json.dumps(findings, indent=2, ensure_ascii=False),
        scan=json.dumps(scan, indent=2, ensure_ascii=False),
        language=language,
    )


def _analyze_ollama(scan: dict, findings: list[Finding], model: str | None, lang: str) -> AIResult:
    installed = ollama_models()
    if installed is None:
        raise AIError(tr("Ollama is not running. Start it (ollama serve) or install it with the installer.",
                          "Ollama no está corriendo. Inícialo (ollama serve) o instálalo con el instalador."))
    chosen = pick_ollama_model(installed, model)
    if chosen is None:
        wanted = model or DEFAULT_OLLAMA_MODEL
        raise AIError(tr("The Ollama model '{m}' is not installed. Run: ollama pull {m}",
                          "El modelo de Ollama '{m}' no está instalado. Corre: ollama pull {m}", m=wanted))

    prompt = build_prompt(scan, [finding.to_dict() for finding in findings], lang)
    payload = {
        "model": chosen,
        "stream": False,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPTS[lang]},
            {"role": "user", "content": prompt},
        ],
    }
    request = urllib.request.Request(
        f"{OLLAMA_URL}/api/chat",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=900) as response:
            data = json.load(response)
        text = data["message"]["content"]
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", errors="replace")
        raise AIError(f"Ollama answered {error.code}: {detail}") from error
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise AIError(f"Could not get an answer from Ollama: {error}") from error
    return AIResult(provider="ollama", model=chosen, text=text, data_left_host=False)


def _analyze_claude(scan: dict, findings: list[Finding], model: str, lang: str) -> AIResult:
    import anthropic

    redactor = Redactor.for_scan(scan)
    safe_scan = redactor.redact(scan)
    safe_findings = redactor.redact([finding.to_dict() for finding in findings])
    prompt = build_prompt(safe_scan, safe_findings, lang)

    try:
        client = anthropic.Anthropic()
        response = client.beta.messages.create(
            model=model,
            max_tokens=16000,
            output_config={"effort": "high"},
            # If Claude declines (pentest content can trip safety filters),
            # the API retries the same request on a fallback model.
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
            system=SYSTEM_PROMPTS[lang],
            messages=[{"role": "user", "content": prompt}],
        )
    except anthropic.AuthenticationError as error:
        raise AIError(_no_credentials()) from error
    except anthropic.PermissionDeniedError as error:
        raise AIError(f"Your Claude credential cannot use this model: {error.message}") from error
    except anthropic.NotFoundError as error:
        raise AIError(f"Model '{model}' not found: {error.message}") from error
    except anthropic.RateLimitError as error:
        raise AIError(tr("Claude rate limit reached. Try again in a few minutes.",
                          "Claude alcanzó su límite. Intenta en unos minutos.")) from error
    except anthropic.APIStatusError as error:
        raise AIError(f"Claude API error {error.status_code}: {error.message}") from error
    except anthropic.APIConnectionError as error:
        raise AIError("Could not reach the Claude API. Check your internet connection.") from error
    except anthropic.AnthropicError as error:
        # Raised before any request when no credential is configured.
        raise AIError(_no_credentials()) from error

    if response.stop_reason == "refusal":
        category = getattr(response.stop_details, "category", None) if response.stop_details else None
        raise AIError(tr("Claude declined this analysis (category: {c}). The built-in rules findings above are still "
                         "valid.", "Claude rechazó este análisis (categoría: {c}). Los hallazgos de las reglas de "
                         "arriba siguen siendo válidos.", c=category or "unknown"))

    text = "".join(block.text for block in response.content if block.type == "text")
    return AIResult(
        provider="claude",
        model=response.model,
        text=redactor.restore(text),
        data_left_host=True,
        redacted_values=redactor.replaced,
    )


def _no_credentials() -> str:
    return tr("No Claude credentials. Run 'ant auth login' (Claude Console account) or set ANTHROPIC_API_KEY. "
              "Claude is optional and paid; the free options are the built-in rules and Ollama.",
              "No hay credenciales de Claude. Corre 'ant auth login' (cuenta de Claude Console) o define "
              "ANTHROPIC_API_KEY. Claude es opcional y de pago; lo gratis son las reglas propias y Ollama.")
