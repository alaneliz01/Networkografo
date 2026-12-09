"""Output language (Spanish or English) for everything Networkgrafo prints.

Every message lives next to its translation:  tr("Saved to {path}", "Guardado en {path}", path=p)
The language comes from your settings (nwg settings --lang es|en) unless a
command sets it with --lang.
"""

from __future__ import annotations

from networkgrafo.core import settings

_STATE: dict[str, str | None] = {"lang": None}


def set_lang(lang: str | None) -> None:
    _STATE["lang"] = lang if lang in settings.LANGUAGES else None


def lang() -> str:
    return _STATE["lang"] or settings.language()


def tr(english: str, spanish: str, **values: object) -> str:
    text = spanish if lang() == "es" else english
    return text.format(**values) if values else text


SEVERITY = {
    "critical": ("CRITICAL", "CRÍTICO"), "high": ("HIGH", "ALTO"), "medium": ("MEDIUM", "MEDIO"),
    "low": ("LOW", "BAJO"), "info": ("INFO", "INFO"),
}


def severity(level: str) -> str:
    english, spanish = SEVERITY.get(level, (level.upper(), level.upper()))
    return tr(english, spanish)
