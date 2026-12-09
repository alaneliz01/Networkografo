"""User preferences that persist between runs (stored in ~/.networkgrafo/settings.json)."""

from __future__ import annotations

import json
from pathlib import Path

SETTINGS_FILE = Path.home() / ".networkgrafo" / "settings.json"
# Preferences from before the rename (Networkografo -> Networkgrafo) are moved over once.
OLD_SETTINGS_FILE = Path.home() / ".networkografo" / "settings.json"
DEFAULTS = {"lang": "es", "scope_enforced": True}
LANGUAGES = {"es": "español", "en": "English"}


def load(path: Path = SETTINGS_FILE) -> dict:
    if path == SETTINGS_FILE and not path.exists() and OLD_SETTINGS_FILE.is_file():
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(OLD_SETTINGS_FILE.read_text(encoding="utf-8"), encoding="utf-8")
        except OSError:
            pass
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    return {**DEFAULTS, **(data if isinstance(data, dict) else {})}


def save(values: dict, path: Path = SETTINGS_FILE) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({**load(path), **values}, indent=2), encoding="utf-8")


def language(path: Path = SETTINGS_FILE) -> str:
    lang = load(path).get("lang", "es")
    return lang if lang in LANGUAGES else "es"


def scope_enforced(path: Path = SETTINGS_FILE) -> bool:
    """True (default): only targets in scope.toml. False: any target, with a warning and an audit log entry."""
    return load(path).get("scope_enforced", True) is not False
