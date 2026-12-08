"""Results on disk and the audit log (evidence of what Networkografo ran and when)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

AUDIT_LOG = "audit-log.jsonl"


def _timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def write_json(output_dir: Path, prefix: str, data: dict) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / f"{prefix}-{_timestamp()}.json"
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def write_text(output_dir: Path, prefix: str, text: str, suffix: str = ".md") -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / f"{prefix}-{_timestamp()}{suffix}"
    path.write_text(text, encoding="utf-8")
    return path


def log_action(output_dir: Path, action: str, **details: object) -> None:
    """Append one line to the audit log."""
    output_dir.mkdir(parents=True, exist_ok=True)
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "action": action,
        **details,
    }
    with (output_dir / AUDIT_LOG).open("a", encoding="utf-8") as log:
        log.write(json.dumps(entry, ensure_ascii=False) + "\n")
