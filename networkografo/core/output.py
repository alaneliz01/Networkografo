"""Results on disk and the audit log (evidence of what Networkografo ran and when)."""

from __future__ import annotations

import json
import time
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


def history(output_dir: Path, older_than_days: float | None = None, include_log: bool = False) -> list[Path]:
    """Saved results (scans, maps, reports...). The audit log only if include_log is set."""
    if not output_dir.is_dir():
        return []
    cutoff = time.time() - older_than_days * 86400 if older_than_days is not None else None
    files = []
    for path in output_dir.iterdir():
        if not path.is_file() or (path.name == AUDIT_LOG and not include_log):
            continue
        if cutoff is not None and path.stat().st_mtime > cutoff:
            continue
        files.append(path)
    return sorted(files)


def clean_history(files: list[Path]) -> int:
    """Delete the given result files. Returns the bytes freed."""
    freed = 0
    for path in files:
        try:
            freed += path.stat().st_size
            path.unlink()
        except OSError:
            continue
    return freed
