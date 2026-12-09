"""Replace IPs, MACs and hostnames with placeholders before data leaves the machine."""

from __future__ import annotations

import ipaddress
import re

IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
MAC = re.compile(r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b")
TOKEN = re.compile(r"\b(?:IP|MAC|HOST)_\d+\b")


class Redactor:
    """Anonymize a scan and restore the real values in the answer.

    The same value always gets the same placeholder, so the model can still
    tell hosts apart (IP_1, IP_2...) without knowing who they are.
    """

    def __init__(self, hostnames: list[str] | None = None) -> None:
        self._to_token: dict[str, str] = {}
        self._to_value: dict[str, str] = {}
        self._counts = {"IP": 0, "MAC": 0, "HOST": 0}
        # Longest first, so "db.lab.local" is replaced before "lab.local".
        self._hostnames = sorted({h for h in hostnames or [] if h}, key=len, reverse=True)

    @classmethod
    def for_scan(cls, scan: dict) -> "Redactor":
        names = [name for host in scan.get("hosts", []) for name in host.get("hostnames", [])]
        return cls(names)

    def redact(self, value):
        if isinstance(value, dict):
            return {key: self.redact(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self.redact(item) for item in value]
        if isinstance(value, str):
            return self._redact_text(value)
        return value

    def restore(self, text: str) -> str:
        return TOKEN.sub(lambda match: self._to_value.get(match.group(0), match.group(0)), text)

    @property
    def replaced(self) -> int:
        return len(self._to_token)

    def _redact_text(self, text: str) -> str:
        for name in self._hostnames:
            text = re.sub(re.escape(name), lambda _: self._token("HOST", name), text, flags=re.IGNORECASE)
        text = MAC.sub(lambda match: self._token("MAC", match.group(0).upper()), text)
        return IPV4.sub(self._ip_token, text)

    def _ip_token(self, match: re.Match) -> str:
        value = match.group(0)
        try:
            ipaddress.IPv4Address(value)
        except ValueError:
            return value  # a version number like 999.1.2.3, not an IP
        return self._token("IP", value)

    def _token(self, kind: str, value: str) -> str:
        if value not in self._to_token:
            self._counts[kind] += 1
            token = f"{kind}_{self._counts[kind]}"
            self._to_token[value] = token
            self._to_value[token] = value
        return self._to_token[value]
