"""Logging nach stdout; Passwörter, Tokens und Schlüssel werden geschwärzt."""
from __future__ import annotations

import logging
import re
import sys

_PATTERNS = [
    # Authorization-Header: kompletter Wert (Schema + Token)
    re.compile(r"(?i)(authorization[\"']?\s*[:=]\s*[\"']?)([^\"'\r\n]+)"),
    # key=value / key: value / "key": "value"
    re.compile(
        r"(?i)((?:password|passwd|pass|secret|token|access_token|refresh_token|api[_-]?key|"
        r"client_secret|dqs_key)[\"']?\s*[:=]\s*[\"']?)([^\s\"',;&]+)"
    ),
    re.compile(r"(?i)(bearer\s+)([A-Za-z0-9._~+/=-]+)"),
    re.compile(r"(?i)(AUTHENTICATE\s+XOAUTH2\s+)(\S+)"),
    re.compile(r"(?i)(LOGIN\s+\S+\s+)(\S+)"),
]


def redact(text: str) -> str:
    for pat in _PATTERNS:
        text = pat.sub(lambda m: m.group(1) + "***", text)
    return text


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:  # noqa: BLE001
            return True
        red = redact(msg)
        if red != msg:
            record.msg = red
            record.args = ()
        return True


def setup_logging(level: str = "INFO") -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(name)s: %(message)s"))
    handler.addFilter(RedactingFilter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    # imapclient protokolliert sonst Befehle inkl. LOGIN
    logging.getLogger("imapclient").setLevel(logging.WARNING)
    logging.getLogger("httpx").setLevel(logging.WARNING)
