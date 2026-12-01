"""Regeltyp: Regex auf die Absenderadresse (ohne Groß-/Kleinschreibung)."""
from __future__ import annotations

import logging
import re

from app.rules.base import EvalContext, Hit, Matcher, RuleEntry, register_matcher
from app.rules.message import ParsedMessage

log = logging.getLogger(__name__)
MAX_PATTERN = 500


def compile_user_regex(pattern: str) -> re.Pattern[str] | None:
    """Kompiliert ein Benutzer-Muster; ungültige oder zu lange Muster ergeben None."""
    if not pattern or len(pattern) > MAX_PATTERN:
        return None
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error:
        return None


def validate_regex(pattern: str) -> str | None:
    if len(pattern) > MAX_PATTERN:
        return f"Muster ist zu lang (max. {MAX_PATTERN} Zeichen)."
    try:
        re.compile(pattern)
    except re.error as exc:
        return f"Ungültiger regulärer Ausdruck: {exc}"
    return None


@register_matcher
class RegexMatcher(Matcher):
    type_key = "regex"
    description = "Regulärer Ausdruck auf die Absenderadresse"

    def __init__(self) -> None:
        super().__init__()
        self._rules: list[tuple[re.Pattern[str], RuleEntry]] = []

    def add(self, entry: RuleEntry) -> bool:
        rx = compile_user_regex(entry.value)
        if rx is None:
            log.warning("Ungültige Regex-Regel %s übersprungen", entry.ref)
            return False
        self._rules.append((rx, entry))
        self.count += 1
        return True

    def evaluate(self, message: ParsedMessage, ctx: EvalContext) -> list[Hit]:
        hits = []
        if not message.from_addr:
            return hits
        for rx, entry in self._rules:
            if entry.applies_to(ctx.mailbox_id) and rx.search(message.from_addr):
                hits.append(self.make_hit(entry, f"Regex {entry.value}", f"{message.from_addr} passt"))
        return hits
