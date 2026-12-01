"""Regeltyp: Betreff enthält (Standard) oder Betreff passt auf Regex (match_mode='regex')."""
from __future__ import annotations

from app.rules.base import EvalContext, Hit, Matcher, RuleEntry, register_matcher
from app.rules.message import ParsedMessage
from app.rules.regex import compile_user_regex


@register_matcher
class SubjectMatcher(Matcher):
    type_key = "subject"
    description = "Betreff enthält Text oder passt auf Regex"

    def __init__(self) -> None:
        super().__init__()
        self._contains: list[tuple[str, RuleEntry]] = []
        self._regex: list[tuple[object, RuleEntry]] = []

    def add(self, entry: RuleEntry) -> bool:
        if not entry.value.strip():
            return False
        if entry.match_mode == "regex":
            rx = compile_user_regex(entry.value)
            if rx is None:
                return False
            self._regex.append((rx, entry))
        else:
            self._contains.append((entry.value.strip().casefold(), entry))
        self.count += 1
        return True

    def evaluate(self, message: ParsedMessage, ctx: EvalContext) -> list[Hit]:
        hits = []
        subject = message.subject
        if not subject:
            return hits
        folded = subject.casefold()
        for needle, entry in self._contains:
            if entry.applies_to(ctx.mailbox_id) and needle in folded:
                hits.append(self.make_hit(entry, f"Betreff enthält „{entry.value}“"))
        for rx, entry in self._regex:
            if entry.applies_to(ctx.mailbox_id) and rx.search(subject):  # type: ignore[attr-defined]
                hits.append(self.make_hit(entry, f"Betreff passt auf {entry.value}"))
        return hits
