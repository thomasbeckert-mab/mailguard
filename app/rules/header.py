"""Regeltyp: beliebiger Header enthält Text / passt auf Regex / Wildcard.

Eintrag: header_name = "X-Mailer", value = "MassMail", match_mode = contains|regex|wildcard.
Ohne header_name wird der Wert im Format "Name: Muster" erwartet (Schnelleingabe).
"""
from __future__ import annotations

import re

from app.rules.base import EvalContext, Hit, Matcher, RuleEntry, register_matcher
from app.rules.message import ParsedMessage
from app.rules.regex import compile_user_regex
from app.rules.wildcard import wildcard_to_regex

HEADER_NAME_RE = re.compile(r"^[!-9;-~]+$")  # druckbare Zeichen ohne ':'


def split_header_value(entry: RuleEntry) -> tuple[str, str] | None:
    name, value = entry.header_name, entry.value
    if not name:
        if ":" not in value:
            return None
        name, value = value.split(":", 1)
    name, value = name.strip(), value.strip()
    if not name or not value or not HEADER_NAME_RE.match(name):
        return None
    return name, value


@register_matcher
class HeaderMatcher(Matcher):
    type_key = "header"
    description = "Beliebiger Header enthält Text oder passt auf Regex"

    def __init__(self) -> None:
        super().__init__()
        self._rules: list[tuple[str, str, object, RuleEntry]] = []  # (name, modus, prüfer, eintrag)

    def add(self, entry: RuleEntry) -> bool:
        parsed = split_header_value(entry)
        if parsed is None:
            return False
        name, value = parsed
        mode = entry.match_mode or ("wildcard" if ("*" in value or "?" in value) else "contains")
        if mode == "regex":
            check = compile_user_regex(value)
        elif mode == "wildcard":
            check = re.compile(f"^{wildcard_to_regex(value)}$", re.IGNORECASE)
        else:
            mode, check = "contains", value.casefold()
        if check is None:
            return False
        self._rules.append((name.lower(), mode, check, entry))
        self.count += 1
        return True

    def evaluate(self, message: ParsedMessage, ctx: EvalContext) -> list[Hit]:
        hits = []
        for name, mode, check, entry in self._rules:
            if not entry.applies_to(ctx.mailbox_id):
                continue
            for value in message.get_all(name):
                if mode == "contains":
                    ok = check in value.casefold()  # type: ignore[operator]
                else:
                    ok = bool(check.search(value))  # type: ignore[attr-defined]
                if ok:
                    hits.append(self.make_hit(entry, f"Header {name}", f"„{value[:120]}“"))
                    break
        return hits
