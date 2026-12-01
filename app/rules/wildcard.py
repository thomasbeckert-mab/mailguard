"""Regeltyp: Wildcard.

`*` = beliebig viele Zeichen, `?` = genau ein Zeichen.
Mit `@` gilt das Muster für die ganze Adresse (`*@*.xyz`), ohne `@` für die Domain (`*.xyz`).
Alle Muster werden zu je einer kombinierten Regex zusammengefasst.
"""
from __future__ import annotations

import re

from app.rules.base import EvalContext, Hit, Matcher, RuleEntry, register_matcher
from app.rules.message import ParsedMessage

MAX_PATTERN = 500
CHUNK = 200  # Python-Regex verträgt keine beliebig vielen Gruppen


def wildcard_to_regex(pattern: str) -> str:
    out = []
    for ch in pattern.strip().lower():
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch))
    return "".join(out)


class _Compiled:
    def __init__(self, entries: list[RuleEntry]):
        self.entries = entries
        self.regexes: list[re.Pattern[str]] = []
        for start in range(0, len(entries), CHUNK):
            chunk = entries[start : start + CHUNK]
            alt = "|".join(f"(?P<g{start + i}>{wildcard_to_regex(e.value)})" for i, e in enumerate(chunk))
            self.regexes.append(re.compile(f"^(?:{alt})$"))

    def matches(self, text: str) -> list[RuleEntry]:
        found = []
        if not text:
            return found
        for rx in self.regexes:
            # Je Chunk meldet die Kombi-Regex die erste passende Alternative. Für die
            # Entscheidung reicht das; weitere Muster desselben Chunks zählen nicht mit.
            m = rx.match(text)
            if m:
                for name, val in m.groupdict().items():
                    if val is not None:
                        found.append(self.entries[int(name[1:])])
        return found


@register_matcher
class WildcardMatcher(Matcher):
    type_key = "wildcard"
    description = "Wildcard (* und ?), z. B. *@*.xyz"

    def __init__(self) -> None:
        super().__init__()
        self._address: list[RuleEntry] = []
        self._domain: list[RuleEntry] = []
        self._ca: _Compiled | None = None
        self._cd: _Compiled | None = None

    def add(self, entry: RuleEntry) -> bool:
        v = entry.value.strip()
        if not v or len(v) > MAX_PATTERN or v.replace("*", "").replace("?", "").strip(".@") == "":
            return False  # "*" allein würde alles treffen
        (self._address if "@" in v else self._domain).append(entry)
        self.count += 1
        return True

    def finalize(self) -> None:
        self._ca = _Compiled(self._address)
        self._cd = _Compiled(self._domain)

    def evaluate(self, message: ParsedMessage, ctx: EvalContext) -> list[Hit]:
        if self._ca is None:
            self.finalize()
        hits = []
        for entry in self._ca.matches(message.from_addr):  # type: ignore[union-attr]
            if entry.applies_to(ctx.mailbox_id):
                hits.append(self.make_hit(entry, f"Wildcard {entry.value}", f"{message.from_addr} passt"))
        for entry in self._cd.matches(message.from_domain):  # type: ignore[union-attr]
            if entry.applies_to(ctx.mailbox_id):
                hits.append(self.make_hit(entry, f"Wildcard {entry.value}", f"{message.from_domain} passt"))
        return hits
