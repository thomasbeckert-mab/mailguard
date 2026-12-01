"""Regeltyp: exakte Adresse (O(1) über ein Dict)."""
from __future__ import annotations

from app.rules.base import EvalContext, Hit, Matcher, RuleEntry, register_matcher
from app.rules.message import ParsedMessage, normalize_address


@register_matcher
class AddressMatcher(Matcher):
    type_key = "address"
    description = "Exakte Absenderadresse"

    def __init__(self) -> None:
        super().__init__()
        self._index: dict[str, list[RuleEntry]] = {}

    def add(self, entry: RuleEntry) -> bool:
        addr = normalize_address(entry.value)
        if not addr:
            return False
        self._index.setdefault(addr, []).append(entry)
        self.count += 1
        return True

    def evaluate(self, message: ParsedMessage, ctx: EvalContext) -> list[Hit]:
        hits = []
        for entry in self._index.get(message.from_addr, ()):
            if entry.applies_to(ctx.mailbox_id):
                hits.append(self.make_hit(entry, f"Adresse {message.from_addr}"))
        return hits
