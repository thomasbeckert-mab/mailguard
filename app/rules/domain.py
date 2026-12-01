"""Regeltyp: Domain inkl. Subdomains.

Suche über die Domain und alle übergeordneten Domains im Dict – unabhängig von der Listengröße
(eine Mail von a.b.example.com prüft example.com, b.example.com, a.b.example.com).
"""
from __future__ import annotations

from app.rules.base import EvalContext, Hit, Matcher, RuleEntry, register_matcher
from app.rules.message import ParsedMessage, normalize_domain


def parent_domains(domain: str) -> list[str]:
    parts = domain.split(".")
    return [".".join(parts[i:]) for i in range(len(parts))]


def clean_domain_value(value: str) -> str:
    v = value.strip().lower()
    if v.startswith("@"):
        v = v[1:]
    if v.startswith("*."):
        v = v[2:]
    return normalize_domain(v)


@register_matcher
class DomainMatcher(Matcher):
    type_key = "domain"
    description = "Domain inkl. Subdomains"

    def __init__(self) -> None:
        super().__init__()
        self._index: dict[str, list[RuleEntry]] = {}

    def add(self, entry: RuleEntry) -> bool:
        d = clean_domain_value(entry.value)
        if not d or "@" in d or " " in d:
            return False
        self._index.setdefault(d, []).append(entry)
        self.count += 1
        return True

    def lookup(self, domain: str) -> list[tuple[str, RuleEntry]]:
        out = []
        if not domain:
            return out
        for candidate in parent_domains(domain):
            for entry in self._index.get(candidate, ()):
                out.append((candidate, entry))
        return out

    def evaluate(self, message: ParsedMessage, ctx: EvalContext) -> list[Hit]:
        hits = []
        for matched, entry in self.lookup(message.from_domain):
            if entry.applies_to(ctx.mailbox_id):
                reason = "" if matched == message.from_domain else f"Subdomain von {matched}"
                hits.append(self.make_hit(entry, f"Domain {matched}", reason))
        return hits
