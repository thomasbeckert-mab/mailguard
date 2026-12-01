"""Mitgelieferte Abo-Vorlagen (nicht standardmäßig aktiv).

Geprüft am 01.12.2026: beide Adressen erreichbar, Format "ein Eintrag pro Zeile".
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class SubscriptionTemplate:
    key: str
    name: str
    url: str
    format: str
    kind: str
    rule_type: str
    interval_hours: int
    description: str
    homepage: str


TEMPLATES: dict[str, SubscriptionTemplate] = {
    t.key: t
    for t in (
        SubscriptionTemplate(
            key="disposable_blocklist",
            name="Wegwerf-E-Mail-Domains",
            url="https://raw.githubusercontent.com/disposable-email-domains/disposable-email-domains/main/disposable_email_blocklist.conf",
            format="txt",
            kind="black",
            rule_type="domain",
            interval_hours=24,
            description="Gepflegte Liste von Wegwerf-Adressdiensten (ca. 10.000 Domains), konservativ.",
            homepage="https://github.com/disposable-email-domains/disposable-email-domains",
        ),
        SubscriptionTemplate(
            key="disposable_large",
            name="Wegwerf-E-Mail-Domains (umfangreich)",
            url="https://raw.githubusercontent.com/disposable/disposable-email-domains/master/domains.txt",
            format="txt",
            kind="black",
            rule_type="domain",
            interval_hours=24,
            description="Sehr umfangreiche, automatisch gesammelte Liste (über 100.000 Domains). Mehr Treffer, "
                        "aber auch mehr Fehltreffer möglich.",
            homepage="https://github.com/disposable/disposable-email-domains",
        ),
    )
}
