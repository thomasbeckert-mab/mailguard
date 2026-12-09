"""Heuristik: gefälschter Anzeigename (Marke im Namen, Absenderdomain gehört nicht zur Marke)."""
from __future__ import annotations

import re

from app.i18n import N_
from app.rules.base import EvalContext, Heuristic, Hit, register_heuristic
from app.rules.confusables import skeleton
from app.rules.message import ParsedMessage

_ADDR_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


@register_heuristic
class DisplayNameHeuristic(Heuristic):
    key = "display_name"
    title = N_("Gefälschter Anzeigename")
    description = (
        N_("Der Anzeigename enthält eine geschützte Marke (z. B. PayPal, Sparkasse, DHL), die "
        "Absenderdomain gehört aber nicht zu dieser Marke. Auch mit Tricks wie „PayPaI“ oder „Amaz0n“.")
    )
    example = N_('"PayPal" <service@paypa1-secure.top>')

    def evaluate(self, message: ParsedMessage, ctx: EvalContext) -> list[Hit]:
        if not message.from_name or not message.from_domain:
            return []
        # Adressen im Anzeigenamen ("service@paypal.de") vorher zerlegen – sonst wird "@" zu "a"
        name = _ADDR_RE.sub(lambda m: m.group(0).replace("@", " "), message.from_name)
        norm = re.sub(r"[^a-z0-9]+", " ", skeleton(name))
        hits = []
        for brand in ctx.brands:
            if brand.pattern is None or not brand.pattern.search(norm):
                continue
            if brand.owns(message.from_domain):
                continue
            allowed = ", ".join(brand.plain_domains[:3])
            hits.append(
                self.hit(
                    "Gefälschter Anzeigename",
                    f"„{brand.name}“ ≠ {message.from_domain} (erlaubt: {allowed})",
                    brand=brand.name,
                )
            )
            break  # eine Marke reicht als Begründung
        return hits
