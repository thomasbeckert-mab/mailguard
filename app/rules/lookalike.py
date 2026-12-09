"""Heuristik: Absenderdomain ähnelt einer geschützten Domain, ist aber nicht identisch.

Geprüft werden (gegen alle Markendomains und die Zusatzliste):
- Ziffern-/Buchstabentausch und Homoglyphen inkl. IDN/Punycode (paypa1, раypal, xn--...)
- Tippfehler-Domains über Damerau-Levenshtein (amazom.de, paypla.com)
- geschützter Name als Bestandteil (paypal-secure.top, paypa1-login.com)
- geschützte Domain als Subdomain einer fremden Domain (paypal.com.konto-check.top)
"""
from __future__ import annotations

import re

from app.i18n import N_
from app.rules.base import EvalContext, Heuristic, Hit, register_heuristic
from app.rules.confusables import describe_swap, is_idn, levenshtein, name_label, skeleton, to_unicode
from app.rules.message import ParsedMessage, normalize_domain


def _protected(ctx: EvalContext, extra: list[str]) -> list[tuple[str, str]]:
    """Liste (geschützte Domain, Markenname)."""
    out: list[tuple[str, str]] = []
    for brand in ctx.brands:
        for d in brand.plain_domains:
            out.append((d, brand.name))
    for d in list(ctx.protected_domains) + list(extra or []):
        d = normalize_domain(d)
        if d and "*" not in d:
            out.append((d, d))
    return out


def check_lookalike(domain: str, protected: list[tuple[str, str]], owns=None) -> tuple[str, str] | None:
    """Gibt (geschützte Domain, Begründung) zurück oder None."""
    domain = normalize_domain(domain)
    if not domain:
        return None
    # Legitim: identisch, Subdomain einer geschützten Domain oder per Markenmuster erlaubt
    for p, _ in protected:
        if domain == p or domain.endswith("." + p):
            return None
    if owns is not None and owns(domain):
        return None

    uni = to_unicode(domain)
    label = name_label(uni)
    label_skel = skeleton(label)
    tokens = [t for t in re.split(r"[-_.]", label_skel) if t]
    idn = is_idn(domain)

    for p, _brand in protected:
        p_label = name_label(p)
        p_skel = skeleton(p_label)
        if len(p_skel) < 3:
            continue
        # 1) Tausch/Homoglyphe: gleiche Vergleichsform, andere Schreibweise
        if label_skel == p_skel and label != p_label:
            how = "IDN/Punycode, " + describe_swap(label, p_label) if idn else describe_swap(label, p_label)
            return p, f"{label} ≈ {p_label} ({how})"
        # 2) geschützte Domain als Subdomain einer fremden Domain
        if (domain.startswith(p + ".") or f".{p}." in domain) and len(p_label) >= 3:
            return p, f"{p} steckt als Subdomain in {domain}"
        # 3) Name als Bestandteil (paypal-secure, paypa1-login)
        if len(p_skel) >= 4 and p_skel in tokens and label_skel != p_skel:
            how = "" if p_label in label else f", {describe_swap(label, p_label)}"
            return p, f"{label} enthält „{p_label}“{how}"
        # 4) Tippfehler
        if len(p_skel) >= 5 and label_skel != p_skel:
            limit = 2 if len(p_skel) >= 9 else 1
            if levenshtein(label_skel, p_skel, limit) <= limit:
                return p, f"{label} ≈ {p_label} (Tippfehler-Domain)"
    return None


@register_heuristic
class LookalikeHeuristic(Heuristic):
    key = "lookalike"
    title = N_("Ähnliche Domain")
    description = (
        N_("Die Absenderdomain ähnelt einer geschützten Domain (Tippfehler, 0/o, 1/l, Sonderzeichen, "
        "Punycode), ist aber nicht identisch.")
    )
    example = N_("paypa1.de statt paypal.de")
    default_options = {"extra_domains": []}

    def evaluate(self, message: ParsedMessage, ctx: EvalContext) -> list[Hit]:
        protected = ctx.cached("lookalike.protected", lambda: _protected(ctx, self.options.get("extra_domains", [])))
        owns = (lambda d: any(b.owns(d) for b in ctx.brands)) if ctx.brands else None
        checked: set[str] = set()
        for domain in message.sender_domains:
            if domain in checked:
                continue
            checked.add(domain)
            res = check_lookalike(domain, protected, owns)
            if res:
                target, reason = res
                return [self.hit("Ähnliche Domain", reason, target=target, domain=domain)]
        return []
