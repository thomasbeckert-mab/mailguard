"""Heuristiken auf Basis der Authentication-Results des eigenen Anbieters."""
from __future__ import annotations

from app.i18n import N_
from app.rules.authresults import summary_for
from app.rules.base import EvalContext, Heuristic, Hit, register_heuristic
from app.rules.message import ParsedMessage

_LABELS = {"dmarc=fail": "DMARC = fail", "spf=fail": "SPF = fail", "spf=softfail": "SPF = softfail"}


@register_heuristic
class AuthHeuristic(Heuristic):
    key = "auth"
    title = N_("DMARC / SPF")
    description = (
        N_("Wertet den Header Authentication-Results deines Anbieters aus. Greift bei DMARC = fail "
        "oder SPF = fail. Vom Absender eingeschleuste Header werden ignoriert.")
    )
    example = N_("dmarc=fail (p=REJECT) header.from=paypa1-secure.top")
    default_options = {"dmarc_fail": True, "spf_fail": True, "spf_softfail": False}
    default_weights = {"dmarc_fail": 5.0, "spf_fail": 3.0, "spf_softfail": 1.0}
    weight_labels = {"dmarc_fail": N_("DMARC = fail"), "spf_fail": N_("SPF = fail"), "spf_softfail": N_("SPF = softfail")}

    def evaluate(self, message: ParsedMessage, ctx: EvalContext) -> list[Hit]:
        s = summary_for(message, ctx)
        if not s.trusted_headers:
            return []
        reasons = []
        if self.options.get("dmarc_fail") and s.dmarc == "fail":
            reasons.append("dmarc=fail")
        if self.options.get("spf_fail") and s.spf == "fail":
            reasons.append("spf=fail")
        if self.options.get("spf_softfail") and s.spf == "softfail":
            reasons.append("spf=softfail")
        if not reasons:
            return []
        label = _LABELS[reasons[0]]
        signals = tuple(r.replace("=", "_") for r in reasons)  # stärkstes Signal zählt, nicht die Summe
        return [self.hit(label, f"{', '.join(reasons)} im Header von {s.authserv_id}", signals=signals,
                         auth=s.as_text())]


@register_heuristic
class DkimHeuristic(Heuristic):
    key = "dkim"
    title = N_("DKIM fehlt oder ungültig")
    description = N_("Greift, wenn die Mail keine gültige DKIM-Signatur hat. Viele kleine Absender signieren nicht – daher standardmäßig aus.")
    example = N_("dkim=none")
    default_enabled = False
    default_options = {"missing": True, "fail": True}
    default_weights = {"missing": 1.0, "fail": 2.0}
    weight_labels = {"missing": N_("Signatur fehlt"), "fail": N_("Signatur ungültig")}

    def evaluate(self, message: ParsedMessage, ctx: EvalContext) -> list[Hit]:
        s = summary_for(message, ctx)
        if not s.trusted_headers:
            return []
        if s.dkim in (None, "none") and self.options.get("missing"):
            return [self.hit("DKIM fehlt", f"keine DKIM-Signatur laut {s.authserv_id}", signals=("missing",))]
        if s.dkim in ("fail", "permerror") and self.options.get("fail"):
            return [self.hit("DKIM = fail", f"dkim={s.dkim} laut {s.authserv_id}", signals=("fail",))]
        return []
