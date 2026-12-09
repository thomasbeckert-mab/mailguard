"""Heuristik: Urteil von rspamd (optional, mit RSPAMD_URL) als Punkte im Punktesystem."""
from __future__ import annotations

from app.i18n import N_
from app.rules.base import EvalContext, Heuristic, Hit, register_heuristic
from app.rules.message import ParsedMessage

ACTIONS = {"reject": "reject", "rewrite subject": "rewrite_subject", "add header": "add_header",
           "soft reject": "soft_reject", "greylist": "greylist"}


@register_heuristic
class RspamdHeuristic(Heuristic):
    key = "rspamd"
    title = "rspamd"
    description = (
        N_("Schickt die Mail an einen eigenen rspamd-Container (RSPAMD_URL) und übernimmt dessen Urteil als Punkte. "
        "Ohne RSPAMD_URL wirkungslos.")
    )
    example = N_("rspamd: „add header“ (8,2 von 15)")
    default_weights = {"reject": 5.0, "rewrite_subject": 3.0, "add_header": 3.0, "soft_reject": 1.0, "greylist": 1.0}
    weight_labels = {"reject": N_("reject"), "rewrite_subject": N_("rewrite subject"), "add_header": N_("add header"),
                     "soft_reject": N_("soft reject"), "greylist": N_("greylist")}

    def evaluate(self, message: ParsedMessage, ctx: EvalContext) -> list[Hit]:
        res = ctx.rspamd
        if res is None or res.error or not res.action:
            return []
        signal = ACTIONS.get(res.action)
        if signal is None or self.weights.get(signal, 0) <= 0:
            return []
        return [self.hit(f"rspamd: {res.action}", res.text, signals=(signal,), score=res.score,
                         symbols=res.symbols)]
