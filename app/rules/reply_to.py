"""Heuristik: Antworten gehen an eine andere Domain als der Absender (Reply-To ≠ From).

Typisch für Betrug („Antworten Sie an buchhaltung@gmail.com“). Allein kein sicheres Zeichen – Newsletter und
Mailinglisten setzen oft ein abweichendes Reply-To –, deshalb nur wenige Punkte; deutlich mehr, wenn die
Antwort an einen Freemail-Anbieter gehen soll, der Absender aber keiner ist.
"""
from __future__ import annotations

from app.i18n import N_
from app.rules.base import EvalContext, Heuristic, Hit, register_heuristic
from app.rules.confusables import registrable_domain
from app.rules.message import ParsedMessage, domain_of

FREEMAIL = {
    "gmail.com", "googlemail.com", "outlook.com", "outlook.de", "hotmail.com", "hotmail.de", "live.com", "live.de",
    "msn.com", "yahoo.com", "yahoo.de", "ymail.com", "aol.com", "aol.de", "icloud.com", "me.com", "mac.com",
    "gmx.de", "gmx.net", "gmx.at", "gmx.ch", "gmx.com", "web.de", "t-online.de", "freenet.de", "mail.de",
    "proton.me", "protonmail.com", "pm.me", "mail.ru", "yandex.com", "yandex.ru", "zoho.com", "tutanota.com",
}


@register_heuristic
class ReplyToHeuristic(Heuristic):
    key = "reply_to"
    title = N_("Antwortadresse weicht ab")
    description = (
        N_("Reply-To zeigt auf eine andere Domain als der Absender. Wenige Punkte, weil Newsletter das oft tun – "
        "mehr, wenn Antworten an einen Freemail-Anbieter (z. B. Gmail, GMX) gehen sollen.")
    )
    example = N_('From: rechnung@firma.example · Reply-To: firma.buchhaltung@gmail.com')
    default_weights = {"other_domain": 1.0, "freemail": 3.0}
    weight_labels = {"other_domain": N_("andere Domain"), "freemail": N_("an Freemail-Anbieter")}

    def evaluate(self, message: ParsedMessage, ctx: EvalContext) -> list[Hit]:
        reply_domain = domain_of(message.reply_to)
        if not reply_domain or not message.from_domain:
            return []
        reply_reg, from_reg = registrable_domain(reply_domain), registrable_domain(message.from_domain)
        if reply_reg == from_reg:
            return []
        if reply_reg in FREEMAIL and from_reg not in FREEMAIL:
            return [self.hit("Antworten an Freemail-Adresse",
                             f"Absender {message.from_domain}, Antworten an {message.reply_to}",
                             signals=("freemail",), reply_to=message.reply_to)]
        return [self.hit("Antwortadresse weicht ab", f"Absender {message.from_domain}, Antworten an {reply_domain}",
                         signals=("other_domain",), reply_to=message.reply_to)]
