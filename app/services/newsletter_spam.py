"""Newsletter als Spam behandeln: Absender auf die persönliche Blacklist, vorhandene Mails in den Spam.

Die vorhandenen Mails werden per Server-Suche (FROM) im Posteingang, in den übrigen geprüften Ordnern und im
Newsletter-Ordner gefunden und dann normal bewertet – nur der neue Blacklist-Eintrag darf verschieben, eine
Whitelist hat also weiterhin Vorrang. Jede Verschiebung landet im Protokoll und lässt sich rückgängig machen.
"""
from __future__ import annotations

import logging

from sqlalchemy.orm import Session

from app.config import Settings
from app.db.models import LIST_BLACK, Mailbox, Newsletter, Rule, User
from app.i18n import _
from app.imap.connection import ImapError
from app.imap.manager import AsyncImap
from app.lists.validation import InvalidValue, normalize_rule
from app.services import actions
from app.services.errors import ValidationError
from app.services.processing import FolderResult, MailboxProcessor
from app.services.rules import RuleService

log = logging.getLogger(__name__)

CHUNK = 100


def blacklist_newsletter(db: Session, user: User, n: Newsletter) -> tuple[Rule, bool]:
    """Absender des Newsletters auf die Blacklist. Liefert (Eintrag, neu angelegt)."""
    if not n.sender:
        raise ValidationError(_("Kein Absender bekannt – bitte unter Listen selbst eintragen."))
    rules = RuleService(db)
    name = n.name or n.sender or n.list_key
    try:
        rule = rules.add_rule(user, LIST_BLACK, "address", n.sender, comment=f"Newsletter {name}"[:500])
        new = True
    except ValidationError:
        try:
            norm = normalize_rule("address", n.sender)
        except InvalidValue as exc:
            raise ValidationError(str(exc)) from None
        rule = rules.exists(rules.get_list(user, LIST_BLACK), norm.type, norm.value, norm.header_name)
        if rule is None:
            raise
        if not rule.enabled:
            rules.set_enabled(user, rule.id, True)
        new = False
    n.status = "spam"
    n.keep_inbox = False
    actions.log(db, user.id, "newsletter", source="Newsletter", sender=n.sender, rule_label=name[:500],
                message="Als Spam markiert – der Absender steht jetzt auf der Blacklist." if new
                else "Als Spam markiert – der Absender stand schon auf der Blacklist.")
    return rule, new


async def move_existing(db: Session, settings: Settings, imap: AsyncImap, mailbox: Mailbox, rule_id: int,
                        sender: str) -> int:
    """Vorhandene Mails des Absenders in den Spam (nur, wenn genau dieser Eintrag greift). Liefert die Anzahl."""
    user = db.get(User, mailbox.owner_id)
    if user is None or not user.is_active:
        return 0
    proc = MailboxProcessor(db, settings)
    dry = proc.is_dry_run(mailbox)
    folders = proc.folders_to_check(mailbox)
    if mailbox.newsletter_folder:
        folders.append(mailbox.newsletter_folder)
    total = 0
    for folder in dict.fromkeys(folders):
        try:
            info = await imap.select(folder)
            uids = await imap.uids_from(sender) if info.exists else []
        except ImapError as exc:
            if exc.kind in ("network", "auth", "throttle"):
                raise
            continue  # Ordner gibt es (noch) nicht
        fr = FolderResult(folder)
        for pos in range(0, len(uids), CHUNK):
            await proc._process_chunk(imap, mailbox, user, folder, fr, dry, uids[pos:pos + CHUNK], [rule_id])
            db.commit()
        total += fr.spam if dry else fr.moved
    log.info("Postfach %s: %d Mails von %s als Spam verschoben%s", mailbox.id, total, sender,
             " (Dry-Run)" if dry else "")
    return total
