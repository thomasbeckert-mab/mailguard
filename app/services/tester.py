"""Regeltester: Header bewerten, ohne im Postfach etwas zu tun."""
from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy.orm import Session

from app.config import Settings
from app.db.models import Mailbox, User
from app.db.scoping import get_owned
from app.dnsbl.checker import CheckResult
from app.i18n import _
from app.imap import bodystructure
from app.providers.base import get_profile
from app.rules.engine import Evaluation
from app.rules.message import parse_headers
from app.services.dnsbl import DnsblService
from app.services.errors import ValidationError
from app.services.evaluation import evaluate_message

MAX_HEADER_BYTES = 256 * 1024
PROFILES = ("gmail", "outlook", "icloud")


@dataclass
class TestOutcome:
    evaluation: Evaluation
    check: CheckResult | None
    mailbox: Mailbox | None
    profile_label: str


def context_mailbox(db: Session, user: User, choice: str | None) -> tuple[Mailbox | None, str]:
    """choice: 'mb:<id>' (eigenes Postfach) oder 'profile:<anbieter>' (nur Erkennungsmuster)."""
    choice = (choice or "").strip()
    if choice.startswith("mb:"):
        mb = get_owned(db, Mailbox, choice[3:], user)
        return mb, mb.email
    if choice.startswith("profile:") and choice[8:] in PROFILES:
        p = get_profile(choice[8:])
        # vorübergehendes Objekt nur für die Erkennungsmuster – wird nicht gespeichert
        return Mailbox(provider=p.key, email="", host=p.host or "", username="", auth_type=p.default_auth,
                       owner_id=user.id), _("Profil %(name)s", name=p.name)
    return None, _("ohne Anbieter-Profil")


async def run_test(db: Session, settings: Settings, user: User, raw: str, choice: str | None, live_dnsbl: bool,
                   dnsbl_service: DnsblService | None = None) -> TestOutcome:
    data = (raw or "").replace("\r\n", "\n").encode("utf-8", "replace")
    if not data.strip():
        raise ValidationError(_("Bitte Mail-Header einfügen."), "headers")
    if len(data) > MAX_HEADER_BYTES:
        raise ValidationError(_("Die Header sind zu groß (max. 256 KB)."), "headers")
    if b":" not in data.split(b"\n", 1)[0]:
        raise ValidationError(_("Das sieht nicht nach Mail-Headern aus (erwartet z. B. „From: …“)."), "headers")
    mailbox, label = context_mailbox(db, user, choice)
    message = parse_headers(data if b"\n\n" in data else data + b"\n\n")
    if b"\n\n" in data.strip():  # ganze Mail eingefügt: Anhänge wie aus der BODYSTRUCTURE ermitteln
        message.attachments = bodystructure.attachments(bodystructure.from_message(data))
    full = b"\n\n" in data.strip()

    async def raw_loader() -> bytes | None:  # rspamd nur mit ganzer Mail und nur bei Live-Abfrage
        return data.replace(b"\n", b"\r\n")

    ev, check = await evaluate_message(db, settings, user, message, mailbox, query_dnsbl=live_dnsbl,
                                       skip_dnsbl_if_whitelisted=False, dnsbl_service=dnsbl_service,
                                       raw_loader=raw_loader if (full and live_dnsbl) else None)
    if mailbox is not None and mailbox.id is None and mailbox in db:
        db.expunge(mailbox)
    return TestOutcome(ev, check, mailbox, label)
