"""Eine Mail vollständig bewerten: Regelsatz, Absender-IP, DNSBL, Engine.

Wird von der Verarbeitung und vom Regeltester genutzt. Im Postfach passiert hier nichts.
"""
from __future__ import annotations

from typing import Awaitable, Callable

from sqlalchemy.orm import Session

from app.config import Settings
from app.db.models import Mailbox, User
from app.dnsbl.checker import CheckResult
from app.dnsbl.received import find_sender_ip
from app.providers.base import get_profile
from app.rules.engine import ScoreStrategy, Evaluation, RuleEngine
from app.rules.loader import context_for, provider_patterns, ruleset_cache
from app.rules.message import ParsedMessage
from app.services import rspamd
from app.services.dnsbl import DnsblService


async def evaluate_message(
    db: Session,
    settings: Settings,
    user: User,
    message: ParsedMessage,
    mailbox: Mailbox | None = None,
    *,
    query_dnsbl: bool = True,
    skip_dnsbl_if_whitelisted: bool = True,
    body_loader: Callable[[], Awaitable[str]] | None = None,
    dnsbl_service: DnsblService | None = None,
    record_stats: bool = True,
    raw_loader: Callable[[], Awaitable[bytes | None]] | None = None,
) -> tuple[Evaluation, CheckResult | None]:
    """Bewertet eine Mail. ``record_stats=False``: DNSBL-Zähler nicht sofort schreiben – der Aufrufer
    sammelt ``check.stats`` und schreibt sie gesammelt (keine Schreibtransaktion während IMAP-Wartezeiten)."""
    ruleset = ruleset_cache.get(db, user)
    engine = RuleEngine(ruleset, ScoreStrategy(mailbox.score_threshold if mailbox is not None else None))
    patterns: tuple[str, ...] = ()
    own_nets: tuple[str, ...] = ()
    if mailbox is not None:
        _, patterns = provider_patterns(mailbox)
        own_nets = get_profile(mailbox.provider).own_networks
    sender = find_sender_ip(message, patterns, own_nets)
    ctx = context_for(mailbox, ruleset, sender_ip=sender.ip, sender_ip_source=sender.source_text)

    check: CheckResult | None = None
    if query_dnsbl and ruleset.dnsbls:
        if not (skip_dnsbl_if_whitelisted and engine.whitelisted(message, ctx)):
            svc = dnsbl_service or DnsblService(db, settings)
            check = await svc.checker().check(
                message, list(ruleset.dnsbls), received_patterns=patterns, own_networks=own_nets,
                body_loader=body_loader, sender=sender,
            )
            ctx.dnsbl = check.outcomes
            if record_stats:
                svc.record_stats(check.stats)
    if settings.rspamd_url and raw_loader is not None and "rspamd" in {h.key for h in ruleset.heuristics} \
            and not engine.whitelisted(message, ctx):
        ctx.rspamd = await rspamd.check(settings, await raw_loader(), ip=sender.ip,
                                        sender=message.envelope_from or message.from_addr or None)
    return engine.evaluate(message, ctx), check
