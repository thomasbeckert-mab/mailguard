"""Verarbeitung eines Postfachs: neue Mails prüfen und Treffer in den Spam-Ordner verschieben.

- Nur neue Mails: UIDVALIDITY und letzte UID je Ordner werden gespeichert. Beim ersten Lauf
  (oder nach geänderter UIDVALIDITY) wird nur ein Startpunkt gesetzt – vorhandene Mails bleiben
  unangetastet, dafür gibt es "rückwirkend prüfen".
- Nur Header per BODY.PEEK[HEADER]; den Mailtext lädt nur, wer ihn braucht (URIBL), ebenfalls PEEK.
- Treffer: Keyword $MailguardSpam (wenn erlaubt), MOVE in den Spam-Ordner, Aktion/Protokoll/DB.
- Dry-Run global (DRY_RUN) oder je Postfach: nur protokollieren, nichts verschieben.
- Von mailguard verschobene Mails, die wieder in der INBOX auftauchen, gelten als zurückgeholt
  und werden nie erneut verschoben (Lernfunktion: Ereignis mail_rescued).
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any
from collections.abc import Collection
from dataclasses import dataclass, field
from datetime import date, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.db.base import utcnow
from app.db.models import FolderState, MailAction, Mailbox, MovedMail, User
from app.dnsbl.checker import ListStats, merge_stats
from app.events.bus import MAIL_MOVED, MAIL_RESCUED, bus
from app.imap import bodystructure
from app.imap.connection import FetchedHeader, ImapError
from app.imap.manager import AsyncImap
from app.learning.control import process_control_folders
from app.learning.rescue import observe_spam_folder, suggest_rescue
from app.learning.sent import learn_from_sent
from app.rules.engine import Evaluation
from app.rules.message import ParsedMessage, parse_headers
from app.rules.newsletter import NewsletterInfo
from app.rules.newsletter import auth_ok as newsletter_auth_ok
from app.rules.newsletter import detect as detect_newsletter
from app.services import actions, newsletters, rspamd
from app.services.dnsbl import DnsblService
from app.services.evaluation import evaluate_message
from app.services.mailtext import decode_text

log = logging.getLogger(__name__)

MAX_PER_RUN = 500  # neue Mails je Ordner und Lauf (Rest folgt im nächsten Lauf)
MAX_RETRO = 5000
MAX_ALL = 100_000  # „alle Mails“: höchstens so viele je Ordner, neueste zuerst
RETRO_CHUNK = 100  # rückwirkend: kleine Blöcke, jeder wird sofort verschoben und festgehalten
EVAL_CONCURRENCY = 8


@dataclass
class FolderResult:
    folder: str
    checked: int = 0
    spam: int = 0
    moved: int = 0
    rescued: int = 0
    newsletters: int = 0
    baseline: bool = False
    error: str | None = None


@dataclass
class RunResult:
    mailbox_id: int
    dry_run: bool
    folders: list[FolderResult] = field(default_factory=list)
    error: str | None = None
    new_black_rule_ids: list[int] = field(default_factory=list)  # aus Steuerordnern gelernt

    @property
    def checked(self) -> int:
        return sum(f.checked for f in self.folders)

    @property
    def spam(self) -> int:
        return sum(f.spam for f in self.folders)

    @property
    def moved(self) -> int:
        return sum(f.moved for f in self.folders)


@dataclass
class RetroProgress:
    """Fortschritt eines rückwirkenden Laufs über Neuverbindungen hinweg.

    Rückwirkende Läufe gehen die Mails von neu nach alt in Blöcken zu RETRO_CHUNK durch. Reißt die
    Verbindung ab (iCloud trennt bei langen Läufen), macht der nächste Versuch unterhalb des letzten
    fertigen Blocks weiter, statt von vorn zu beginnen."""

    done_below: dict[str, tuple[int | None, int]] = field(default_factory=dict)  # Ordner -> (UIDVALIDITY, UID)
    blocks: int = 0  # fertig festgehaltene Blöcke (Maß für Fortschritt)
    runs: int = 0  # gestartete Versuche
    error: Exception | None = None  # Fehler des letzten Versuchs
    _carry: dict[str, FolderResult] = field(default_factory=dict)  # Zählung abgebrochener Versuche
    _live: dict[str, FolderResult] = field(default_factory=dict)  # festgehaltene Zählung des laufenden Versuchs

    def block_done(self, folder: str, uidvalidity: int | None, lowest_uid: int, fr: FolderResult) -> None:
        self.done_below[folder] = (uidvalidity, lowest_uid)
        self.blocks += 1
        self._live[folder] = FolderResult(folder, fr.checked, fr.spam, fr.moved, fr.rescued, fr.newsletters)

    def resume_below(self, folder: str, uidvalidity: int | None) -> int | None:
        mark = self.done_below.get(folder)
        return mark[1] if mark is not None and mark[0] == uidvalidity else None

    def failed(self, exc: Exception) -> None:
        """Versuch abgebrochen: seine festgehaltenen Blöcke für das Endergebnis aufheben."""
        self.error = exc
        for name, fr in self._live.items():
            c = self._carry.setdefault(name, FolderResult(name))
            for k in ("checked", "spam", "moved", "rescued", "newsletters"):
                setattr(c, k, getattr(c, k) + getattr(fr, k))
        self._live = {}

    def merge_into(self, res: RunResult) -> None:
        """Zählungen früherer, abgebrochener Versuche zum Ergebnis des letzten addieren."""
        by_name = {f.folder: f for f in res.folders}
        for name, c in self._carry.items():
            fr = by_name.get(name)
            if fr is None:
                fr = FolderResult(name)
                res.folders.append(fr)
            for k in ("checked", "spam", "moved", "rescued", "newsletters"):
                setattr(fr, k, getattr(fr, k) + getattr(c, k))
        self._carry, self._live = {}, {}


@dataclass
class _Candidate:
    fetched: FetchedHeader
    message: ParsedMessage
    evaluation: Evaluation


class MailboxProcessor:
    def __init__(self, db: Session, settings: Settings, dnsbl: DnsblService | None = None):
        self.db = db
        self.settings = settings
        self.dnsbl = dnsbl or DnsblService(db, settings)

    def is_dry_run(self, mailbox: Mailbox) -> bool:
        return self.settings.dry_run or bool(mailbox.dry_run)

    def folders_to_check(self, mailbox: Mailbox) -> list[str]:
        skip = {f for f in (mailbox.spam_folder, mailbox.trash_folder, mailbox.newsletter_folder) if f}
        return [f for f in (mailbox.checked_folders or ["INBOX"]) if f not in skip]

    # ------------------------------------------------------------------ Einstieg

    async def run(self, imap: AsyncImap, mailbox: Mailbox, *, retro_days: int | None = None,
                  folders: list[str] | None = None, only_rule_ids: Collection[int] | None = None,
                  progress: RetroProgress | None = None) -> RunResult:
        """``only_rule_ids``: nur Mails verschieben, bei denen einer dieser Einträge greift (rückwirkend nach
        dem Anlegen eines Blacklist-Eintrags) – andere Regeln und Heuristiken lösen dann nichts aus."""
        user = self.db.get(User, mailbox.owner_id)
        dry = self.is_dry_run(mailbox)
        result = RunResult(mailbox.id, dry)
        if user is None or not user.is_active:
            result.error = "Besitzer ist gesperrt."
            return result
        previous_run = mailbox.last_run_at
        learning = folders is None and retro_days is None
        if learning and not dry:  # Steuerordner verschieben Mails – im Dry-Run nicht
            ctrl = await self._learn("Steuerordner", mailbox, process_control_folders(self.db, imap, mailbox, user))
            if ctrl is not None:
                result.new_black_rule_ids = list(ctrl.new_black_rule_ids)
        for folder in folders or self.folders_to_check(mailbox):
            fr = FolderResult(folder)
            try:
                await self._process_folder(imap, mailbox, user, folder, fr, dry, retro_days, only_rule_ids,
                                           progress)
            except ImapError as exc:
                fr.error = exc.message
                if exc.kind != "network":  # Netzaussetzer zeigt der Postfachstatus (ab dem 3. Mal als Fehler)
                    actions.log(self.db, mailbox.owner_id, "error", mailbox=mailbox, source="System", level="error",
                                message=f"Ordner {folder}: {exc.message}")
                if exc.kind in ("network", "auth", "throttle"):
                    result.folders.append(fr)
                    raise  # Verbindung unbrauchbar – der Connector setzt Status und Pause
            result.folders.append(fr)
            self.db.commit()
        if learning:  # beides ändert nur die eigenen Listen/Vorschläge, nichts im Postfach
            await self._learn("Spam-Ordner", mailbox, observe_spam_folder(self.db, imap, mailbox, user, previous_run))
            await self._learn("Gesendet", mailbox, learn_from_sent(self.db, imap, mailbox, user))
        mailbox.last_run_at = utcnow()
        self.db.commit()
        log.info("Postfach %s: %d geprüft, %d Spam, %d verschoben%s", mailbox.id, result.checked, result.spam,
                 result.moved, " (Dry-Run)" if dry else "")
        return result

    async def learn_control(self, imap: AsyncImap, mailbox: Mailbox) -> list[int]:
        """Nur die Steuerordner auswerten (zwischendurch aus dem IDLE-Wächter). Liefert neue Blacklist-Einträge."""
        user = self.db.get(User, mailbox.owner_id)
        if user is None or not user.is_active or not mailbox.control_folders or self.is_dry_run(mailbox):
            return []
        ctrl = await self._learn("Steuerordner", mailbox, process_control_folders(self.db, imap, mailbox, user))
        return list(ctrl.new_black_rule_ids) if ctrl is not None else []

    async def _learn(self, what: str, mailbox: Mailbox, coro) -> Any:
        """Lernschritt ausführen; Fehler werden protokolliert und stoppen den Lauf nicht."""
        try:
            res = await coro
            self.db.commit()
            return res
        except ImapError as exc:
            self.db.rollback()
            if exc.kind != "network":  # Netzaussetzer: Postfachstatus und Neuverbinden regeln das, kein Eintrag
                actions.log(self.db, mailbox.owner_id, "error", mailbox=mailbox, source=what, level="error",
                            message=f"{what}: {exc.message}")
                self.db.commit()
            if exc.kind in ("network", "auth", "throttle"):
                raise

    # ------------------------------------------------------------------ Ordner

    def _state(self, mailbox: Mailbox, folder: str) -> FolderState | None:
        return self.db.scalar(select(FolderState).where(FolderState.mailbox_id == mailbox.id,
                                                        FolderState.folder == folder))

    async def _process_folder(self, imap: AsyncImap, mailbox: Mailbox, user: User, folder: str, fr: FolderResult,
                              dry: bool, retro_days: int | None, only_rule_ids: Collection[int] | None = None,
                              progress: RetroProgress | None = None) -> None:
        info = await imap.select(folder)
        state = self._state(mailbox, folder)
        if retro_days is None and (state is None or state.uidvalidity != info.uidvalidity):
            uids = await imap.all_uids() if info.exists else []
            start = max(uids) if uids else max(0, (info.uidnext or 1) - 1)
            if state is not None:
                log.warning("Postfach %s, Ordner %s: UIDVALIDITY geändert – neuer Startpunkt", mailbox.id, folder)
            else:
                state = FolderState(mailbox_id=mailbox.id, folder=folder)
                self.db.add(state)
            state.uidvalidity, state.last_uid = info.uidvalidity, start
            fr.baseline = True
            return

        if retro_days == 0:  # „auf alle Mails anwenden“
            uids = (await imap.all_uids())[-MAX_ALL:]
        elif retro_days is not None:
            since = date.today() - timedelta(days=max(1, retro_days))
            uids = (await imap.uids_since(since))[-MAX_RETRO:]
        else:
            uids = (await imap.uids_after(state.last_uid))[:MAX_PER_RUN]
        retro = retro_days is not None
        if retro:
            # Neueste zuerst (dort liegt meist der aktuelle Spam) und in kleinen Blöcken: jeder Block wird
            # sofort verschoben und festgehalten. Nach einem Verbindungsabbruch geht es unterhalb weiter.
            uids = sorted(uids, reverse=True)
            below = progress.resume_below(folder, info.uidvalidity) if progress is not None else None
            if below is not None:
                uids = [u for u in uids if u < below]
        if not uids:
            return

        size = RETRO_CHUNK if retro else MAX_PER_RUN
        for pos in range(0, len(uids), size):
            block = uids[pos:pos + size]
            await self._process_chunk(imap, mailbox, user, folder, fr, dry, block, only_rule_ids)
            if retro:
                self.db.commit()
                if progress is not None:
                    progress.block_done(folder, info.uidvalidity, min(block), fr)
            elif pos + size < len(uids):
                self.db.commit()  # große Läufe stückweise festhalten

        # Startpunkt nur weiterrücken, wenn er zur aktuellen UIDVALIDITY gehört (rückwirkend ohne
        # Startpunkt: der nächste normale Lauf setzt ihn)
        # Nicht bei einem Lauf nur für einzelne Einträge: die übrigen Mails wurden dabei nicht voll geprüft.
        if only_rule_ids is None and state is not None and state.uidvalidity == info.uidvalidity:
            state.last_uid = max(state.last_uid or 0, max(uids))

    async def _process_chunk(self, imap: AsyncImap, mailbox: Mailbox, user: User, folder: str, fr: FolderResult,
                             dry: bool, uids: list[int], only_rule_ids: Collection[int] | None) -> None:
        """Bis zu MAX_PER_RUN Mails: bewerten, verschieben, festhalten (Commit macht der Aufrufer)."""
        headers = await imap.fetch_headers(uids)
        fr.checked += len(headers)
        stats: dict[int, ListStats] = {}
        candidates = await self._evaluate_all(imap, mailbox, user, headers, folder, fr, stats)
        spam = [c for c in candidates if c.evaluation.is_spam]
        if only_rule_ids is not None:
            wanted = set(only_rule_ids)
            spam = [c for c in spam if any(h.rule_id in wanted for h in c.evaluation.black_hits)]
        fr.spam += len(spam)

        if spam and not dry:
            if not mailbox.spam_folder:
                raise ImapError("Kein Spam-Ordner festgelegt – bitte „Verbindung testen“ oder Ordner wählen.")
            spam_uids = [c.fetched.uid for c in spam]
            await imap.add_keyword(spam_uids)
            await imap.move(spam_uids, mailbox.spam_folder)
            fr.moved += len(spam)

        # Newsletter (nur Mails, die kein Spam sind): erfassen und ggf. in den Newsletter-Ordner
        news: list[tuple[_Candidate, NewsletterInfo]] = []
        if only_rule_ids is None:
            detected = [(c, detect_newsletter(c.message)) for c in candidates if not c.evaluation.is_spam]
            news = [(c, nl) for c, nl in detected if nl is not None]
        to_folder, returned = self._newsletter_moves(mailbox, news)
        if to_folder and not dry:
            await imap.ensure_folder(mailbox.newsletter_folder)
            await imap.move([c.fetched.uid for c, _ in to_folder], mailbox.newsletter_folder)
            fr.newsletters += len(to_folder)
        # Ab hier wird geschrieben – danach keine IMAP-Wartezeit mehr bis zum Commit im Aufrufer.
        # (SQLite kennt nur einen Schreiber: eine offene Schreibtransaktion während IMAP/DNS würde
        # andere Postfächer und die Weboberfläche bis zum Timeout blockieren.)
        if stats:
            self.dnsbl.record_stats(stats)
        for c in spam:
            self._record(mailbox, c, folder, dry)
        moving = {id(c) for c, _ in to_folder}
        for c, nl in news:  # nicht „info“: so heißt oben das SELECT-Ergebnis
            newsletters.record(self.db, mailbox, nl, c.message, newsletter_auth_ok(c.evaluation.auth),
                               returned=nl.list_key in returned)
            if id(c) in moving:
                self._record_newsletter(mailbox, c, nl, folder, dry)
        for key in sorted(returned):
            actions.log(self.db, mailbox.owner_id, "newsletter", mailbox=mailbox, source="Newsletter",
                        rule_label=key, message="Mail aus dem Newsletter-Ordner zurückgeholt – diese Liste "
                                                "bleibt künftig im Posteingang.")

    def _newsletter_moves(self, mailbox: Mailbox, news: list[tuple[_Candidate, NewsletterInfo]]
                          ) -> tuple[list[tuple[_Candidate, NewsletterInfo]], set[str]]:
        """Welche Newsletter in den Ordner sollen – und welche Listen der Benutzer zurückgeholt hat."""
        if not news or not mailbox.newsletter_folder:
            return [], set()
        keep = newsletters.keep_inbox_keys(self.db, mailbox.owner_id, [i.list_key for _, i in news])
        ids = [c.message.message_id for c, _ in news if c.message.message_id]
        seen = set(self.db.scalars(select(MailAction.message_id).where(
            MailAction.mailbox_id == mailbox.id, MailAction.action == "move_newsletter",
            MailAction.dry_run.is_(False), MailAction.message_id.in_(ids)))) if ids else set()
        to_folder, returned = [], set()
        for c, info in news:
            if c.message.message_id and c.message.message_id in seen:
                returned.add(info.list_key)  # schon einmal verschoben, wieder hier: der Benutzer will sie sehen
            elif not c.evaluation.whitelisted and info.list_key not in keep:
                to_folder.append((c, info))
        return to_folder, returned

    # ------------------------------------------------------------------ Bewertung

    async def _evaluate_all(self, imap: AsyncImap, mailbox: Mailbox, user: User, headers: list[FetchedHeader],
                            folder: str, fr: FolderResult,
                            stats: dict[int, ListStats] | None = None) -> list[_Candidate]:
        """Bewertet parallel. Schreibt währenddessen nichts in die Datenbank (siehe _process_folder)."""
        sem = asyncio.Semaphore(EVAL_CONCURRENCY)
        rescued_ids = self._known_moved_ids(mailbox, [parse_headers(h.header).message_id for h in headers])
        rescued: list[ParsedMessage] = []

        async def one(h: FetchedHeader) -> _Candidate | None:
            msg = parse_headers(h.header, uid=h.uid, folder=folder)
            if msg.message_id and msg.message_id in rescued_ids:
                rescued.append(msg)
                return None
            if h.structure is not None:
                msg.attachments = bodystructure.attachments(h.structure)
                for att in msg.attachments:  # verschlüsseltes ZIP? Nur den Kopf des Anhangs lesen
                    if att.extension == "zip" or att.ctype in ("application/zip", "application/x-zip-compressed"):
                        att.encrypted = bodystructure.zip_encrypted(
                            await imap.fetch_part_head(h.uid, att.part), att.encoding)

            async def body_loader() -> str:
                raw = await imap.fetch_text(h.uid)
                return decode_text(h.header, raw)

            async def raw_loader() -> bytes | None:
                if h.size is not None and h.size > rspamd.MAX_BYTES:
                    return None  # zu groß – gar nicht erst laden
                return await imap.fetch_raw(h.uid, rspamd.MAX_BYTES)

            async with sem:
                ev, check = await evaluate_message(self.db, self.settings, user, msg, mailbox,
                                                   body_loader=body_loader, dnsbl_service=self.dnsbl,
                                                   record_stats=False, raw_loader=raw_loader,
                                                   skip_if_blacklisted=True)
            if check is not None and stats is not None:
                merge_stats(stats, check.stats)
            return _Candidate(h, msg, ev)

        results = await asyncio.gather(*(one(h) for h in headers))
        for msg in rescued:
            self._mark_rescued(mailbox, msg, folder)
            fr.rescued += 1
        return [r for r in results if r is not None]

    def _known_moved_ids(self, mailbox: Mailbox, message_ids: list[str]) -> set[str]:
        ids = [m for m in message_ids if m]
        if not ids:
            return set()
        rows = self.db.scalars(select(MovedMail.message_id).where(
            MovedMail.mailbox_id == mailbox.id, MovedMail.message_id.in_(ids), MovedMail.deleted_at.is_(None)))
        return set(rows)

    def _mark_rescued(self, mailbox: Mailbox, msg: ParsedMessage, folder: str) -> None:
        rows = self.db.scalars(select(MovedMail).where(
            MovedMail.mailbox_id == mailbox.id, MovedMail.message_id == msg.message_id,
            MovedMail.deleted_at.is_(None)))
        first = None
        for mm in rows:
            if mm.rescued_at is None:
                mm.rescued_at = utcnow()
                first = first or mm
        if first is not None:
            actions.log(self.db, mailbox.owner_id, "rescued", mailbox=mailbox, source="Zurückgeholt",
                        sender=msg.from_addr, subject=msg.subject, rule_label=first.rule_label,
                        message=f"Aus dem Spam zurück in {folder} geschoben")
            suggest_rescue(self.db, mailbox, msg.from_addr, first.rule_ref, first.rule_label)
            bus.publish(MAIL_RESCUED, owner_id=mailbox.owner_id, mailbox_id=mailbox.id, message_id=msg.message_id,
                        sender=msg.from_addr, rule_ref=first.rule_ref, rule_label=first.rule_label, folder=folder)

    # ------------------------------------------------------------------ Festhalten

    def _record_newsletter(self, mailbox: Mailbox, c: _Candidate, info: NewsletterInfo, folder: str,
                           dry: bool) -> None:
        msg = c.message
        act = actions.record_action(self.db, mailbox, "move_newsletter", uid=c.fetched.uid,
                                    message_id=msg.message_id, src=folder, dst=mailbox.newsletter_folder,
                                    sender=msg.from_addr, subject=msg.subject, source="Newsletter", dry_run=dry,
                                    details={"list": info.list_key})
        actions.log(self.db, mailbox.owner_id, "newsletter", mailbox=mailbox, source="Newsletter",
                    sender=msg.from_addr, subject=msg.subject, rule_label=info.list_id or info.sender,
                    dry_run=dry, action_id=act.id,
                    message=("Würde " if dry else "") + f"in {mailbox.newsletter_folder} verschoben"
                            + (" (Dry-Run)" if dry else ""))

    def _record(self, mailbox: Mailbox, c: _Candidate, folder: str, dry: bool) -> None:
        ev, msg = c.evaluation, c.message
        hit = ev.deciding
        act = actions.record_action(
            self.db, mailbox, "move_spam", uid=c.fetched.uid, message_id=msg.message_id, src=folder,
            dst=mailbox.spam_folder, sender=msg.from_addr, subject=msg.subject, hit=hit, dry_run=dry,
            details={"hits": [h.ref for h in ev.black_hits][:20],
                     "score": ev.score, "threshold": ev.threshold,
                     "points": [[h.ref, w] for h, w in ev.score_parts][:20]},
        )
        actions.log(self.db, mailbox.owner_id, "dry_run" if dry else "move_spam", mailbox=mailbox,
                    source=hit.source_label if hit else None, sender=msg.from_addr, subject=msg.subject,
                    rule_label=actions.hit_label(hit), dry_run=dry, action_id=act.id,
                    message=None if ev.absolute else ev.score_text())  # Punkte je Regel
        actions.count_hits(self.db, [hit] if hit else [])  # gezählt wird die entscheidende Regel
        if dry:
            return
        self.db.add(MovedMail(
            owner_id=mailbox.owner_id, mailbox_id=mailbox.id, message_id=msg.message_id or f"<uid-{c.fetched.uid}>",
            sender=msg.from_addr, rule_id=hit.rule_id if hit else None, rule_label=actions.hit_label(hit),
            rule_ref=hit.ref if hit else None, action_id=act.id,
        ))
        bus.publish(MAIL_MOVED, owner_id=mailbox.owner_id, mailbox_id=mailbox.id, message_id=msg.message_id,
                    sender=msg.from_addr, rule_ref=hit.ref if hit else None, source=hit.source_label if hit else None)
