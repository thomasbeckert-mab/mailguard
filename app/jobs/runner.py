"""Aufgaben je Postfach ausführen – isoliert, mit höchstens einer Verbindung je Postfach.

Für Postfächer mit IMAP IDLE hält ein IdleWatcher die (einzige) Verbindung offen; alle Aufgaben
für dieses Postfach (Intervall, "Jetzt ausführen", Aufräumen) laufen dann über diese Verbindung.
"""
from __future__ import annotations

import asyncio
import logging
import threading
import time
from typing import TYPE_CHECKING, Any, Awaitable, Callable

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.db.base import session_factory
from app.db.models import Mailbox, User
from app.db.scoping import get_owned
from app.imap.connection import ImapError, classify_error
from app.imap.folders import control_folder_names
from app.imap.manager import AsyncImap, MailboxConnector, MailboxUnavailable
from app.providers.oauth import OAuthError
from app.services.cleanup import CleanupResult, CleanupService
from app.services.processing import MailboxProcessor, RetroProgress, RunResult

if TYPE_CHECKING:
    from app.services.undo import UndoResult

log = logging.getLogger(__name__)

Task = Callable[[Session, Mailbox, AsyncImap], Awaitable[Any]]

MAX_PARALLEL_MAILBOXES = 4
IDLE_CYCLE = 300  # Sekunden je IDLE-Runde (RFC 2177: spätestens alle 29 Min. erneuern)
IDLE_RECONNECT = 25 * 60  # danach neu verbinden (frische Tokens, Server-Timeouts)
IDLE_RETRY = 60
CONTROL_CHECK = 30  # Sekunden: so oft schaut der IDLE-Wächter per STATUS in die Steuerordner
RETRO_RULE_DAYS = 30  # neue Blacklist-Einträge rückwirkend auf so viele Tage anwenden
RETRO_ATTEMPTS = 5  # rückwirkender Lauf: so viele Versuche insgesamt, solange jeder weiterkommt
RETRO_PAUSE = 5  # Sekunden vor dem erneuten Verbinden nach einem Abbruch


class IdleWatcher:
    def __init__(self, runner: "MailboxRunner", mailbox_id: int):
        self.runner = runner
        self.mailbox_id = mailbox_id
        self.active = False
        self.stopped = False
        self.unsupported = False
        self._wake = threading.Event()
        # (Aufgabe, Future, schon wiederholt) – nach einem Verbindungsabriss läuft eine Aufgabe einmal neu
        self._queue: asyncio.Queue[tuple[Task, asyncio.Future, bool]] = asyncio.Queue()
        self._task: asyncio.Task | None = None

    def start(self) -> None:
        if self._task is None or self._task.done():
            self.stopped = False
            self._task = asyncio.create_task(self._loop(), name=f"idle-{self.mailbox_id}")

    async def stop(self) -> None:
        self.stopped = True
        self._wake.set()
        if self._task is not None:
            try:
                await asyncio.wait_for(self._task, timeout=15)
            except (asyncio.TimeoutError, asyncio.CancelledError):
                self._task.cancel()
        while not self._queue.empty():
            _, fut, _ = self._queue.get_nowait()
            if not fut.done():
                fut.set_exception(MailboxUnavailable("IDLE beendet.", "stopped"))

    async def submit(self, task: Task) -> Any:
        fut: asyncio.Future = asyncio.get_running_loop().create_future()
        await self._queue.put((task, fut, False))
        self._wake.set()
        return await fut

    def _idle_once(self, conn, timeout: float) -> str:
        client = conn.client
        client.idle()
        try:
            end = time.monotonic() + timeout
            while time.monotonic() < end:
                if self._wake.is_set() or self.stopped:
                    return "wake"
                responses = client.idle_check(timeout=min(5.0, max(0.1, end - time.monotonic())))
                for r in responses or ():
                    if isinstance(r, tuple) and len(r) > 1 and r[1] in (b"EXISTS", b"RECENT"):
                        return "exists"
            return "timeout"
        finally:
            try:
                client.idle_done()
            except Exception:  # noqa: BLE001
                pass
            self._wake.clear()

    async def _drain(self, db: Session, mb: Mailbox, imap: AsyncImap) -> None:
        if self._queue.empty():
            return
        # Nach langem IDLE kann die Verbindung still abgerissen sein (Zwangstrennung, IP-Wechsel) – das
        # Beenden von IDLE merkt davon nichts. Erst prüfen: Fehler -> neu verbinden, Aufgaben bleiben
        # in der Warteschlange und laufen auf der neuen Verbindung (statt als Fehler im Protokoll).
        await imap.noop()
        while not self._queue.empty():
            task, fut, retried = self._queue.get_nowait()
            try:
                res = await task(db, mb, imap)
                db.commit()
                if not fut.done():
                    fut.set_result(res)
            except Exception as exc:  # noqa: BLE001
                db.rollback()
                network = isinstance(exc, ImapError) and exc.kind == "network"
                if network and not retried and not fut.done():
                    # Verbindung mitten in der Aufgabe abgerissen (iCloud: NOOP geht noch, danach Broken pipe):
                    # einmal auf der neuen Verbindung wiederholen statt als Fehler zurückzugeben
                    self._queue.put_nowait((task, fut, True))
                    raise
                if not fut.done():
                    fut.set_exception(exc)
                if isinstance(exc, ImapError) and exc.kind in ("network", "auth", "throttle"):
                    raise

    async def _control_folders(self, db: Session, imap: AsyncImap, mb: Mailbox) -> tuple[str, ...]:
        """Steuerordner dieses Postfachs (leer, wenn ausgeschaltet oder im Dry-Run – dann gibt es nichts zu tun)."""
        if not mb.control_folders or self.runner.processor(db).is_dry_run(mb):
            return ()
        delim = "/"
        for f in await imap.list_folders():
            if f.delimiter:
                delim = f.delimiter
                break
        return control_folder_names(mb.control_prefix, delim)

    async def _check_control(self, db: Session, mb: Mailbox, imap: AsyncImap, folders: tuple[str, ...]) -> None:
        """Liegt etwas in einem Steuerordner, gleich lernen – nicht erst beim nächsten Intervallabruf."""
        pending = False
        for name in folders:
            try:
                if await imap.message_count(name) > 0:
                    pending = True
                    break
            except ImapError as exc:
                if exc.kind in ("network", "auth", "throttle"):
                    raise
                # Ordner fehlt (noch) – legt der nächste volle Lauf an
        if not pending:
            return
        new_ids = await self.runner.processor(db).learn_control(imap, mb)
        db.commit()
        if new_ids:
            self.runner._spawn_retro_rules(db, mb.owner_id, new_ids, None)

    def _reject_queued(self, exc: Exception) -> None:
        while not self._queue.empty():
            _, fut, _ = self._queue.get_nowait()
            if not fut.done():
                fut.set_exception(exc)

    async def _loop(self) -> None:
        r = self.runner
        reconnect_now = False  # bestehende Verbindung abgerissen: einmal sofort neu verbinden, ohne Pause
        while not self.stopped:
            db = r.session_factory()
            ignore_backoff, reconnect_now = reconnect_now, False
            try:
                mb = db.get(Mailbox, self.mailbox_id)
                if mb is None or not mb.enabled or not mb.use_idle:
                    break
                async with r.connector.open(db, mb, ignore_backoff=ignore_backoff) as imap:
                    if "IDLE" not in await imap.capabilities():
                        self.unsupported = True
                        log.info("Postfach %s: Server kann kein IDLE – Intervallabruf", mb.id)
                        break
                    self.active = True
                    await r.processor(db).run(imap, mb, folders=["INBOX"])
                    # Verbindung steht wieder: Fehlerstatus nicht erst beim Trennen (bis zu 25 Min.) zurücksetzen
                    if mb.status == "error" or mb.error_count:
                        r.connector.mark_ok(mb)
                        db.commit()
                    control = await self._control_folders(db, imap, mb)
                    deadline = time.monotonic() + IDLE_RECONNECT
                    while not self.stopped and time.monotonic() < deadline:
                        await self._drain(db, mb, imap)
                        if control:
                            await self._check_control(db, mb, imap, control)
                        await imap.select("INBOX")
                        cycle = CONTROL_CHECK if control else IDLE_CYCLE
                        try:
                            event = await asyncio.to_thread(self._idle_once, imap.conn, cycle)
                        except ImapError:
                            raise
                        except Exception as exc:  # noqa: BLE001 – rohe imaplib-/Socket-Fehler aus IDLE einordnen
                            raise classify_error(exc) from None
                        await self._drain(db, mb, imap)
                        if event == "exists":
                            await r.processor(db).run(imap, mb, folders=["INBOX"])
                        db.commit()
                db.commit()
            except MailboxUnavailable as exc:
                # Wartende Aufgaben nicht festhalten – sonst kehrt _sleep sofort zurück und die Schleife dreht leer
                self._reject_queued(exc)
                await self._sleep(r.settings.poll_interval_minutes * 60)
            except (ImapError, OAuthError) as exc:
                db.commit()  # Status/Backoff speichern
                log.info("Postfach %s: IDLE unterbrochen (%s)", self.mailbox_id, getattr(exc, "message", exc))
                if self.active and getattr(exc, "kind", None) == "network" and not ignore_backoff:
                    reconnect_now = True  # lief schon – Verbindung weg, gleich (einmal) neu verbinden
                else:
                    await self._sleep(IDLE_RETRY)
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                log.exception("IDLE-Wächter für Postfach %s", self.mailbox_id)
                await self._sleep(IDLE_RETRY)
            finally:
                self.active = False
                db.close()

    async def _sleep(self, seconds: float) -> None:
        end = time.monotonic() + seconds
        while not self.stopped and time.monotonic() < end:
            if not self._queue.empty():
                return  # wartende Aufgabe: sofort neu verbinden
            await asyncio.sleep(min(1.0, end - time.monotonic()))


class MailboxRunner:
    def __init__(self, settings: Settings, connector: MailboxConnector | None = None,
                 sessions: sessionmaker | None = None):
        self.settings = settings
        self.connector = connector or MailboxConnector(settings)
        self._sessions = sessions
        self.watchers: dict[int, IdleWatcher] = {}
        self._sem = asyncio.Semaphore(MAX_PARALLEL_MAILBOXES)
        self._background: set[asyncio.Task] = set()

    def session_factory(self) -> Session:
        return (self._sessions or session_factory())()

    def processor(self, db: Session) -> MailboxProcessor:
        return MailboxProcessor(db, self.settings)

    # ------------------------------------------------------------------ Ausführen

    async def execute(self, mailbox_id: int, task: Task, *, ignore_backoff: bool = False) -> Any:
        watcher = self.watchers.get(mailbox_id)
        if watcher is not None and not watcher.stopped and not watcher.unsupported:
            try:
                return await watcher.submit(task)
            except MailboxUnavailable as exc:
                log.debug("Postfach %s übersprungen: %s", mailbox_id, exc.message)
                return None
            except (ImapError, OAuthError):
                return None  # Status/Protokoll hat der Wächter schon erledigt – wie ohne Wächter
        db = self.session_factory()
        try:
            mb = db.get(Mailbox, mailbox_id)
            if mb is None:
                return None
            async with self.connector.open(db, mb, ignore_backoff=ignore_backoff) as imap:
                result = await task(db, mb, imap)
            db.commit()
            return result
        except MailboxUnavailable as exc:
            log.debug("Postfach %s übersprungen: %s", mailbox_id, exc.message)
            return None
        except (ImapError, OAuthError):
            db.commit()  # Status und Pause wurden vom Connector gesetzt
            return None
        except Exception:  # noqa: BLE001 – ein Postfach darf die anderen nie stoppen
            db.rollback()
            log.exception("Fehler bei Postfach %s", mailbox_id)
            return None
        finally:
            db.close()

    async def _each(self, ids: list[int], task: Task, ignore_backoff: bool = False) -> dict[int, Any]:
        async def guarded(mid: int):
            async with self._sem:
                return mid, await self.execute(mid, task, ignore_backoff=ignore_backoff)

        pairs = await asyncio.gather(*(guarded(i) for i in ids))
        return dict(pairs)

    def active_mailbox_ids(self) -> list[int]:
        db = self.session_factory()
        try:
            q = select(Mailbox.id).join(User, User.id == Mailbox.owner_id).where(
                Mailbox.enabled.is_(True), Mailbox.status != "reauth", User.is_active.is_(True))
            return list(db.scalars(q))
        finally:
            db.close()

    # ------------------------------------------------------------------ Aufgaben

    def _process_task(self, retro_days: int | None = None, only_rule_ids: list[int] | None = None,
                      progress: RetroProgress | None = None) -> Task:
        async def task(db: Session, mb: Mailbox, imap: AsyncImap) -> RunResult:
            if progress is not None:
                progress.runs += 1
            try:
                res = await self.processor(db).run(imap, mb, retro_days=retro_days, only_rule_ids=only_rule_ids,
                                                   progress=progress)
            except Exception as exc:
                if progress is not None:
                    progress.failed(exc)
                raise
            if progress is not None:
                progress.merge_into(res)
            if res.new_black_rule_ids:  # aus dem Blacklist-Steuerordner gelernt -> rückwirkend anwenden
                self._spawn_retro_rules(db, mb.owner_id, res.new_black_rule_ids, None)
            return res
        return task

    async def _cleanup_task(self, db: Session, mb: Mailbox, imap: AsyncImap) -> CleanupResult:
        return await CleanupService(db, self.settings).run(imap, mb)

    async def poll_all(self) -> dict[int, Any]:
        res = await self._each(self.active_mailbox_ids(), self._process_task())
        await self.sync_watchers()
        return res

    async def cleanup_all(self) -> dict[int, Any]:
        return await self._each(self.active_mailbox_ids(), self._cleanup_task)

    async def run_mailbox(self, mailbox_id: int, *, retro_days: int | None = None,
                          only_rule_ids: list[int] | None = None) -> RunResult | None:
        if retro_days is None:
            return await self.execute(mailbox_id, self._process_task(None, only_rule_ids), ignore_backoff=True)
        # Rückwirkend (bis zu alle Mails) dauert lange; manche Server trennen zwischendurch. Dann neu verbinden
        # und unterhalb des letzten fertigen Blocks weitermachen – höchstens RETRO_ATTEMPTS Versuche insgesamt
        # (auch die einmalige Wiederholung im IDLE-Wächter zählt mit) und nur, solange es vorangeht.
        progress = RetroProgress()
        task = self._process_task(retro_days, only_rule_ids, progress)
        while True:
            blocks = progress.blocks
            res = await self.execute(mailbox_id, task, ignore_backoff=True)
            if res is not None:
                return res
            err, progress.error = progress.error, None
            if not (isinstance(err, ImapError) and err.kind == "network") or progress.runs >= RETRO_ATTEMPTS \
                    or progress.blocks == blocks:
                return None
            log.info("Postfach %s: rückwirkender Lauf nach Verbindungsabbruch fortgesetzt (%d Blöcke fertig)",
                     mailbox_id, progress.blocks)
            await asyncio.sleep(RETRO_PAUSE)

    async def cleanup_mailbox(self, mailbox_id: int) -> CleanupResult | None:
        return await self.execute(mailbox_id, self._cleanup_task, ignore_backoff=True)

    # ------------------------------------------------------------------ Für die Oberfläche

    def _owned_ids(self, user: User, mailbox_id: int | None) -> list[int]:
        db = self.session_factory()
        try:
            if mailbox_id is not None:
                return [get_owned(db, Mailbox, mailbox_id, user).id]
            return list(db.scalars(select(Mailbox.id).where(Mailbox.owner_id == user.id, Mailbox.enabled.is_(True))))
        finally:
            db.close()

    def _spawn(self, coro) -> asyncio.Task:
        t = asyncio.create_task(coro)
        self._background.add(t)
        t.add_done_callback(self._background.discard)
        return t

    def run_now(self, user: User, mailbox_id: int | None = None) -> list[int]:
        """„Jetzt ausführen“ – startet im Hintergrund, Ergebnis landet im Protokoll."""
        ids = self._owned_ids(user, mailbox_id)
        for mid in ids:
            self._spawn(self.run_mailbox(mid))
        return ids

    def retro_now(self, user: User, mailbox_id: int, days: int = 30) -> list[int]:
        """„Bestehende Mails einmalig rückwirkend prüfen“ (max. 5000 Mails je Ordner).
        ``days=0``: Regeln auf alle Mails der geprüften Ordner anwenden (in Blöcken, bis 100.000 je Ordner)."""
        ids = self._owned_ids(user, mailbox_id)
        days = 0 if int(days) <= 0 else min(int(days), 3650)
        for mid in ids:
            self._spawn(self.run_mailbox(mid, retro_days=days))
        return ids

    async def undo(self, owner_id: int, action_id: int, *, whitelist: bool = False,
                   via: str = "Protokoll") -> "UndoResult":
        """Aktion rückgängig machen – über die Verbindung des Postfachs (bei IDLE über den Wächter)."""
        from app.services import undo as undo_svc

        db = self.session_factory()
        try:
            act = undo_svc.load_for(db, owner_id, action_id)
            if reason := undo_svc.blocker(act):
                return undo_svc.UndoResult(False, reason)
            mailbox_id = act.mailbox_id
        finally:
            db.close()

        async def task(db: Session, mb: Mailbox, imap: AsyncImap) -> undo_svc.UndoResult:
            act = undo_svc.load_for(db, owner_id, action_id)
            return await undo_svc.undo_action(db, imap, mb, act, whitelist=whitelist, via=via)

        res = await self.execute(mailbox_id, task, ignore_backoff=True)
        return res if res is not None else undo_svc.UndoResult(False, "Postfach gerade nicht erreichbar – später erneut versuchen.")

    def retro_rule_now(self, user: User, rule_id: int, mailbox_ids: list[int] | None,
                       days: int = RETRO_RULE_DAYS) -> list[int]:
        """Neu angelegten Blacklist-Eintrag rückwirkend anwenden: nur Mails, bei denen genau er greift."""
        db = self.session_factory()
        try:
            return self._spawn_retro_rules(db, user.id, [rule_id], mailbox_ids, days)
        finally:
            db.close()

    def _spawn_retro_rules(self, db: Session, owner_id: int, rule_ids: list[int], mailbox_ids: list[int] | None,
                           days: int = RETRO_RULE_DAYS) -> list[int]:
        ids = list(db.scalars(select(Mailbox.id).where(Mailbox.owner_id == owner_id, Mailbox.enabled.is_(True))))
        if mailbox_ids:
            ids = [i for i in ids if i in set(mailbox_ids)]
        for mid in ids:  # eigene Hintergrund-Aufgabe: wartet auf die Verbindung des Postfachs
            self._spawn(self.run_mailbox(mid, retro_days=max(1, min(int(days), 3650)), only_rule_ids=list(rule_ids)))
        return ids

    # ------------------------------------------------------------------ IDLE

    async def sync_watchers(self) -> None:
        db = self.session_factory()
        try:
            wanted = set(db.scalars(select(Mailbox.id).where(
                Mailbox.use_idle.is_(True), Mailbox.enabled.is_(True), Mailbox.status != "reauth")))
        finally:
            db.close()
        for mid in list(self.watchers):
            w = self.watchers[mid]
            if mid not in wanted or w.unsupported:
                await w.stop()
                if mid not in wanted:
                    del self.watchers[mid]
        for mid in wanted:
            w = self.watchers.get(mid)
            if w is None:
                w = self.watchers[mid] = IdleWatcher(self, mid)
            if not w.unsupported:
                w.start()

    async def shutdown(self) -> None:
        for w in list(self.watchers.values()):
            await w.stop()
        self.watchers.clear()
        for t in list(self._background):
            t.cancel()
