"""Zeitgesteuerte Jobs (APScheduler)."""
from __future__ import annotations

import asyncio
import logging

from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger

from app.config import Settings
from app.jobs.runner import MailboxRunner
from app.services import actions, digest
from app.services.subscriptions import SubscriptionService

log = logging.getLogger(__name__)


class JobScheduler:
    def __init__(self, settings: Settings, runner: MailboxRunner):
        self.settings = settings
        self.runner = runner
        self.scheduler = AsyncIOScheduler(timezone=settings.tz)

    def configure(self) -> AsyncIOScheduler:
        s = self.scheduler
        common = {"max_instances": 1, "coalesce": True, "misfire_grace_time": 300, "replace_existing": True}
        s.add_job(self.poll, IntervalTrigger(minutes=self.settings.poll_interval_minutes), id="poll",
                  name="Postfächer prüfen", **common)
        s.add_job(self.cleanup, CronTrigger(hour=3, minute=0), id="cleanup", name="Spam aufräumen", **common)
        s.add_job(self.subscriptions, IntervalTrigger(minutes=30), id="subscriptions",
                  name="Abos aktualisieren", **common)
        s.add_job(self.maintenance, CronTrigger(hour=4, minute=30), id="maintenance",
                  name="Protokoll bereinigen", **common)
        s.add_job(self.digest, CronTrigger(hour=self.settings.digest_hour, minute=0), id="digest",
                  name="Tägliche Zusammenfassung", **common)
        return s

    def start(self) -> None:
        self.configure()
        self.scheduler.start()
        # Erster Lauf kurz nach dem Start, dann im Intervall
        self.scheduler.add_job(self.startup, id="startup", name="Start", replace_existing=True)
        log.info("Scheduler gestartet (Intervall %d Min.)", self.settings.poll_interval_minutes)

    async def shutdown(self) -> None:
        if self.scheduler.running:
            self.scheduler.shutdown(wait=False)
        await self.runner.shutdown()

    def jobs(self) -> list[dict]:
        return [{"id": j.id, "name": j.name, "next_run": j.next_run_time} for j in self.scheduler.get_jobs()]

    # ------------------------------------------------------------------ Jobs

    async def startup(self) -> None:
        await self.runner.sync_watchers()
        await self.subscriptions()
        await self.poll()

    async def poll(self) -> None:
        await self.runner.poll_all()

    async def cleanup(self) -> None:
        await self.runner.cleanup_all()

    async def subscriptions(self) -> None:
        db = self.runner.session_factory()
        try:
            await SubscriptionService(db, self.settings).refresh_due()
            db.commit()
        except Exception:  # noqa: BLE001
            db.rollback()
            log.exception("Abo-Aktualisierung fehlgeschlagen")
        finally:
            db.close()

    async def digest(self) -> None:
        db = self.runner.session_factory()
        try:
            n = await asyncio.to_thread(digest.send_due, db, self.settings)  # Apprise blockiert
            log.info("Zusammenfassung an %d Benutzer gesendet", n)
        except Exception:  # noqa: BLE001
            db.rollback()
            log.exception("Tägliche Zusammenfassung fehlgeschlagen")
        finally:
            db.close()

    async def maintenance(self) -> None:
        db = self.runner.session_factory()
        try:
            n = actions.purge_old(db, self.settings.log_retention_days)
            db.commit()
            log.info("Bereinigt: %s", n)
        except Exception:  # noqa: BLE001
            db.rollback()
            log.exception("Bereinigung fehlgeschlagen")
        finally:
            db.close()
