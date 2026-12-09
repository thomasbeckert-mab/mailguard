"""Admin: geschützte Marken, globale Heuristik-Einstellungen, Systeminfos."""
from __future__ import annotations

import os
from typing import Any
import platform
import shutil

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import VERSION, Settings
from app.db.models import Brand, HeuristicConfig, Mailbox, Rule, Subscription, SubscriptionEntry, User
from app.events.bus import RULE_CHANGED, bus
from app.i18n import _, pgettext
from app.lists.validation import InvalidValue, normalize_rule
from app.rules.base import HEURISTICS, load_plugins
from app.services.errors import Forbidden, NotFound, ValidationError

SECRET_VARS = {"MAILGUARD_SECRET_KEY", "ADMIN_PASSWORD", "GOOGLE_CLIENT_SECRET", "OIDC_CLIENT_SECRET",
               "SPAMHAUS_DQS_KEY", "MQTT_PASSWORD", "METRICS_TOKEN", "RSPAMD_PASSWORD"}
SHOWN_VARS = ["SPAM_RETENTION_DAYS", "SPAM_DELETE_SCOPE", "TRASH_BEFORE_DELETE", "DELETE_SAFETY_LIMIT",
              "POLL_INTERVAL_MINUTES", "DRY_RUN", "LOG_RETENTION_DAYS", "MAILGUARD_SECRET_KEY", "ADMIN_USER",
              "ADMIN_PASSWORD", "ALLOW_REGISTRATION", "ALLOW_USER_SUBSCRIPTIONS", "GOOGLE_CLIENT_ID",
              "GOOGLE_CLIENT_SECRET", "MS_CLIENT_ID", "MS_TENANT", "BASE_URL", "OIDC_ISSUER", "OIDC_CLIENT_ID",
              "OIDC_CLIENT_SECRET", "AUTH_PROXY_HEADER", "DNSBL_RESOLVER", "SPAMHAUS_DQS_KEY", "PUID", "PGID", "TZ",
              "LOG_LEVEL", "MQTT_HOST", "MQTT_PORT", "MQTT_USER", "MQTT_PASSWORD", "MQTT_TLS", "MQTT_PREFIX",
              "MQTT_DISCOVERY_PREFIX", "METRICS_ENABLED", "METRICS_TOKEN", "RSPAMD_URL", "RSPAMD_PASSWORD"]


def _admin(actor: User) -> None:
    if not actor.is_admin:
        raise Forbidden()


def _domains(raw: str | list[str]) -> list[str]:
    items = raw if isinstance(raw, list) else str(raw).replace("\n", ",").split(",")
    out = []
    for d in items:
        d = d.strip().lower()
        if not d:
            continue
        if "*" in d:
            try:
                normalize_rule("wildcard", d)
            except InvalidValue as exc:
                raise ValidationError(_("%(d)s: %(exc)s", d=d, exc=exc), "domains") from None
            out.append(d)
            continue
        try:
            out.append(normalize_rule("domain", d).value)
        except InvalidValue:
            raise ValidationError(_("Keine gültige Domain: %(d)s", d=d), "domains") from None
    if not out:
        raise ValidationError(_("Bitte mindestens eine Domain angeben."), "domains")
    return list(dict.fromkeys(out))  # Reihenfolge der Eingabe, ohne Doppelte


class AdminService:
    def __init__(self, db: Session, settings: Settings):
        self.db = db
        self.settings = settings

    # ------------------------------------------------------------------ Marken

    def brands(self, actor: User) -> list[Brand]:
        _admin(actor)
        return list(self.db.scalars(select(Brand).where(Brand.owner_id.is_(None)).order_by(Brand.name)))

    def add_brand(self, actor: User, name: str, domains: str) -> Brand:
        _admin(actor)
        name = (name or "").strip()
        if not name or len(name) > 100:
            raise ValidationError(_("Bitte einen Markennamen angeben."), "name")
        if self.db.scalar(select(Brand).where(Brand.owner_id.is_(None), func.lower(Brand.name) == name.lower())):
            raise ValidationError(_("Diese Marke gibt es schon."), "name")
        b = Brand(owner_id=None, name=name, domains=_domains(domains))
        self.db.add(b)
        self.db.flush()
        bus.publish(RULE_CHANGED, owner_id=None, brand=b.id)
        return b

    def update_brand(self, actor: User, brand_id: int, domains: str | None = None, enabled: bool | None = None) -> Brand:
        _admin(actor)
        b = self.db.get(Brand, int(brand_id))
        if b is None or b.owner_id is not None:
            raise NotFound()
        if domains is not None:
            b.domains = _domains(domains)
        if enabled is not None:
            b.enabled = enabled
        bus.publish(RULE_CHANGED, owner_id=None, brand=b.id)
        return b

    def delete_brand(self, actor: User, brand_id: int) -> None:
        _admin(actor)
        b = self.db.get(Brand, int(brand_id))
        if b is None or b.owner_id is not None:
            raise NotFound()
        self.db.delete(b)
        self.db.flush()
        bus.publish(RULE_CHANGED, owner_id=None)

    # ------------------------------------------------------------------ Heuristiken (global)

    def heuristics(self, actor: User) -> list[dict]:
        _admin(actor)
        load_plugins()
        configs = {c.key: c for c in self.db.scalars(select(HeuristicConfig))}
        out = []
        for key, cls in HEURISTICS.items():
            cfg = configs.get(key)
            stored = dict((cfg.options or {}) if cfg else {})
            custom = stored.pop("weights", None) or {}
            weights = [{"signal": sig, "label": cls.weight_labels.get(sig, "Punkte"),
                        "value": float(custom.get(sig, default)), "default": default}
                       for sig, default in cls.default_weights.items()]
            out.append({"key": key, "title": cls.title, "description": cls.description,
                        "enabled": cfg.enabled if cfg else cls.default_enabled,
                        "options": {**cls.default_options, **stored}, "weights": weights})
        return out

    def set_heuristic(self, actor: User, key: str, enabled: bool | None = None, options: dict | None = None,
                      weights: dict[str, Any] | None = None) -> None:
        _admin(actor)
        load_plugins()
        cls = HEURISTICS.get(key)
        if cls is None:
            raise NotFound()
        cfg = self.db.get(HeuristicConfig, key)
        if cfg is None:
            cfg = HeuristicConfig(key=key, enabled=cls.default_enabled, options=dict(cls.default_options))
            self.db.add(cfg)
        if enabled is not None:
            cfg.enabled = enabled
        if options is not None:
            merged = {**cls.default_options, **(cfg.options or {})}
            for k, v in options.items():
                if k not in cls.default_options:
                    continue
                if isinstance(cls.default_options[k], bool):
                    merged[k] = bool(v)
                elif isinstance(cls.default_options[k], list):
                    merged[k] = _domains(v) if v else []
            cfg.options = merged
        if weights is not None:
            stored = dict(cfg.options or {})
            current = dict(stored.get("weights") or {})
            for sig, raw in weights.items():
                if sig not in cls.default_weights or raw in (None, ""):
                    continue
                try:
                    w = float(str(raw).replace(",", "."))
                except ValueError:
                    raise ValidationError(_("Punkte bitte als Zahl angeben, z. B. 5 oder 2,5."), "weights") from None
                if not 0 <= w <= 100:
                    raise ValidationError(_("Punkte müssen zwischen 0 und 100 liegen."), "weights")
                current[sig] = w
            stored["weights"] = current
            cfg.options = stored
        self.db.flush()
        bus.publish(RULE_CHANGED, owner_id=None, heuristic=key)

    # ------------------------------------------------------------------ System

    def system_info(self, actor: User, jobs: list[dict] | None = None) -> dict:
        _admin(actor)
        db_path = self.settings.config_dir / "mailguard.db"
        try:
            disk = shutil.disk_usage(self.settings.config_dir)
            free = disk.free
        except OSError:
            free = None
        env = {}
        for key in SHOWN_VARS:
            raw = os.environ.get(key)
            if key in SECRET_VARS:
                env[key] = "gesetzt" if raw else "–"
            else:
                env[key] = raw if raw not in (None, "") else "–"
        return {
            "version": VERSION, "python": platform.python_version(), "platform": platform.platform(terse=True),
            "db_size": db_path.stat().st_size if db_path.exists() else 0,
            "wal_size": (db_path.with_name("mailguard.db-wal").stat().st_size
                         if db_path.with_name("mailguard.db-wal").exists() else 0),
            "disk_free": free, "config_dir": str(self.settings.config_dir),
            "counts": {
                pgettext("Navigation", "Benutzer"): self.db.scalar(select(func.count(User.id))) or 0,
                _("Postfächer"): self.db.scalar(select(func.count(Mailbox.id))) or 0,
                _("Regeln"): self.db.scalar(select(func.count(Rule.id))) or 0,
                _("Abos"): self.db.scalar(select(func.count(Subscription.id))) or 0,
                _("Abo-Einträge"): self.db.scalar(select(func.count(SubscriptionEntry.id))) or 0,
            },
            "jobs": jobs or [], "env": env,
        }
