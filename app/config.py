"""Zentrale Konfiguration aus Umgebungsvariablen."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

VERSION = "1.0.0"


def _bool(value: str | None, default: bool) -> bool:
    if value is None or value.strip() == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on", "ja"}


def _int(value: str | None, default: int) -> int:
    try:
        return int(value) if value not in (None, "") else default
    except ValueError:
        return default


def _str(value: str | None) -> str | None:
    return value.strip() if value and value.strip() else None


@dataclass(frozen=True)
class Settings:
    config_dir: Path
    spam_retention_days: int = 30
    spam_delete_scope: str = "mailguard"  # mailguard | all
    trash_before_delete: bool = True
    delete_safety_limit: int = 500
    poll_interval_minutes: int = 5
    dry_run: bool = False
    log_retention_days: int = 90
    secret_key: str | None = None
    admin_user: str | None = None
    admin_password: str | None = None
    allow_registration: bool = False
    allow_user_subscriptions: bool = True
    google_client_id: str | None = None
    google_client_secret: str | None = None
    ms_client_id: str | None = None
    ms_tenant: str = "consumers"
    base_url: str | None = None
    oidc_issuer: str | None = None
    oidc_client_id: str | None = None
    oidc_client_secret: str | None = None
    auth_proxy_header: str | None = None
    dnsbl_resolver: str | None = None
    spamhaus_dqs_key: str | None = None
    tz: str = "Europe/Berlin"
    digest_hour: int = 7  # tägliche Zusammenfassung um diese Uhrzeit (Ortszeit TZ)
    log_level: str = "INFO"
    # MQTT mit Home-Assistant-Discovery (aus, solange MQTT_HOST leer ist)
    mqtt_host: str | None = None
    mqtt_port: int = 1883
    mqtt_user: str | None = None
    mqtt_password: str | None = None
    mqtt_tls: bool = False
    mqtt_prefix: str = "mailguard"
    mqtt_discovery_prefix: str = "homeassistant"
    # Prometheus /metrics (aus, solange weder METRICS_ENABLED noch METRICS_TOKEN gesetzt ist)
    metrics_enabled: bool = False
    metrics_token: str | None = None
    # rspamd (optional): Urteil als Punkte
    rspamd_url: str | None = None
    rspamd_password: str | None = None
    session_hours: int = 12
    max_failed_logins: int = 5
    lockout_minutes: int = 15
    secure_cookies: bool = field(default=True)

    @property
    def database_url(self) -> str:
        return f"sqlite:///{self.config_dir / 'mailguard.db'}"

    @property
    def oidc_enabled(self) -> bool:
        return bool(self.oidc_issuer and self.oidc_client_id)

    @property
    def google_oauth_enabled(self) -> bool:
        return bool(self.google_client_id and self.google_client_secret)

    @property
    def ms_oauth_enabled(self) -> bool:
        return bool(self.ms_client_id)

    def effective_retention(self, mailbox_days: int | None) -> int:
        """Gültige Frist: ein Postfach darf den Systemwert nur verkürzen."""
        if mailbox_days is None or mailbox_days <= 0:
            return self.spam_retention_days
        return min(mailbox_days, self.spam_retention_days)

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "Settings":
        e = dict(os.environ if env is None else env)
        scope = (e.get("SPAM_DELETE_SCOPE") or "mailguard").strip().lower()
        if scope not in {"mailguard", "all"}:
            scope = "mailguard"
        base_url = _str(e.get("BASE_URL"))
        return cls(
            config_dir=Path(e.get("MAILGUARD_CONFIG_DIR", "/config")),
            spam_retention_days=max(1, _int(e.get("SPAM_RETENTION_DAYS"), 30)),
            spam_delete_scope=scope,
            trash_before_delete=_bool(e.get("TRASH_BEFORE_DELETE"), True),
            delete_safety_limit=max(1, _int(e.get("DELETE_SAFETY_LIMIT"), 500)),
            poll_interval_minutes=max(1, _int(e.get("POLL_INTERVAL_MINUTES"), 5)),
            dry_run=_bool(e.get("DRY_RUN"), False),
            log_retention_days=max(1, _int(e.get("LOG_RETENTION_DAYS"), 90)),
            secret_key=_str(e.get("MAILGUARD_SECRET_KEY")),
            admin_user=_str(e.get("ADMIN_USER")),
            admin_password=_str(e.get("ADMIN_PASSWORD")),
            allow_registration=_bool(e.get("ALLOW_REGISTRATION"), False),
            allow_user_subscriptions=_bool(e.get("ALLOW_USER_SUBSCRIPTIONS"), True),
            google_client_id=_str(e.get("GOOGLE_CLIENT_ID")),
            google_client_secret=_str(e.get("GOOGLE_CLIENT_SECRET")),
            ms_client_id=_str(e.get("MS_CLIENT_ID")),
            ms_tenant=_str(e.get("MS_TENANT")) or "consumers",
            base_url=base_url.rstrip("/") if base_url else None,
            oidc_issuer=_str(e.get("OIDC_ISSUER")),
            oidc_client_id=_str(e.get("OIDC_CLIENT_ID")),
            oidc_client_secret=_str(e.get("OIDC_CLIENT_SECRET")),
            auth_proxy_header=_str(e.get("AUTH_PROXY_HEADER")),
            dnsbl_resolver=_str(e.get("DNSBL_RESOLVER")),
            spamhaus_dqs_key=_str(e.get("SPAMHAUS_DQS_KEY")),
            tz=_str(e.get("TZ")) or "Europe/Berlin",
            digest_hour=min(23, max(0, _int(e.get("DIGEST_HOUR"), 7))),
            log_level=(_str(e.get("LOG_LEVEL")) or "INFO").upper(),
            mqtt_host=_str(e.get("MQTT_HOST")),
            mqtt_port=_int(e.get("MQTT_PORT"), 8883 if _bool(e.get("MQTT_TLS"), False) else 1883),
            mqtt_user=_str(e.get("MQTT_USER")),
            mqtt_password=_str(e.get("MQTT_PASSWORD")),
            mqtt_tls=_bool(e.get("MQTT_TLS"), False),
            mqtt_prefix=(_str(e.get("MQTT_PREFIX")) or "mailguard").strip("/"),
            mqtt_discovery_prefix=(_str(e.get("MQTT_DISCOVERY_PREFIX")) or "homeassistant").strip("/"),
            metrics_enabled=_bool(e.get("METRICS_ENABLED"), False) or bool(_str(e.get("METRICS_TOKEN"))),
            metrics_token=_str(e.get("METRICS_TOKEN")),
            rspamd_url=(_str(e.get("RSPAMD_URL")) or "").rstrip("/") or None,
            rspamd_password=_str(e.get("RSPAMD_PASSWORD")),
            # Ohne HTTPS-BASE_URL (z. B. lokal im LAN) kein Secure-Flag, sonst geht Login nicht
            secure_cookies=_bool(e.get("SECURE_COOKIES"), bool(base_url and base_url.startswith("https://"))),
        )


@lru_cache
def get_settings() -> Settings:
    return Settings.from_env()
