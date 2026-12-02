"""Datenmodell.

Grundsatz: Alles, was einem Benutzer gehört, trägt `owner_id`. `owner_id IS NULL` bedeutet
"global" (vom Admin gepflegt). Zugriffe laufen über app.db.scoping, nie direkt.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, utcnow

# --------------------------------------------------------------------------- Konstanten

ROLE_ADMIN = "admin"
ROLE_USER = "user"

PROVIDERS = ("gmail", "outlook", "icloud", "generic")

MAILBOX_STATUS = ("new", "ok", "reauth", "error")

LIST_WHITE = "white"
LIST_BLACK = "black"

# Herkunft eines Eintrags / einer Aktion
SOURCE_MANUAL = "manual"
SOURCE_SENT = "sent"
SOURCE_CONTROL = "control"
SOURCE_SUGGESTION = "suggestion"
SOURCE_IMPORT = "import"
SOURCE_SUBSCRIPTION = "subscription"
SOURCE_GLOBAL = "global"
SOURCE_HEURISTIC = "heuristic"
SOURCE_DNSBL = "dnsbl"
SOURCE_SYSTEM = "system"

RULE_TYPES = (
    "address",
    "domain",
    "wildcard",
    "regex",
    "subject",
    "header",
)


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)


# --------------------------------------------------------------------------- Benutzer


class User(TimestampMixin, Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(150), unique=True, nullable=False)
    email: Mapped[str | None] = mapped_column(String(320))
    display_name: Mapped[str | None] = mapped_column(String(200))
    password_hash: Mapped[str | None] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(20), default=ROLE_USER, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime)
    oidc_sub: Mapped[str | None] = mapped_column(String(255), unique=True)
    apprise_url_enc: Mapped[str | None] = mapped_column(Text)
    notify_events: Mapped[list[str] | None] = mapped_column(JSON)
    # Zwei-Faktor-Anmeldung (TOTP)
    totp_secret_enc: Mapped[str | None] = mapped_column(Text)
    totp_last_step: Mapped[int | None] = mapped_column(Integer)  # zuletzt benutztes Zeitfenster (kein Replay)
    totp_recovery: Mapped[list[str] | None] = mapped_column(JSON)  # SHA-256 der unbenutzten Wiederherstellungscodes
    # Tägliche Zusammenfassung per Apprise
    digest_enabled: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0", nullable=False)
    digest_sent_at: Mapped[datetime | None] = mapped_column(DateTime)

    @property
    def totp_enabled(self) -> bool:
        return bool(self.totp_secret_enc)

    mailboxes: Mapped[list["Mailbox"]] = relationship(back_populates="owner", cascade="all, delete-orphan")

    @property
    def is_admin(self) -> bool:
        return self.role == ROLE_ADMIN


class UserSession(Base):
    """Serverseitige Session; im Cookie steht nur das zufällige Token."""

    __tablename__ = "sessions"

    id: Mapped[int] = mapped_column(primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    csrf_token: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    user_agent: Mapped[str | None] = mapped_column(String(300))

    user: Mapped[User] = relationship()


class ApiToken(Base):
    """API-Token eines Benutzers. Gespeichert wird nur der SHA-256 – der Klartext erscheint einmal beim Anlegen."""

    __tablename__ = "api_tokens"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    prefix: Mapped[str] = mapped_column(String(16), nullable=False)  # Anfang des Tokens zum Wiedererkennen
    scope: Mapped[str] = mapped_column(String(10), default="read", server_default="read", nullable=False)  # read|write
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime)

    user: Mapped[User] = relationship()


# --------------------------------------------------------------------------- Postfächer


class Mailbox(TimestampMixin, Base):
    __tablename__ = "mailboxes"

    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    provider: Mapped[str] = mapped_column(String(20), nullable=False)
    email: Mapped[str] = mapped_column(String(320), nullable=False)
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    port: Mapped[int] = mapped_column(Integer, default=993, nullable=False)
    security: Mapped[str] = mapped_column(String(10), default="ssl", nullable=False)  # ssl|starttls|none
    username: Mapped[str] = mapped_column(String(320), nullable=False)
    auth_type: Mapped[str] = mapped_column(String(20), nullable=False)  # password|app_password|oauth2
    credentials_enc: Mapped[str | None] = mapped_column(Text)  # Fernet-JSON: password / tokens
    status: Mapped[str] = mapped_column(String(20), default="new", nullable=False)
    last_error: Mapped[str | None] = mapped_column(Text)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime)
    error_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    backoff_until: Mapped[datetime | None] = mapped_column(DateTime)

    spam_folder: Mapped[str | None] = mapped_column(String(255))
    trash_folder: Mapped[str | None] = mapped_column(String(255))
    sent_folder: Mapped[str | None] = mapped_column(String(255))
    newsletter_folder: Mapped[str | None] = mapped_column(String(255))  # None = Newsletter bleiben, wo sie sind
    checked_folders: Mapped[list[str]] = mapped_column(JSON, default=lambda: ["INBOX"], nullable=False)
    retention_days: Mapped[int | None] = mapped_column(Integer)  # nur kürzer als System erlaubt

    dry_run: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # Punktesystem: ab so vielen Punkten aus Heuristiken/DNSBL gilt eine Mail als Spam
    score_threshold: Mapped[float] = mapped_column(Float, default=5.0, server_default="5", nullable=False)
    use_idle: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    learn_sent: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    sent_initial_done: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    control_folders: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    control_prefix: Mapped[str] = mapped_column(String(100), default="mailguard", nullable=False)
    control_mode: Mapped[str] = mapped_column(String(10), default="address", nullable=False)  # address|domain

    # Received-Hostnamen-Muster des eigenen Anbieters (für generic einstellbar)
    received_patterns: Mapped[list[str] | None] = mapped_column(JSON)
    # authserv-id für Authentication-Results (für generic einstellbar)
    authserv_ids: Mapped[list[str] | None] = mapped_column(JSON)

    owner: Mapped[User] = relationship(back_populates="mailboxes")


class FolderState(Base):
    __tablename__ = "folder_state"
    __table_args__ = (UniqueConstraint("mailbox_id", "folder"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    mailbox_id: Mapped[int] = mapped_column(ForeignKey("mailboxes.id", ondelete="CASCADE"), nullable=False)
    folder: Mapped[str] = mapped_column(String(255), nullable=False)
    uidvalidity: Mapped[int | None] = mapped_column(Integer)
    last_uid: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow)


# --------------------------------------------------------------------------- Listen & Regeln


class RuleList(TimestampMixin, Base):
    """Eine Liste mit Eigentümer. owner_id NULL = global. Über ListShare (Phase 2) teilbar."""

    __tablename__ = "lists"

    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(10), nullable=False)  # white|black
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    readonly: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    shared: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0", nullable=False)  # geteilte Liste

    rules: Mapped[list["Rule"]] = relationship(back_populates="rule_list", cascade="all, delete-orphan")


class ListShare(Base):
    """Vorbereitung Phase 2: Liste geteilt mit Benutzer X, Y."""

    __tablename__ = "list_shares"
    __table_args__ = (UniqueConstraint("list_id", "user_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    list_id: Mapped[int] = mapped_column(ForeignKey("lists.id", ondelete="CASCADE"), nullable=False)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    can_edit: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


class Rule(TimestampMixin, Base):
    __tablename__ = "rules"
    __table_args__ = (Index("ix_rules_owner_kind", "owner_id", "kind"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    list_id: Mapped[int] = mapped_column(ForeignKey("lists.id", ondelete="CASCADE"), nullable=False, index=True)
    owner_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))  # = list.owner_id
    kind: Mapped[str] = mapped_column(String(10), nullable=False)  # white|black (= list.kind)
    type: Mapped[str] = mapped_column(String(20), nullable=False)
    value: Mapped[str] = mapped_column(String(1000), nullable=False)
    header_name: Mapped[str | None] = mapped_column(String(200))
    match_mode: Mapped[str | None] = mapped_column(String(10))  # header: contains|regex
    mailbox_ids: Mapped[list[int] | None] = mapped_column(JSON)  # None = alle Postfächer
    comment: Mapped[str | None] = mapped_column(String(500))
    source: Mapped[str] = mapped_column(String(20), default=SOURCE_MANUAL, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    weight: Mapped[float | None] = mapped_column(Float)  # None = absolut (Phase 2: Punkte)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime)
    hits: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_hit_at: Mapped[datetime | None] = mapped_column(DateTime)

    rule_list: Mapped[RuleList] = relationship(back_populates="rules")


class RuleOverride(Base):
    """Benutzer deaktiviert für sich einen globalen/abonnierten Eintrag, eine Heuristik oder DNSBL."""

    __tablename__ = "rule_overrides"
    __table_args__ = (UniqueConstraint("user_id", "target_type", "target_key"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    target_type: Mapped[str] = mapped_column(String(20), nullable=False)  # rule|subscription|heuristic|dnsbl|sub_entry
    target_key: Mapped[str] = mapped_column(String(500), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Brand(TimestampMixin, Base):
    """Geschützte Marke mit zugehörigen Domains (für Anzeigename- und Ähnlichkeitsprüfung)."""

    __tablename__ = "brands"

    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    domains: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)


class HeuristicConfig(Base):
    """Globale Einstellungen je Heuristik (Admin). Benutzer schalten per RuleOverride ab."""

    __tablename__ = "heuristics"

    key: Mapped[str] = mapped_column(String(50), primary_key=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    weight: Mapped[float | None] = mapped_column(Float)
    options: Mapped[dict[str, Any] | None] = mapped_column(JSON)


# --------------------------------------------------------------------------- Externe Listen


class Subscription(TimestampMixin, Base):
    __tablename__ = "subscriptions"

    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    url: Mapped[str] = mapped_column(String(2000), nullable=False)
    format: Mapped[str] = mapped_column(String(20), default="txt", nullable=False)  # txt|csv|json|mailguard|carddav
    auth_enc: Mapped[str | None] = mapped_column(Text)  # CardDAV: Fernet-JSON {username, password}
    kind: Mapped[str] = mapped_column(String(10), nullable=False)  # white|black
    rule_type: Mapped[str] = mapped_column(String(20), default="domain", nullable=False)  # address|domain
    interval_hours: Mapped[int] = mapped_column(Integer, default=24, nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    template_key: Mapped[str | None] = mapped_column(String(50))
    etag: Mapped[str | None] = mapped_column(String(500))
    last_modified: Mapped[str | None] = mapped_column(String(100))
    last_fetch_at: Mapped[datetime | None] = mapped_column(DateTime)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime)
    entry_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="pending", nullable=False)  # pending|ok|rejected|error
    status_reason: Mapped[str | None] = mapped_column(String(500))
    hits: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_hit_at: Mapped[datetime | None] = mapped_column(DateTime)


class SubscriptionEntry(Base):
    """Abonnierte Einträge – getrennt von manuellen Regeln, schreibgeschützt."""

    __tablename__ = "subscription_entries"
    __table_args__ = (UniqueConstraint("subscription_id", "value"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    subscription_id: Mapped[int] = mapped_column(
        ForeignKey("subscriptions.id", ondelete="CASCADE"), nullable=False, index=True
    )
    value: Mapped[str] = mapped_column(String(500), nullable=False)


# --------------------------------------------------------------------------- DNSBL


class Dnsbl(TimestampMixin, Base):
    __tablename__ = "dnsbls"

    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    type: Mapped[str] = mapped_column(String(10), nullable=False)  # ip|rhsbl|uribl|dnswl
    zone: Mapped[str] = mapped_column(String(255), nullable=False)  # darf {key} enthalten
    key_enc: Mapped[str | None] = mapped_column(Text)
    return_codes: Mapped[list[dict[str, str]]] = mapped_column(JSON, default=list, nullable=False)
    error_codes: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    query_txt: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    uri_check: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)  # RHSBL auch auf Links
    weight: Mapped[float | None] = mapped_column(Float)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    paused: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    paused_reason: Mapped[str | None] = mapped_column(String(500))
    consecutive_errors: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    queries: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    hits: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    errors: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_response_ms: Mapped[int | None] = mapped_column(Integer)
    template_key: Mapped[str | None] = mapped_column(String(50))
    terms_url: Mapped[str | None] = mapped_column(String(500))
    description: Mapped[str | None] = mapped_column(String(500))
    test_entry: Mapped[str | None] = mapped_column(String(255))
    blocks_public_resolvers: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


# --------------------------------------------------------------------------- Aktionen, Lernen, Protokoll


class MailAction(Base):
    """Jede Aktion an einer Mail, mit allem, was zum Rückgängigmachen nötig ist."""

    __tablename__ = "actions"
    __table_args__ = (
        Index("ix_actions_owner_created", "owner_id", "created_at"),
        Index("ix_actions_mailbox_msgid", "mailbox_id", "message_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    mailbox_id: Mapped[int | None] = mapped_column(ForeignKey("mailboxes.id", ondelete="CASCADE"))
    action: Mapped[str] = mapped_column(String(20), nullable=False)  # move_spam|move_inbox|trash|delete|learn
    message_id: Mapped[str | None] = mapped_column(String(998))
    uid: Mapped[int | None] = mapped_column(Integer)
    dest_uid: Mapped[int | None] = mapped_column(Integer)
    src_folder: Mapped[str | None] = mapped_column(String(255))
    dst_folder: Mapped[str | None] = mapped_column(String(255))
    sender: Mapped[str | None] = mapped_column(String(998))
    subject: Mapped[str | None] = mapped_column(String(998))
    rule_id: Mapped[int | None] = mapped_column(Integer)
    rule_label: Mapped[str | None] = mapped_column(String(500))
    source: Mapped[str | None] = mapped_column(String(30))
    dry_run: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    details: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    undone_at: Mapped[datetime | None] = mapped_column(DateTime)


class MovedMail(Base):
    """Von mailguard in den Spam verschobene Mails (für Aufräumen und Zurückholen)."""

    __tablename__ = "moved_mails"
    __table_args__ = (Index("ix_moved_mailbox_msgid", "mailbox_id", "message_id"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    mailbox_id: Mapped[int] = mapped_column(ForeignKey("mailboxes.id", ondelete="CASCADE"), nullable=False)
    message_id: Mapped[str] = mapped_column(String(998), nullable=False)
    sender: Mapped[str | None] = mapped_column(String(998))
    rule_id: Mapped[int | None] = mapped_column(Integer)
    rule_label: Mapped[str | None] = mapped_column(String(500))
    rule_ref: Mapped[str | None] = mapped_column(String(200))  # z. B. heuristic:auth / dnsbl:3
    moved_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    rescued_at: Mapped[datetime | None] = mapped_column(DateTime)  # vom Benutzer zurückgeholt
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime)
    action_id: Mapped[int | None] = mapped_column(ForeignKey("actions.id", ondelete="SET NULL"))


class Newsletter(Base):
    """Ein erkannter Newsletter (je Benutzer und Liste bzw. Absender) – für Übersicht und Abmelden."""

    __tablename__ = "newsletters"
    __table_args__ = (UniqueConstraint("owner_id", "list_key"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    mailbox_id: Mapped[int | None] = mapped_column(ForeignKey("mailboxes.id", ondelete="SET NULL"))  # zuletzt gesehen
    list_key: Mapped[str] = mapped_column(String(500), nullable=False)  # List-Id, sonst Absenderadresse
    list_id: Mapped[str | None] = mapped_column(String(500))
    name: Mapped[str | None] = mapped_column(String(300))
    sender: Mapped[str | None] = mapped_column(String(320))
    unsubscribe_url: Mapped[str | None] = mapped_column(String(2000))  # https aus List-Unsubscribe
    unsubscribe_mailto: Mapped[str | None] = mapped_column(String(1000))
    one_click: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)  # List-Unsubscribe-Post (RFC 8058)
    auth_ok: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)  # SPF oder DKIM bestanden, DMARC nicht fail
    keep_inbox: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)  # nicht in den Newsletter-Ordner
    mails: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_subject: Mapped[str | None] = mapped_column(String(998))
    first_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="active", nullable=False)  # active|unsubscribed|failed
    unsubscribed_at: Mapped[datetime | None] = mapped_column(DateTime)
    unsubscribe_error: Mapped[str | None] = mapped_column(String(500))


class Suggestion(Base):
    __tablename__ = "suggestions"
    __table_args__ = (Index("ix_suggestions_owner_status", "owner_id", "status"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    mailbox_id: Mapped[int | None] = mapped_column(ForeignKey("mailboxes.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(10), nullable=False)  # white|black
    value: Mapped[str] = mapped_column(String(500), nullable=False)
    value_type: Mapped[str] = mapped_column(String(10), default="address", nullable=False)  # address|domain
    reason: Mapped[str] = mapped_column(String(50), nullable=False)  # rescued|user_spam|control|conflict
    detail: Mapped[str | None] = mapped_column(String(1000))
    rule_ref: Mapped[str | None] = mapped_column(String(200))
    rule_label: Mapped[str | None] = mapped_column(String(500))
    count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    status: Mapped[str] = mapped_column(String(10), default="open", nullable=False)  # open|accepted|dismissed
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class LogEntry(Base):
    __tablename__ = "log"
    __table_args__ = (Index("ix_log_owner_created", "owner_id", "created_at"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))  # None = System
    mailbox_id: Mapped[int | None] = mapped_column(ForeignKey("mailboxes.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    level: Mapped[str] = mapped_column(String(10), default="info", nullable=False)
    action: Mapped[str] = mapped_column(String(30), nullable=False)
    source: Mapped[str | None] = mapped_column(String(30))
    sender: Mapped[str | None] = mapped_column(String(998))
    subject: Mapped[str | None] = mapped_column(String(998))
    rule_label: Mapped[str | None] = mapped_column(String(500))
    message: Mapped[str | None] = mapped_column(Text)
    dry_run: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    action_id: Mapped[int | None] = mapped_column(ForeignKey("actions.id", ondelete="SET NULL"))


class AuditEntry(Base):
    """Admin-Protokoll: wer hat was an Benutzern und globalen Einstellungen geändert (ohne geheime Werte)."""

    __tablename__ = "audit_log"
    __table_args__ = (Index("ix_audit_created", "created_at"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    actor_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    actor_name: Mapped[str] = mapped_column(String(150), nullable=False)  # bleibt, auch wenn der Admin gelöscht wird
    operation: Mapped[str] = mapped_column(String(10), nullable=False)  # create|update|delete
    object_type: Mapped[str] = mapped_column(String(30), nullable=False)
    object_id: Mapped[str | None] = mapped_column(String(100))
    object_label: Mapped[str | None] = mapped_column(String(500))
    changes: Mapped[dict[str, Any] | None] = mapped_column(JSON)  # Feld -> [alt, neu]; Geheimes nur als "geändert"


class SystemSetting(Base):
    __tablename__ = "system_settings"

    key: Mapped[str] = mapped_column(String(100), primary_key=True)
    value: Mapped[Any] = mapped_column(JSON)
