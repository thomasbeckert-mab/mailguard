"""Interner Ereignis-Bus.

Handler hängen sich an Ereignisnamen; in Phase 2 kommen hier Benachrichtigungen, MQTT,
Metriken und das Admin-Protokoll an. Fehler eines Handlers stoppen die anderen nicht.
"""
from __future__ import annotations

import asyncio
import inspect
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

log = logging.getLogger(__name__)

# Bekannte Ereignisse (weitere sind erlaubt)
MAIL_MOVED = "mail_moved"
MAIL_RESCUED = "mail_rescued"
MAIL_DELETED = "mail_deleted"
RULE_CHANGED = "rule_changed"
LIST_UPDATED = "list_updated"
MAILBOX_ERROR = "mailbox_error"
MAILBOX_REAUTH = "mailbox_reauth"
SAFETY_LIMIT = "safety_limit_reached"
SUBSCRIPTION_ERROR = "subscription_error"
DNSBL_PAUSED = "dnsbl_paused"
SUGGESTION_CREATED = "suggestion_created"
USER_LOGIN_FAILED = "user_login_failed"


@dataclass
class Event:
    name: str
    owner_id: int | None = None
    data: dict[str, Any] = field(default_factory=dict)
    at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


Handler = Callable[[Event], Any] | Callable[[Event], Awaitable[Any]]


class EventBus:
    def __init__(self) -> None:
        self._handlers: dict[str, list[Handler]] = defaultdict(list)

    def subscribe(self, name: str, handler: Handler) -> None:
        """name='*' empfängt alle Ereignisse."""
        self._handlers[name].append(handler)

    def unsubscribe(self, name: str, handler: Handler) -> None:
        if handler in self._handlers.get(name, []):
            self._handlers[name].remove(handler)

    def _targets(self, name: str) -> list[Handler]:
        return list(self._handlers.get(name, [])) + list(self._handlers.get("*", []))

    def publish(self, name: str, /, owner_id: int | None = None, **data: Any) -> Event:
        """Synchron veröffentlichen; async-Handler werden im laufenden Loop eingeplant."""
        event = Event(name=name, owner_id=owner_id, data=data)
        for handler in self._targets(name):
            try:
                result = handler(event)
                if inspect.isawaitable(result):
                    try:
                        asyncio.get_running_loop().create_task(result)  # type: ignore[arg-type]
                    except RuntimeError:
                        asyncio.run(result)  # type: ignore[arg-type]
            except Exception:  # noqa: BLE001
                log.exception("Event-Handler für %s fehlgeschlagen", name)
        return event

    def clear(self) -> None:
        self._handlers.clear()


bus = EventBus()
