"""IMAP-Verbindung (blockierend, imapclient) mit den Operationen, die mailguard braucht.

Grundsätze:
- Lesen nur mit BODY.PEEK[...] – Mails werden nie als gelesen markiert
- Verschieben per MOVE; ohne MOVE nur COPY + \\Deleted + UID EXPUNGE (UIDPLUS), damit
  nie andere, vom Benutzer gelöschte Mails mit entfernt werden
- Keyword $MailguardSpam nur, wenn der Server eigene Keywords erlaubt
"""
from __future__ import annotations

import imaplib
import socket
import ssl
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Iterable

from imapclient import IMAPClient
from imapclient.exceptions import IMAPClientError, LoginError

from app.i18n import _
from app.imap import bodystructure
from app.imap.folders import FolderInfo, normalize_folders

KEYWORD = "$MailguardSpam"
FETCH_CHUNK = 200
DEFAULT_TIMEOUT = 30.0


class ImapError(Exception):
    kind = "protocol"

    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


class ImapAuthError(ImapError):
    kind = "auth"


class ImapThrottled(ImapError):
    kind = "throttle"


class ImapNetworkError(ImapError):
    kind = "network"


_THROTTLE_HINTS = ("throttl", "too many", "rate limit", "try again later", "overquota", "[unavailable]",
                   "server busy", "limit exceeded")


def classify_error(exc: BaseException) -> ImapError:
    if isinstance(exc, ImapError):
        return exc
    text = str(exc) or type(exc).__name__
    low = text.lower()
    if any(h in low for h in _THROTTLE_HINTS):
        return ImapThrottled(_("Der Server drosselt die Verbindung: %(v)s", v=text[:200]))
    if isinstance(exc, LoginError) or "authenticationfailed" in low or "invalid credentials" in low \
            or "authenticate failed" in low or "login failed" in low:
        return ImapAuthError(_("Anmeldung abgelehnt."))
    if isinstance(exc, ssl.SSLCertVerificationError):
        return ImapNetworkError(_("Zertifikat des Servers ist ungültig."))
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return ImapNetworkError(_("Zeitüberschreitung bei der Verbindung."))
    if isinstance(exc, imaplib.IMAP4.abort):
        # Verbindung ist weg (z. B. Server trennt während IDLE: "socket error: EOF occurred in violation
        # of protocol") – vorübergehend, beim nächsten Verbinden meist wieder in Ordnung
        return ImapNetworkError(_("Verbindung vom Server getrennt: %(v)s", v=text[:200]))
    if isinstance(exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)):
        # Schreiben auf eine Verbindung, die der Server schon geschlossen hat (imapclient sendet teils direkt)
        return ImapNetworkError(_("Verbindung vom Server getrennt: %(error)s", error=type(exc).__name__))
    if isinstance(exc, socket.gaierror):
        return ImapNetworkError(_("Servername nicht gefunden."))
    if isinstance(exc, (ConnectionError, OSError, ssl.SSLError)):
        return ImapNetworkError(_("Verbindung fehlgeschlagen: %(error)s", error=type(exc).__name__))
    return ImapError(text[:300])


@dataclass
class SelectInfo:
    folder: str
    uidvalidity: int | None
    exists: int
    uidnext: int | None
    permanent_flags: tuple[str, ...] = ()
    readonly: bool = False

    @property
    def keywords_allowed(self) -> bool:
        return "\\*" in self.permanent_flags or KEYWORD in self.permanent_flags


@dataclass
class FetchedHeader:
    uid: int
    header: bytes
    internal_date: datetime | None
    flags: tuple[str, ...] = ()
    size: int | None = None
    structure: list | None = None  # Teile aus BODYSTRUCTURE (app.imap.bodystructure.Attachment), None = unbekannt


@dataclass
class ServerInfo:
    capabilities: set[str] = field(default_factory=set)
    folders: list[FolderInfo] = field(default_factory=list)

    @property
    def has_move(self) -> bool:
        return "MOVE" in self.capabilities

    @property
    def has_idle(self) -> bool:
        return "IDLE" in self.capabilities

    @property
    def has_uidplus(self) -> bool:
        return "UIDPLUS" in self.capabilities

    @property
    def has_special_use(self) -> bool:
        return "SPECIAL-USE" in self.capabilities or "XLIST" in self.capabilities


def _s(v: Any) -> str:
    return v.decode() if isinstance(v, bytes) else str(v)


class ImapConnection:
    def __init__(self, host: str, port: int = 993, security: str = "ssl", timeout: float = DEFAULT_TIMEOUT,
                 client_factory: Callable[..., Any] = IMAPClient, ssl_context: ssl.SSLContext | None = None):
        self.host = host
        self.port = port
        self.security = security
        self.timeout = timeout
        self._factory = client_factory
        self._ssl_context = ssl_context or ssl.create_default_context()
        self.client: Any = None
        self._caps: set[str] | None = None
        self.selected: SelectInfo | None = None

    # ------------------------------------------------------------------ Verbinden

    def connect(self) -> None:
        try:
            if self.security == "ssl":
                self.client = self._factory(self.host, port=self.port, ssl=True, ssl_context=self._ssl_context,
                                            timeout=self.timeout)
            else:
                self.client = self._factory(self.host, port=self.port, ssl=False, timeout=self.timeout)
                if self.security == "starttls":
                    self.client.starttls(self._ssl_context)
        except Exception as exc:  # noqa: BLE001
            raise classify_error(exc) from None

    def login_password(self, username: str, password: str) -> None:
        try:
            self.client.login(username, password)
        except Exception as exc:  # noqa: BLE001
            err = classify_error(exc)
            if isinstance(err, ImapError) and err.kind == "protocol":
                err = ImapAuthError(_("Anmeldung abgelehnt."))
            raise err from None
        self._caps = None

    def login_oauth(self, username: str, access_token: str) -> None:
        try:
            self.client.oauth2_login(username, access_token)
        except Exception as exc:  # noqa: BLE001
            err = classify_error(exc)
            if err.kind == "protocol":
                err = ImapAuthError(_("OAuth2-Anmeldung abgelehnt."))
            raise err from None
        self._caps = None

    def logout(self) -> None:
        if self.client is None:
            return
        try:
            self.client.logout()
        except Exception:  # noqa: BLE001
            try:
                self.client.shutdown()
            except Exception:  # noqa: BLE001
                pass
        finally:
            self.client = None

    def __enter__(self) -> "ImapConnection":
        return self

    def __exit__(self, *exc) -> None:
        self.logout()

    # ------------------------------------------------------------------ Server

    def _call(self, fn: Callable, *args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except ImapError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise classify_error(exc) from None

    @property
    def capabilities(self) -> set[str]:
        if self._caps is None:
            self._caps = {_s(c).upper() for c in self._call(self.client.capabilities)}
        return self._caps

    def noop(self) -> None:
        """Lebt die Verbindung noch? Eine still abgerissene Verbindung (Router-Neustart, IP-Wechsel)
        fällt sonst erst beim nächsten echten Befehl auf."""
        self._call(self.client.noop)

    def server_info(self) -> ServerInfo:
        return ServerInfo(capabilities=set(self.capabilities), folders=self.list_folders())

    def list_folders(self) -> list[FolderInfo]:
        return normalize_folders(self._call(self.client.list_folders))

    def folder_exists(self, name: str) -> bool:
        return bool(self._call(self.client.folder_exists, name))

    def ensure_folder(self, name: str) -> bool:
        """Legt den Ordner an, wenn es ihn nicht gibt. True = neu angelegt."""
        if self.folder_exists(name):
            return False
        self._call(self.client.create_folder, name)
        try:
            self.client.subscribe_folder(name)
        except Exception:  # noqa: BLE001 – Abonnieren ist optional
            pass
        return True

    def message_count(self, folder: str) -> int:
        """Anzahl Mails per STATUS – ohne den Ordner auszuwählen (die Auswahl bleibt, wie sie ist)."""
        res = self._call(self.client.folder_status, folder, [b"MESSAGES"])
        val = res.get(b"MESSAGES", res.get("MESSAGES", 0)) if res else 0
        return int(val or 0)

    # ------------------------------------------------------------------ Ordner und Nachrichten

    def select(self, folder: str, readonly: bool = False) -> SelectInfo:
        res = self._call(self.client.select_folder, folder, readonly=readonly)
        get = lambda k: res.get(k) if k in res else res.get(k.decode())  # noqa: E731
        uidvalidity = get(b"UIDVALIDITY")
        uidnext = get(b"UIDNEXT")
        perm = get(b"PERMANENTFLAGS") or ()
        self.selected = SelectInfo(
            folder=folder,
            uidvalidity=int(uidvalidity) if uidvalidity is not None else None,
            exists=int(get(b"EXISTS") or 0),
            uidnext=int(uidnext) if uidnext is not None else None,
            permanent_flags=tuple(_s(f) for f in perm),
            readonly=readonly,
        )
        return self.selected

    def uids_after(self, last_uid: int) -> list[int]:
        """UIDs größer als last_uid. ("n:*" liefert laut RFC auch die letzte Mail, wenn n größer ist.)"""
        uids = self._call(self.client.search, ["UID", f"{last_uid + 1}:*"])
        return sorted(int(u) for u in uids if int(u) > last_uid)

    def all_uids(self) -> list[int]:
        return sorted(int(u) for u in self._call(self.client.search, ["ALL"]))

    def uids_since(self, date) -> list[int]:
        return sorted(int(u) for u in self._call(self.client.search, ["SINCE", date]))

    def uids_from(self, address: str) -> list[int]:
        """UIDs im ausgewählten Ordner, deren From die Adresse enthält (Suche auf dem Server)."""
        return sorted(int(u) for u in self._call(self.client.search, ["FROM", address]))

    def search_message_id(self, message_id: str) -> list[int]:
        return sorted(int(u) for u in self._call(self.client.search, ["HEADER", "Message-ID", message_id]))

    def fetch_headers(self, uids: Iterable[int]) -> list[FetchedHeader]:
        uids = list(uids)
        out: list[FetchedHeader] = []
        for start in range(0, len(uids), FETCH_CHUNK):
            chunk = uids[start : start + FETCH_CHUNK]
            data = self._call(self.client.fetch, chunk, ["BODY.PEEK[HEADER]", "INTERNALDATE", "FLAGS", "RFC822.SIZE",
                                                         "BODYSTRUCTURE"])
            for uid, item in data.items():
                header = item.get(b"BODY[HEADER]") or b""
                raw_structure = item.get(b"BODYSTRUCTURE")
                out.append(FetchedHeader(
                    uid=int(uid),
                    header=header if isinstance(header, bytes) else str(header).encode(),
                    internal_date=item.get(b"INTERNALDATE"),
                    flags=tuple(_s(f) for f in item.get(b"FLAGS", ())),
                    size=item.get(b"RFC822.SIZE"),
                    structure=bodystructure.parse(raw_structure) if raw_structure is not None else None,
                ))
        out.sort(key=lambda f: f.uid)
        return out

    def fetch_raw(self, uid: int, max_bytes: int) -> bytes:
        """Die ganze Mail (Header + Inhalt) per PEEK, höchstens max_bytes – z. B. für rspamd."""
        data = self._call(self.client.fetch, [uid], [f"BODY.PEEK[]<0.{max_bytes + 1}>"])
        for k, v in (data.get(uid) or {}).items():
            if _s(k).upper().startswith("BODY[]"):
                return v if isinstance(v, bytes) else str(v).encode()
        return b""

    def fetch_part_head(self, uid: int, part: str, max_bytes: int = 400) -> bytes:
        """Die ersten Bytes eines Teils (noch kodiert) per PEEK – z. B. um ein verschlüsseltes ZIP zu erkennen."""
        if not all(p.isdigit() for p in part.split(".")):
            return b""
        try:
            data = self._call(self.client.fetch, [uid], [f"BODY.PEEK[{part}]<0.{max_bytes}>"])
        except ImapError:
            return b""
        for k, v in (data.get(uid) or {}).items():
            if _s(k).upper().startswith(f"BODY[{part}]"):
                return (v if isinstance(v, bytes) else str(v).encode())[:max_bytes]
        return b""

    def fetch_message_ids(self, uids: Iterable[int]) -> dict[int, str]:
        """Message-IDs per PEEK auf das einzelne Header-Feld (schnell, auch für große Ordner)."""
        uids = list(uids)
        out: dict[int, str] = {}
        for start in range(0, len(uids), FETCH_CHUNK * 5):
            data = self._call(self.client.fetch, uids[start : start + FETCH_CHUNK * 5],
                              ["BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)]"])
            for uid, item in data.items():
                raw = next((v for k, v in item.items() if b"HEADER.FIELDS" in (k if isinstance(k, bytes) else k.encode())), b"")
                text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
                value = text.split(":", 1)[1] if ":" in text else ""
                out[int(uid)] = " ".join(value.split()).strip()
        return out

    def fetch_header_fields(self, uids: Iterable[int], fields: tuple[str, ...] = ("FROM", "TO", "CC")
                            ) -> dict[int, bytes]:
        """Nur ausgewählte Header-Felder per PEEK (z. B. für die Gesendet-Whitelist)."""
        uids = list(uids)
        spec = f"BODY.PEEK[HEADER.FIELDS ({' '.join(f.upper() for f in fields)})]"
        out: dict[int, bytes] = {}
        for start in range(0, len(uids), FETCH_CHUNK * 5):
            data = self._call(self.client.fetch, uids[start : start + FETCH_CHUNK * 5], [spec])
            for uid, item in data.items():
                raw = next((v for k, v in item.items()
                            if b"HEADER.FIELDS" in (k if isinstance(k, bytes) else k.encode())), b"")
                out[int(uid)] = raw if isinstance(raw, bytes) else str(raw).encode()
        return out

    def fetch_internal_dates(self, uids: Iterable[int]) -> dict[int, datetime | None]:
        uids = list(uids)
        out: dict[int, datetime | None] = {}
        for start in range(0, len(uids), FETCH_CHUNK):
            data = self._call(self.client.fetch, uids[start : start + FETCH_CHUNK], ["INTERNALDATE"])
            out.update({int(u): d.get(b"INTERNALDATE") for u, d in data.items()})
        return out

    def fetch_text(self, uid: int, max_bytes: int = 256 * 1024) -> bytes:
        """Mailtext (ohne Header), höchstens max_bytes, per PEEK.

        Manche Server (z. B. GreenMail) antworten auf Teilabrufe <0.n> in einer Form, die
        imapclient nicht parsen kann – dann wird der Text ohne Teilangabe geholt (ebenfalls PEEK)
        und selbst gekürzt, sofern die Mail nicht übermäßig groß ist.
        """
        try:
            data = self._call(self.client.fetch, [uid], [f"BODY.PEEK[TEXT]<0.{max_bytes}>"])
        except ImapError:
            sizes = self._call(self.client.fetch, [uid], ["RFC822.SIZE"])
            size = (sizes.get(uid) or {}).get(b"RFC822.SIZE") or 0
            if size > 10 * max_bytes:
                return b""
            data = self._call(self.client.fetch, [uid], ["BODY.PEEK[TEXT]"])
        item = data.get(uid) or {}
        for k, v in item.items():
            if _s(k).upper().startswith("BODY[TEXT]"):
                body = v if isinstance(v, bytes) else str(v).encode()
                return body[:max_bytes]
        return b""

    def flags_of(self, uids: Iterable[int]) -> dict[int, tuple[str, ...]]:
        data = self._call(self.client.get_flags, list(uids))
        return {int(u): tuple(_s(f) for f in fl) for u, fl in data.items()}

    def add_keyword(self, uids: Iterable[int], keyword: str = KEYWORD) -> bool:
        uids = list(uids)
        if not uids or (self.selected and not self.selected.keywords_allowed):
            return False
        try:
            self.client.add_flags(uids, [keyword])
            return True
        except Exception:  # noqa: BLE001 – Keywords sind optional
            return False

    def move(self, uids: Iterable[int], dest: str) -> None:
        uids = list(uids)
        if not uids:
            return
        if "MOVE" in self.capabilities:
            self._call(self.client.move, uids, dest)
            return
        if "UIDPLUS" not in self.capabilities:
            raise ImapError("Server kann weder MOVE noch UID EXPUNGE – Verschieben ohne Risiko nicht möglich.")
        self._call(self.client.copy, uids, dest)
        self._call(self.client.add_flags, uids, ["\\Deleted"])
        self._call(self.client.uid_expunge, uids)

    def delete(self, uids: Iterable[int]) -> None:
        """Endgültig löschen – nur die angegebenen UIDs (UID EXPUNGE)."""
        uids = list(uids)
        if not uids:
            return
        if "UIDPLUS" not in self.capabilities:
            raise ImapError("Server kann kein UID EXPUNGE – gezieltes Löschen nicht möglich.")
        self._call(self.client.add_flags, uids, ["\\Deleted"])
        self._call(self.client.uid_expunge, uids)

    # ------------------------------------------------------------------ IDLE

    def idle_wait(self, timeout: float) -> list:
        self._call(self.client.idle)
        try:
            return self._call(self.client.idle_check, timeout=timeout)
        finally:
            try:
                self.client.idle_done()
            except Exception:  # noqa: BLE001
                pass


def is_imap_client_error(exc: BaseException) -> bool:
    return isinstance(exc, IMAPClientError)
