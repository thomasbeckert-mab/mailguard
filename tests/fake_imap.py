"""Simulierter IMAP-Server für Tests (Schnittstelle wie imapclient.IMAPClient).

Wie ein echter Server setzt ein FETCH ohne PEEK das Flag \\Seen – so fällt auf, wenn mailguard
Mails versehentlich als gelesen markiert.
"""
from __future__ import annotations

import itertools
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone

from imapclient.exceptions import IMAPClientAbortError, IMAPClientError, LoginError


@dataclass
class FakeMessage:
    raw: bytes
    flags: set = field(default_factory=set)
    date: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def header(self) -> bytes:
        for sep in (b"\r\n\r\n", b"\n\n"):
            i = self.raw.find(sep)
            if i != -1:
                return self.raw[: i + len(sep)]
        return self.raw

    @property
    def text(self) -> bytes:
        for sep in (b"\r\n\r\n", b"\n\n"):
            i = self.raw.find(sep)
            if i != -1:
                return self.raw[i + len(sep):]
        return b""


@dataclass
class FakeFolder:
    name: str
    flags: tuple = ()
    uidvalidity: int = 1
    next_uid: int = 1
    messages: dict = field(default_factory=dict)


class FakeServer:
    def __init__(self, capabilities=("IMAP4REV1", "MOVE", "UIDPLUS", "IDLE", "SPECIAL-USE"),
                 folders: dict | None = None, users: dict | None = None, delimiter: str = "/",
                 permanent_flags=(b"\\Seen", b"\\Deleted", b"\\*")):
        self.capabilities = tuple(capabilities)
        self.delimiter = delimiter
        self.permanent_flags = permanent_flags
        self.users = users or {"user@example.test": "geheim"}
        self.tokens: dict[str, str] = {}  # access_token -> user
        self.folders: dict[str, FakeFolder] = {}
        for name, flags in (folders or {"INBOX": (), "Spam": (b"\\Junk",), "Trash": (b"\\Trash",),
                                        "Sent": (b"\\Sent",)}).items():
            self.folders[name] = FakeFolder(name, tuple(flags))
        self.lock = threading.Lock()
        self.active = 0
        self.max_active = 0
        self.logins: list[tuple[str, str]] = []
        self.commands: list[str] = []
        self.fail_with: Exception | None = None
        self.idle_responses: list = []
        self.cut_generation = 0  # drop_connections(): bestehende Verbindungen sind danach tot
        self.break_after_noop = 0  # so viele Verbindungen beantworten das nächste NOOP noch, dann Broken pipe
        self.break_after_moves: list[int] = []  # je Abbruch: nach so vielen MOVEs reißt die Verbindung ab
        self.fail_header_fetches = 0  # so oft scheitert das Abholen der Mailköpfe mit Broken pipe
        self._uv = itertools.count(100)

    def add(self, folder: str, raw: bytes, flags=(), date: datetime | None = None) -> int:
        f = self.folders[folder]
        uid = f.next_uid
        f.next_uid += 1
        f.messages[uid] = FakeMessage(raw, set(flags), date or datetime.now(timezone.utc))
        return uid

    def drop_connections(self) -> None:
        """Alle offenen Verbindungen sterben still (z. B. Zwangstrennung/IP-Wechsel des Routers)."""
        self.cut_generation += 1

    def reset_uidvalidity(self, folder: str) -> None:
        f = self.folders[folder]
        f.uidvalidity = next(self._uv)

    def client(self, *args, **kwargs) -> "FakeClient":
        if self.fail_with is not None:
            raise self.fail_with
        return FakeClient(self)


class FakeClient:
    def __init__(self, server: FakeServer):
        self.s = server
        self.user: str | None = None
        self.folder: FakeFolder | None = None
        self.readonly = False
        self.generation = server.cut_generation
        self.broken = False
        with server.lock:
            server.active += 1
            server.max_active = max(server.max_active, server.active)

    # ---------------------------------------------------------------- Verbindung
    def starttls(self, ctx=None):
        self.s.commands.append("STARTTLS")

    def login(self, user, password):
        self.s.commands.append("LOGIN")
        if self.s.users.get(user) != password:
            raise LoginError("[AUTHENTICATIONFAILED] Invalid credentials")
        self.user = user
        self.s.logins.append(("password", user))

    def oauth2_login(self, user, token):
        self.s.commands.append("AUTHENTICATE XOAUTH2")
        if self.s.tokens.get(token) != user:
            raise LoginError("AUTHENTICATE failed")
        self.user = user
        self.s.logins.append(("oauth2", user))

    def logout(self):
        self._close()

    def shutdown(self):
        self._close()

    def _close(self):
        if self.s is not None:
            with self.s.lock:
                self.s.active -= 1
            self.s = None  # type: ignore[assignment]

    def _check_alive(self):
        if self.broken:
            raise BrokenPipeError(32, "Broken pipe")  # wie imapclient, das teils direkt auf den Socket schreibt
        if self.generation < self.s.cut_generation:
            raise IMAPClientAbortError("socket error: EOF")

    def noop(self):
        self._check_alive()
        self.s.commands.append("NOOP")
        if self.s.break_after_noop > 0:
            self.s.break_after_noop -= 1
            self.broken = True
        return (b"OK", [])

    def _need_auth(self):
        self._check_alive()
        if not self.user:
            raise IMAPClientError("not authenticated")

    def capabilities(self):
        return tuple(c.encode() for c in self.s.capabilities)

    # ---------------------------------------------------------------- Ordner
    def list_folders(self, directory="", pattern="*"):
        self._need_auth()
        return [(f.flags + (b"\\HasNoChildren",), self.s.delimiter.encode(), f.name) for f in self.s.folders.values()]

    def folder_exists(self, name):
        return name in self.s.folders

    def create_folder(self, name):
        self.s.commands.append(f"CREATE {name}")
        self.s.folders[name] = FakeFolder(name)

    def subscribe_folder(self, name):
        pass

    def folder_status(self, name, what=None):
        self._need_auth()
        self.s.commands.append(f"STATUS {name}")
        if name not in self.s.folders:
            raise IMAPClientError(f"status failed: {name} does not exist")
        return {b"MESSAGES": len(self.s.folders[name].messages)}

    def select_folder(self, name, readonly=False):
        self._need_auth()
        if name not in self.s.folders:
            raise IMAPClientError(f"select failed: {name} does not exist")
        self.folder = self.s.folders[name]
        self.readonly = readonly
        return {b"UIDVALIDITY": self.folder.uidvalidity, b"EXISTS": len(self.folder.messages),
                b"UIDNEXT": self.folder.next_uid, b"PERMANENTFLAGS": self.s.permanent_flags}

    # ---------------------------------------------------------------- Suche/Abruf
    def search(self, criteria):
        msgs = self.folder.messages
        if criteria == ["ALL"]:
            return sorted(msgs)
        if criteria[0] == "UID":
            lo = int(criteria[1].split(":")[0])
            uids = sorted(u for u in msgs if u >= lo)
            if not uids and msgs:
                uids = [max(msgs)]  # RFC 3501: "n:*" schließt die höchste UID ein
            return uids
        if criteria[0] == "HEADER" and criteria[1].lower() == "message-id":
            needle = criteria[2].encode()
            return sorted(u for u, m in msgs.items() if needle in m.header)
        if criteria[0] == "SINCE":
            return sorted(msgs)
        raise IMAPClientError(f"unsupported search {criteria}")

    def fetch(self, uids, items):
        self._check_alive()
        self.s.commands.append(f"FETCH {' '.join(items)}")
        if self.s.fail_header_fetches > 0 and any("HEADER" in str(i).upper() for i in items):
            self.s.fail_header_fetches -= 1
            self.broken = True
            raise BrokenPipeError(32, "Broken pipe")
        out = {}
        for uid in uids:
            m = self.folder.messages.get(int(uid))
            if m is None:
                continue
            d = {}
            for it in items:
                up = it.upper()
                if up == "BODY.PEEK[HEADER]":
                    d[b"BODY[HEADER]"] = m.header
                elif up.startswith("BODY.PEEK[HEADER.FIELDS"):
                    names = up[up.index("(") + 1: up.index(")")].split()
                    wanted = tuple(n.lower().encode() + b":" for n in names)
                    lines, keep = [], False
                    for ln in m.header.splitlines(keepends=True):
                        if ln[:1] in (b" ", b"\t"):
                            if keep:
                                lines.append(ln)
                            continue
                        keep = ln.lower().startswith(wanted)
                        if keep:
                            lines.append(ln)
                    d[f"BODY[HEADER.FIELDS ({' '.join(names)})]".encode()] = b"".join(lines) + b"\r\n"
                elif up == "BODYSTRUCTURE":
                    from app.imap.bodystructure import to_bodydata

                    d[b"BODYSTRUCTURE"] = to_bodydata(m.raw)
                elif up.startswith("BODY.PEEK[]"):
                    n = int(up.split("<0.")[1].rstrip(">")) if "<0." in up else None
                    d[b"BODY[]<0>"] = m.raw[:n] if n else m.raw
                elif up.startswith("BODY.PEEK[") and up[10:11].isdigit():
                    from app.imap.bodystructure import part_payload

                    part = up[10:up.index("]")]
                    n = int(up.split("<0.")[1].rstrip(">")) if "<0." in up else None
                    payload = part_payload(m.raw, part)
                    d[f"BODY[{part}]<0>".encode()] = payload[:n] if n else payload
                elif up.startswith("BODY.PEEK[TEXT]"):
                    d[b"BODY[TEXT]<0>"] = m.text
                elif up.startswith("BODY[") or up in ("RFC822", "RFC822.TEXT"):
                    d[up.encode()] = m.raw
                    if not self.readonly:
                        m.flags.add("\\Seen")  # wie ein echter Server
                elif up == "INTERNALDATE":
                    # wie imapclient (normalise_times=True): lokale Zeit ohne Zeitzone
                    d[b"INTERNALDATE"] = m.date.astimezone().replace(tzinfo=None)
                elif up == "FLAGS":
                    d[b"FLAGS"] = tuple(f.encode() for f in sorted(m.flags))
                elif up == "RFC822.SIZE":
                    d[b"RFC822.SIZE"] = len(m.raw)
            out[int(uid)] = d
        return out

    def get_flags(self, uids):
        return {u: tuple(f.encode() for f in self.folder.messages[u].flags) for u in uids if u in self.folder.messages}

    # ---------------------------------------------------------------- Ändern
    def _check_rw(self):
        if self.readonly:
            raise IMAPClientError("folder is read-only")

    def add_flags(self, uids, flags):
        self._check_rw()
        self.s.commands.append(f"STORE +FLAGS {flags}")
        for u in uids:
            if u in self.folder.messages:
                self.folder.messages[u].flags.update(f.decode() if isinstance(f, bytes) else f for f in flags)

    def _copy_to(self, uids, dest):
        if dest not in self.s.folders:
            raise IMAPClientError(f"[TRYCREATE] {dest} does not exist")
        target = self.s.folders[dest]
        for u in uids:
            m = self.folder.messages.get(u)
            if m is None:
                continue
            nu = target.next_uid
            target.next_uid += 1
            target.messages[nu] = FakeMessage(m.raw, set(m.flags) - {"\\Deleted"}, m.date)

    def move(self, uids, dest):
        if "MOVE" not in self.s.capabilities:
            raise IMAPClientError("MOVE not supported")
        self._check_rw()
        self.s.commands.append(f"MOVE {dest}")
        self._copy_to(uids, dest)
        for u in uids:
            self.folder.messages.pop(u, None)
        if self.s.break_after_moves:
            self.s.break_after_moves[0] -= 1
            if self.s.break_after_moves[0] <= 0:
                self.s.break_after_moves.pop(0)
                self.broken = True

    def copy(self, uids, dest):
        self.s.commands.append(f"COPY {dest}")
        self._copy_to(uids, dest)

    def uid_expunge(self, uids):
        if "UIDPLUS" not in self.s.capabilities:
            raise IMAPClientError("UIDPLUS not supported")
        self._check_rw()
        self.s.commands.append(f"UID EXPUNGE {sorted(uids)}")
        for u in list(uids):
            m = self.folder.messages.get(u)
            if m and "\\Deleted" in m.flags:
                del self.folder.messages[u]

    def expunge(self, messages=None):
        raise AssertionError("mailguard darf nie ein allgemeines EXPUNGE senden")

    def idle(self):
        self.s.commands.append("IDLE")

    def idle_check(self, timeout=None):
        if self.s.idle_responses:
            r = self.s.idle_responses.pop(0)
            if isinstance(r, BaseException):
                raise r  # Verbindungsabbruch während IDLE simulieren
            return [r]
        import time as _t

        _t.sleep(min(timeout or 0.05, 0.05))
        return []

    def idle_done(self):
        return (b"OK", [])
