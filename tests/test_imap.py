"""IMAP: Ordnererkennung, Verbindung, OAuth2, Verbindungsverwaltung, Postfach-Service."""
from __future__ import annotations

import asyncio
import json
import time
from datetime import timedelta

import httpx
import pytest
from imapclient.exceptions import IMAPClientAbortError
from sqlalchemy import select

from app.config import get_settings
from app.db.base import utcnow
from app.db.models import Mailbox
from app.events.bus import MAILBOX_ERROR, MAILBOX_REAUTH, bus
from app.imap.connection import ImapConnection, ImapError, classify_error
from app.imap.folders import FolderInfo, control_folder_names, detect_special, normalize_folders
from app.imap.manager import AsyncImap, MailboxConnector, MailboxUnavailable, backoff_seconds
from app.providers.oauth import (
    DeviceCode,
    GoogleOAuth,
    MicrosoftOAuth,
    OAuthError,
    ReauthRequired,
    TokenSet,
    pending,
)
from app.services.errors import NotFound, ValidationError
from app.services.mailboxes import MailboxService
from app.services.users import UserService
from tests.fake_imap import FakeServer

# ------------------------------------------------------------------ Ordnererkennung


def test_detect_special_use_gmail_german():
    folders = normalize_folders([
        ((b"\\HasNoChildren",), b"/", "INBOX"),
        ((b"\\HasChildren", b"\\Noselect"), b"/", "[Gmail]"),
        ((b"\\HasNoChildren", b"\\Junk"), b"/", "[Gmail]/Spam"),
        ((b"\\HasNoChildren", b"\\Trash"), b"/", "[Gmail]/Papierkorb"),
        ((b"\\HasNoChildren", b"\\Sent"), b"/", "[Gmail]/Gesendet"),
        ((b"\\HasNoChildren", b"\\All"), b"/", "[Gmail]/Alle Nachrichten"),
    ])
    s = detect_special(folders)
    assert (s.junk, s.trash, s.sent) == ("[Gmail]/Spam", "[Gmail]/Papierkorb", "[Gmail]/Gesendet")
    assert set(s.detected_by.values()) == {"special-use"}


def test_detect_by_name_fallback():
    folders = [FolderInfo("INBOX"), FolderInfo("INBOX.Spam"), FolderInfo("INBOX.Gesendet"),
               FolderInfo("INBOX.Papierkorb"), FolderInfo("INBOX.Archiv")]
    s = detect_special(folders)
    assert (s.junk, s.trash, s.sent) == ("INBOX.Spam", "INBOX.Papierkorb", "INBOX.Gesendet")
    assert s.detected_by == {"junk": "name", "trash": "name", "sent": "name"}
    s = detect_special([FolderInfo("INBOX"), FolderInfo("Junk-E-Mail"), FolderInfo("Gelöschte Elemente"),
                        FolderInfo("Gesendete Elemente")])
    assert (s.junk, s.trash, s.sent) == ("Junk-E-Mail", "Gelöschte Elemente", "Gesendete Elemente")
    assert detect_special([FolderInfo("INBOX")]).junk is None


def test_noselect_folders_are_ignored():
    s = detect_special([FolderInfo("Spam", ("\\Noselect", "\\Junk")), FolderInfo("Junk")])
    assert s.junk == "Junk"


def test_control_folder_names():
    assert control_folder_names("mailguard", "/") == ("mailguard/Blacklist", "mailguard/Whitelist")
    assert control_folder_names("Filter", ".") == ("Filter.Blacklist", "Filter.Whitelist")


# ------------------------------------------------------------------ Verbindung


def conn_for(server: FakeServer) -> ImapConnection:
    c = ImapConnection("imap.example.test", client_factory=server.client)
    c.connect()
    c.login_password("user@example.test", "geheim")
    return c


def test_fetch_headers_uses_peek_and_keeps_unread():
    srv = FakeServer()
    uid = srv.add("INBOX", b"From: a@b.test\r\nSubject: Hallo\r\n\r\nText\r\n")
    c = conn_for(srv)
    c.select("INBOX")
    (h,) = c.fetch_headers(c.uids_after(0))
    assert h.uid == uid and b"Subject: Hallo" in h.header and b"Text" not in h.header
    assert c.fetch_text(uid) == b"Text\r\n"
    assert "\\Seen" not in srv.folders["INBOX"].messages[uid].flags
    assert all("PEEK" in cmd or "FLAGS" in cmd for cmd in srv.commands if cmd.startswith("FETCH"))


def test_fetch_text_falls_back_when_partial_fetch_fails():
    srv = FakeServer()
    uid = srv.add("INBOX", b"From: a@b.test\r\n\r\n" + b"x" * 500)
    c = conn_for(srv)
    c.select("INBOX")
    real_fetch = c.client.fetch

    def picky(uids, items):
        if any("<0." in i for i in items):
            raise Exception("uneven number of response items")  # wie bei GreenMail
        return real_fetch(uids, items)

    c.client.fetch = picky
    assert c.fetch_text(uid, max_bytes=100) == b"x" * 100
    assert "\\Seen" not in srv.folders["INBOX"].messages[uid].flags


def test_uids_after_handles_star_semantics():
    srv = FakeServer()
    for _ in range(3):
        srv.add("INBOX", b"From: a@b.test\r\n\r\n")
    c = conn_for(srv)
    c.select("INBOX")
    assert c.uids_after(1) == [2, 3]
    assert c.uids_after(3) == []  # Server liefert UID 3 für "4:*" – wird herausgefiltert


def test_move_with_and_without_move_capability():
    srv = FakeServer()
    a = srv.add("INBOX", b"From: a@b.test\r\n\r\n")
    c = conn_for(srv)
    c.select("INBOX")
    c.move([a], "Spam")
    assert not srv.folders["INBOX"].messages and len(srv.folders["Spam"].messages) == 1

    srv = FakeServer(capabilities=("IMAP4REV1", "UIDPLUS"))
    a = srv.add("INBOX", b"From: a@b.test\r\n\r\n")
    other = srv.add("INBOX", b"From: c@d.test\r\n\r\n", flags={"\\Deleted"})  # vom Benutzer gelöscht
    c = conn_for(srv)
    c.select("INBOX")
    c.move([a], "Spam")
    assert list(srv.folders["INBOX"].messages) == [other]  # fremde gelöschte Mail bleibt unberührt
    assert "COPY Spam" in srv.commands and f"UID EXPUNGE [{a}]" in srv.commands

    srv = FakeServer(capabilities=("IMAP4REV1",))
    a = srv.add("INBOX", b"From: a@b.test\r\n\r\n")
    c = conn_for(srv)
    c.select("INBOX")
    with pytest.raises(ImapError, match="weder MOVE"):
        c.move([a], "Spam")
    with pytest.raises(ImapError, match="UID EXPUNGE"):
        c.delete([a])


def test_keyword_only_when_allowed():
    srv = FakeServer()
    a = srv.add("INBOX", b"From: a@b.test\r\n\r\n")
    c = conn_for(srv)
    c.select("INBOX")
    assert c.add_keyword([a]) and "$MailguardSpam" in srv.folders["INBOX"].messages[a].flags
    srv2 = FakeServer(permanent_flags=(b"\\Seen", b"\\Deleted"))
    b = srv2.add("INBOX", b"From: a@b.test\r\n\r\n")
    c2 = conn_for(srv2)
    c2.select("INBOX")
    assert not c2.add_keyword([b]) and "$MailguardSpam" not in srv2.folders["INBOX"].messages[b].flags


def test_ensure_folder_and_server_info():
    srv = FakeServer()
    c = conn_for(srv)
    assert c.ensure_folder("mailguard/Blacklist") is True
    assert c.ensure_folder("mailguard/Blacklist") is False
    info = c.server_info()
    assert info.has_move and info.has_idle and "mailguard/Blacklist" in [f.name for f in info.folders]


@pytest.mark.parametrize(
    "exc,kind",
    [
        (Exception("[THROTTLED] Too many requests"), "throttle"),
        (Exception("Request is throttled. Suggested Backoff Time: 60000 milliseconds"), "throttle"),
        (Exception("[AUTHENTICATIONFAILED] Invalid credentials (Failure)"), "auth"),
        (TimeoutError(), "network"),
        (BrokenPipeError(32, "Broken pipe"), "network"),
        (ConnectionResetError(), "network"),
        (ConnectionRefusedError(), "network"),
        (Exception("BAD command"), "protocol"),
        (IMAPClientAbortError("socket error: EOF occurred in violation of protocol (_ssl.c:2428)"), "network"),
    ],
)
def test_classify_error(exc, kind):
    assert classify_error(exc).kind == kind


# ------------------------------------------------------------------ OAuth2


class Http:
    """MockTransport mit Antworten je URL (Liste = nacheinander)."""

    def __init__(self, routes: dict):
        self.routes = {k: (v if isinstance(v, list) else [v]) for k, v in routes.items()}
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        for prefix, answers in self.routes.items():
            if str(request.url).startswith(prefix):
                status, body = answers.pop(0) if len(answers) > 1 else answers[0]
                return httpx.Response(status, json=body)
        return httpx.Response(404, json={"error": "not_found"})

    def client(self):
        return httpx.AsyncClient(transport=httpx.MockTransport(self))

    def form(self, i: int) -> dict:
        from urllib.parse import parse_qs

        return {k: v[0] for k, v in parse_qs(self.requests[i].content.decode()).items()}


MS = "https://login.microsoftonline.com/consumers/oauth2/v2.0"


def ms_settings(monkeypatch):
    monkeypatch.setenv("MS_CLIENT_ID", "00000000-1111-2222-3333-444444444444")
    get_settings.cache_clear()
    return get_settings()


async def test_microsoft_device_flow(settings, monkeypatch):
    s = ms_settings(monkeypatch)
    http = Http({
        f"{MS}/devicecode": (200, {"device_code": "DC", "user_code": "ABCD-EFGH", "expires_in": 900, "interval": 5,
                                   "verification_uri": "https://microsoft.com/devicelogin"}),
        f"{MS}/token": [(400, {"error": "authorization_pending"}), (400, {"error": "slow_down"}),
                        (200, {"access_token": "AT", "refresh_token": "RT", "expires_in": 3600})],
    })
    ms = MicrosoftOAuth(s, http.client())
    dc = await ms.start_device_flow()
    assert dc.user_code == "ABCD-EFGH" and 890 < dc.seconds_left <= 900
    assert http.form(0)["scope"] == "https://outlook.office.com/IMAP.AccessAsUser.All offline_access"
    assert (await ms.poll_device_flow(dc)).state == "pending"
    assert (await ms.poll_device_flow(dc)).state == "slow_down" and dc.interval == 10
    res = await ms.poll_device_flow(dc)
    assert res.state == "success" and res.tokens.refresh_token == "RT"
    assert http.form(1)["grant_type"] == "urn:ietf:params:oauth:grant-type:device_code"


async def test_microsoft_device_flow_end_states(settings, monkeypatch):
    s = ms_settings(monkeypatch)
    for err, state in (("expired_token", "expired"), ("authorization_declined", "declined"), ("bad", "error")):
        http = Http({f"{MS}/token": (400, {"error": err})})
        dc = DeviceCode("DC", "X", "u", time.time() + 100, 5)
        assert (await MicrosoftOAuth(s, http.client()).poll_device_flow(dc)).state == state
    dc = DeviceCode("DC", "X", "u", time.time() - 1, 5)
    assert (await MicrosoftOAuth(s, Http({}).client()).poll_device_flow(dc)).state == "expired"


async def test_microsoft_refresh(settings, monkeypatch):
    s = ms_settings(monkeypatch)
    http = Http({f"{MS}/token": (200, {"access_token": "NEU", "expires_in": 3600})})
    t = await MicrosoftOAuth(s, http.client()).refresh(TokenSet("ALT", "RT", 0))
    assert t.access_token == "NEU" and t.refresh_token == "RT"  # alter Refresh-Token bleibt
    http = Http({f"{MS}/token": (400, {"error": "invalid_grant", "error_description": "AADSTS70000"})})
    with pytest.raises(ReauthRequired):
        await MicrosoftOAuth(s, http.client()).refresh(TokenSet("ALT", "RT", 0))
    with pytest.raises(ReauthRequired):
        await MicrosoftOAuth(s, http.client()).refresh(TokenSet("ALT", None, 0))


def test_oauth_requires_configuration(settings):
    with pytest.raises(OAuthError, match="MS_CLIENT_ID"):
        MicrosoftOAuth(settings)
    with pytest.raises(OAuthError, match="GOOGLE_CLIENT_ID"):
        GoogleOAuth(settings)


def google_settings(monkeypatch):
    monkeypatch.setenv("GOOGLE_CLIENT_ID", "gid.apps.googleusercontent.com")
    monkeypatch.setenv("GOOGLE_CLIENT_SECRET", "gsecret")
    monkeypatch.setenv("BASE_URL", "https://mailguard.example.test")
    get_settings.cache_clear()
    return get_settings()


async def test_google_flow(settings, monkeypatch):
    s = google_settings(monkeypatch)
    url, verifier = GoogleOAuth(s).authorization_url("STATE", login_hint="t@gmail.com")
    for part in ("access_type=offline", "prompt=consent", "code_challenge_method=S256", "state=STATE",
                 "scope=https%3A%2F%2Fmail.google.com%2F",
                 "redirect_uri=https%3A%2F%2Fmailguard.example.test%2Foauth%2Fgoogle%2Fcallback"):
        assert part in url
    http = Http({"https://oauth2.googleapis.com/token": (200, {"access_token": "AT", "expires_in": 3599})})
    with pytest.raises(OAuthError, match="keinen Refresh-Token"):
        await GoogleOAuth(s, http.client()).exchange("CODE", verifier)
    http = Http({"https://oauth2.googleapis.com/token": (400, {"error": "invalid_grant"})})
    with pytest.raises(ReauthRequired, match="7 Tagen"):
        await GoogleOAuth(s, http.client()).refresh(TokenSet("A", "R", 0))


def test_tokenset_refresh_margin():
    assert TokenSet("a", "r", time.time() + 100).needs_refresh()
    assert not TokenSet("a", "r", time.time() + 3600).needs_refresh()
    assert TokenSet.from_credentials({}) is None


# ------------------------------------------------------------------ Verbindungsverwaltung


@pytest.fixture
def users(db):
    s = UserService(db, get_settings())
    admin = s.by_username("admin")
    alice = s.create_user("alice", "alice-passwort", actor=admin)
    bob = s.create_user("bob", "bob-passwort-1", actor=admin)
    db.flush()
    return alice, bob


def make_service(db, server: FakeServer, http=None) -> MailboxService:
    factory = lambda host, port, security: ImapConnection(host, port, security, client_factory=server.client)  # noqa: E731
    return MailboxService(db, get_settings(), MailboxConnector(get_settings(), factory, http=http), http=http)


def generic(**kw):
    data = {"provider": "generic", "email": "user@example.test", "host": "imap.example.test", "port": 993,
            "security": "ssl", "password": "geheim"}
    data.update(kw)
    return data


def test_backoff_seconds():
    assert [backoff_seconds(n) for n in (1, 2, 3, 7, 20)] == [60, 120, 240, 3600, 3600]
    assert backoff_seconds(1, throttled=True) == 900


async def test_connection_test_detects_and_saves_folders(db, users):
    alice, _ = users
    srv = FakeServer(folders={"INBOX": (), "INBOX.Spam": (), "INBOX.Trash": (), "INBOX.Sent": ()},
                     capabilities=("IMAP4REV1", "UIDPLUS"))
    svc = make_service(db, srv)
    mb = svc.create(alice, generic())
    assert mb.status == "new" and mb.spam_folder is None
    rep = await svc.test_connection(alice, mb.id)
    assert rep.ok and "Spam-Ordner: INBOX.Spam" in rep.message
    assert (mb.spam_folder, mb.trash_folder, mb.sent_folder) == ("INBOX.Spam", "INBOX.Trash", "INBOX.Sent")
    assert mb.status == "ok" and rep.capabilities == ["UIDPLUS"]
    assert srv.max_active == 1 and srv.active == 0  # sauber abgemeldet


async def test_connection_test_warnings(db, users):
    alice, _ = users
    srv = FakeServer(folders={"INBOX": ()}, capabilities=("IMAP4REV1",))
    svc = make_service(db, srv)
    mb = svc.create(alice, generic(checked_folders=["INBOX", "Archiv"], use_idle=True))
    rep = await svc.test_connection(alice, mb.id)
    assert rep.ok
    text = " ".join(rep.warnings)
    assert "Kein Spam-Ordner" in text and "„Archiv“ existiert nicht" in text
    assert "weder MOVE noch UIDPLUS" in text and "kein IDLE" in text


async def test_wrong_password_sets_error_and_backoff(db, users):
    alice, _ = users
    events = []
    bus.subscribe(MAILBOX_ERROR, lambda e: events.append(e.data["message"]))
    svc = make_service(db, FakeServer())
    mb = svc.create(alice, generic(password="falsch"))
    rep = await svc.test_connection(alice, mb.id)
    assert not rep.ok and "Anmeldung abgelehnt" in rep.message
    assert mb.status == "error" and "App-Passwort prüfen" in mb.last_error
    assert mb.error_count == 1 and mb.backoff_until > utcnow()
    assert len(events) == 1
    # Normale Verbindungen warten die Pause ab, der Testknopf nicht
    with pytest.raises(MailboxUnavailable):
        async with svc.connector.open(db, mb):
            pass
    svc.update(alice, mb.id, {"password": "geheim"})
    assert mb.status == "new" and mb.backoff_until is None
    assert (await svc.test_connection(alice, mb.id)).ok and mb.status == "ok"


async def test_network_errors_and_throttling(db, users):
    alice, _ = users
    srv = FakeServer()
    svc = make_service(db, srv)
    mb = svc.create(alice, generic())
    srv.fail_with = ConnectionRefusedError()
    for i in range(2):
        await svc.test_connection(alice, mb.id)
    assert mb.status == "new" and mb.error_count == 2  # kurze Aussetzer noch kein Fehlerstatus
    await svc.test_connection(alice, mb.id)
    assert mb.status == "error"
    srv.fail_with = Exception("[THROTTLED] Too many simultaneous connections")
    await svc.test_connection(alice, mb.id)
    assert (mb.backoff_until - utcnow()) >= timedelta(seconds=890)


async def test_only_one_connection_per_mailbox(db, users):
    alice, _ = users
    srv = FakeServer()
    svc = make_service(db, srv)
    mb = svc.create(alice, generic())

    async def use():
        async with svc.connector.open(db, mb) as imap:
            await imap.select("INBOX")
            await asyncio.sleep(0.05)

    await asyncio.gather(*(use() for _ in range(5)))
    assert srv.max_active == 1 and len(srv.logins) == 5


async def test_oauth_token_refresh_before_login(db, users, monkeypatch):
    alice, _ = users
    s = ms_settings(monkeypatch)
    srv = FakeServer(users={})
    srv.tokens["NEU"] = "t.muster@outlook.de"
    http = Http({f"{MS}/token": (200, {"access_token": "NEU", "expires_in": 3600})})
    svc = make_service(db, srv, http=http.client())
    mb = svc.create(alice, {"provider": "outlook", "email": "t.muster@outlook.de"})
    assert mb.auth_type == "oauth2" and mb.host == "outlook.office365.com"
    svc._store_tokens(mb, TokenSet("ALT", "RT", time.time() - 10).to_credentials())
    rep = await svc.test_connection(alice, mb.id)
    assert rep.ok and srv.logins == [("oauth2", "t.muster@outlook.de")]
    creds = svc.connector.credentials(mb)
    assert creds["access_token"] == "NEU" and creds["refresh_token"] == "RT"
    assert "NEU" not in (mb.credentials_enc or "")  # verschlüsselt gespeichert
    assert s.ms_client_id


async def test_expired_refresh_token_marks_reauth(db, users, monkeypatch):
    alice, _ = users
    ms_settings(monkeypatch)
    events = []
    bus.subscribe(MAILBOX_REAUTH, lambda e: events.append(e.data["email"]))
    http = Http({f"{MS}/token": (400, {"error": "invalid_grant"})})
    svc = make_service(db, FakeServer(), http=http.client())
    mb = svc.create(alice, {"provider": "outlook", "email": "t.muster@outlook.de"})
    svc._store_tokens(mb, TokenSet("ALT", "RT", 0).to_credentials())
    rep = await svc.test_connection(alice, mb.id)
    assert not rep.ok and "Neu anmelden" in rep.message
    assert mb.status == "reauth" and events == ["t.muster@outlook.de"]
    with pytest.raises(MailboxUnavailable, match="Neu anmelden"):
        async with svc.connector.open(db, mb):
            pass
    await svc.test_connection(alice, mb.id)
    assert events == ["t.muster@outlook.de"]  # nur einmal benachrichtigt


async def test_device_flow_via_service(db, users, monkeypatch):
    alice, bob = users
    ms_settings(monkeypatch)
    http = Http({
        f"{MS}/devicecode": (200, {"device_code": "DC", "user_code": "WXYZ", "expires_in": 900, "interval": 5,
                                   "verification_uri": "https://microsoft.com/devicelogin"}),
        f"{MS}/token": [(400, {"error": "authorization_pending"}),
                        (200, {"access_token": "AT", "refresh_token": "RT", "expires_in": 3600})],
    })
    svc = make_service(db, FakeServer(), http=http.client())
    mb = svc.create(alice, {"provider": "outlook", "email": "t.muster@outlook.de"})
    dc = await svc.start_device_flow(alice, mb.id)
    assert dc.user_code == "WXYZ"
    with pytest.raises(NotFound):
        await svc.poll_device_flow(bob, mb.id)
    assert (await svc.poll_device_flow(alice, mb.id)).state == "pending"
    assert (await svc.poll_device_flow(alice, mb.id)).state == "success"
    assert svc.connector.credentials(mb)["refresh_token"] == "RT" and mb.status == "new"
    assert (await svc.poll_device_flow(alice, mb.id)).state == "expired"  # Code verbraucht


async def test_google_finish_checks_user(db, users, monkeypatch):
    alice, bob = users
    google_settings(monkeypatch)
    http = Http({"https://oauth2.googleapis.com/token": (200, {"access_token": "AT", "refresh_token": "RT",
                                                                "expires_in": 3599})})
    svc = make_service(db, FakeServer(), http=http.client())
    mb = svc.create(alice, {"provider": "gmail", "email": "t.muster@gmail.com", "auth_type": "oauth2"})
    url = svc.start_google_auth(alice, mb.id)
    state = url.split("state=")[1].split("&")[0]
    with pytest.raises(ValidationError):
        await svc.finish_google_auth(bob, "CODE", state)  # fremder Benutzer: Zustand verbraucht
    url = svc.start_google_auth(alice, mb.id)
    state = url.split("state=")[1].split("&")[0]
    await svc.finish_google_auth(alice, "CODE", state)
    assert svc.connector.credentials(mb)["refresh_token"] == "RT"
    assert pending.get(f"g:{state}") is None


# ------------------------------------------------------------------ Postfach-Service: Anlegen


def test_provider_defaults_and_validation(db, users, monkeypatch):
    alice, bob = users
    svc = make_service(db, FakeServer())
    g = svc.create(alice, {"provider": "gmail", "email": "T.Muster@gmail.com", "password": "abcd efgh ijkl mnop"})
    assert (g.host, g.port, g.security, g.auth_type, g.username) == ("imap.gmail.com", 993, "ssl", "app_password",
                                                                     "t.muster@gmail.com")
    assert svc.connector.credentials(g) == {"password": "abcdefghijklmnop"}
    assert "abcd" not in g.credentials_enc
    assert g.learn_sent and g.control_folders and g.checked_folders == ["INBOX"]

    i = svc.create(alice, {"provider": "icloud", "email": "t.muster@icloud.com", "password": "aaaa-bbbb-cccc-dddd"})
    assert (i.host, i.username, i.auth_type) == ("imap.mail.me.com", "t.muster@icloud.com", "app_password")

    with pytest.raises(ValidationError, match="MS_CLIENT_ID"):
        svc.create(alice, {"provider": "outlook", "email": "t@outlook.de"})
    with pytest.raises(ValidationError, match="Anmeldeart"):
        svc.create(alice, {"provider": "outlook", "email": "t@outlook.de", "auth_type": "password", "password": "x"})
    with pytest.raises(ValidationError, match="GOOGLE_CLIENT_ID"):
        svc.create(alice, {"provider": "gmail", "email": "x@gmail.com", "auth_type": "oauth2"})
    with pytest.raises(ValidationError, match="App-Passwort"):
        svc.create(alice, {"provider": "icloud", "email": "x@icloud.com"})
    with pytest.raises(ValidationError, match="schon"):
        svc.create(alice, {"provider": "gmail", "email": "t.muster@gmail.com", "password": "x"})
    svc.create(bob, {"provider": "gmail", "email": "t.muster@gmail.com", "password": "x"})  # anderer Benutzer ok
    for bad in (dict(email="kaputt"), dict(host="bad host!"), dict(port=70000), dict(security="tls13"),
                dict(provider="aol")):
        with pytest.raises(ValidationError):
            svc.create(alice, generic(**bad))


def test_retention_only_shorter(db, users):
    alice, _ = users
    svc = make_service(db, FakeServer())
    mb = svc.create(alice, generic(retention_days=14))
    assert mb.retention_days == 14 and svc.effective_retention(mb) == 14
    with pytest.raises(ValidationError, match="Systemwert von 30"):
        svc.update(alice, mb.id, {"retention_days": 31})
    svc.update(alice, mb.id, {"retention_days": 30})
    assert mb.retention_days is None and svc.effective_retention(mb) == 30
    with pytest.raises(ValidationError):
        svc.update(alice, mb.id, {"retention_days": 0})


def test_mailboxes_are_private(db, users):
    alice, bob = users
    svc = make_service(db, FakeServer())
    mb = svc.create(alice, generic())
    assert svc.list(bob) == []
    for call in (lambda: svc.get(bob, mb.id), lambda: svc.update(bob, mb.id, {"dry_run": True}),
                 lambda: svc.delete(bob, mb.id), lambda: svc.get(bob, "1 or 1=1")):
        with pytest.raises(NotFound):
            call()


async def test_test_unsaved(db, users):
    alice, _ = users
    srv = FakeServer()
    svc = make_service(db, srv)
    rep = await svc.test_unsaved(alice, generic())
    assert rep.ok and rep.changes["spam_folder"] == "Spam"
    assert db.scalars(select(Mailbox)).all() == []
    rep = await svc.test_unsaved(alice, generic(password="falsch"))
    assert not rep.ok and "Anmeldung abgelehnt" in rep.message


def test_credentials_never_plaintext_in_db(db, users):
    alice, _ = users
    svc = make_service(db, FakeServer())
    svc.create(alice, generic(password="SuperGeheim123"))
    db.flush()
    raw = db.connection().exec_driver_sql("SELECT credentials_enc FROM mailboxes").scalar()
    assert "SuperGeheim123" not in raw and json.dumps("SuperGeheim123") not in raw


async def test_async_imap_keeps_lock_until_cancelled_thread_finishes():
    """Ein abgebrochener Aufruf (wait_for-Timeout) darf die Verbindung nicht für den nächsten Befehl freigeben,
    solange sein Thread noch läuft – sonst laufen zwei IMAP-Befehle gleichzeitig (SELECT => unexpected response)."""
    events: list[str] = []

    class SlowConn:
        def fetch_text(self, uid):
            events.append("fetch start")
            time.sleep(0.3)
            events.append("fetch end")
            return b"body"

        def select(self, folder):
            events.append("select")
            return folder

    imap = AsyncImap(SlowConn())  # type: ignore[arg-type]
    with pytest.raises(asyncio.TimeoutError):
        await asyncio.wait_for(imap.fetch_text(1), timeout=0.05)
    assert await imap.select("INBOX") == "INBOX"
    assert events == ["fetch start", "fetch end", "select"]
