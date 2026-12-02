"""Web-Oberfläche: Seiten, Aktionen, CSRF, Admin-Rechte und Mandantentrennung über URLs."""
from __future__ import annotations

import re
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.config import get_settings
from app.db.base import utcnow
from app.db.models import (
    Brand,
    Dnsbl,
    LogEntry,
    Mailbox,
    MovedMail,
    Rule,
    Subscription,
    Suggestion,
    User,
)
from app.services.mailboxes import MailboxService
from app.services.rules import RuleService
from app.services.suggestions import SuggestionService
from app.services.users import UserService
from tests.conftest import ADMIN_PW, fixture_headers, login


class FakeRunner:
    def __init__(self):
        self.calls = []

    def retro_rule_now(self, user, rule_id, mailbox_ids, days=30):
        self.calls.append(("retro_rule", user.id, rule_id, mailbox_ids))
        return [rule_id]

    def run_now(self, user, mailbox_id=None):
        from app.db.base import session_factory
        from app.db.scoping import get_owned

        db = session_factory()()
        try:
            if mailbox_id is not None:
                get_owned(db, Mailbox, mailbox_id, user)
                ids = [mailbox_id]
            else:
                ids = list(db.scalars(select(Mailbox.id).where(Mailbox.owner_id == user.id)))
        finally:
            db.close()
        self.calls.append(("run", ids))
        return ids

    def retro_now(self, user, mailbox_id, days=30):
        self.calls.append(("retro", mailbox_id, days))
        return self.run_now(user, mailbox_id)

    async def execute(self, mailbox_id, task, ignore_backoff=False):
        return None

    async def undo(self, owner_id, action_id, *, whitelist=False, via="Protokoll"):
        from app.services.undo import UndoResult

        self.calls.append(("undo", owner_id, action_id, whitelist, via))
        return UndoResult(True, "Zurück in INBOX.", "INBOX")

    async def shutdown(self):
        pass


@pytest.fixture
def web(db, settings):
    from app.main import create_app

    app = create_app(settings, run_startup=False)
    with TestClient(app) as c:
        app.state.runner = FakeRunner()
        yield c, app


@pytest.fixture
def data(db):
    """Alice (mit Daten) und Bob (Angreifer) – Bob darf nichts von Alice sehen oder ändern."""
    s = UserService(db, get_settings())
    admin = s.by_username("admin")
    alice = s.create_user("alice", "alice-passwort", actor=admin)
    bob = s.create_user("bob", "bob-passwort-1", actor=admin)
    mb = MailboxService(db, get_settings()).create(alice, {
        "provider": "generic", "email": "alice@example.test", "host": "imap.example.test", "password": "geheim",
        "spam_folder": "Spam"})
    rule = RuleService(db).add_rule(alice, "black", "domain", "alice-spam.test")
    sugg = SuggestionService(db).add(alice.id, "black", "x@werbung.test", "user_spam", detail="1× verschoben")
    sub = Subscription(owner_id=alice.id, name="Alices Liste", url="https://x.test/a.txt", kind="black",
                       rule_type="domain", status="ok")
    dnsbl = Dnsbl(owner_id=alice.id, name="Alices DNSBL", type="ip", zone="bl.alice.test",
                  return_codes=[{"match": "127.0.0.2", "meaning": ""}], error_codes=[])
    db.add_all([sub, dnsbl])
    db.add(LogEntry(owner_id=alice.id, mailbox_id=mb.id, action="move_spam", source="Persönlich",
                    sender="geheim@alice-spam.test", subject="Alices Geheimnis", rule_label="Domain alice-spam.test"))
    db.add(MovedMail(owner_id=alice.id, mailbox_id=mb.id, message_id="<m1@x>", moved_at=utcnow() - timedelta(days=1)))
    db.commit()
    return {"alice": alice, "bob": bob, "mb": mb, "rule": rule, "sugg": sugg, "sub": sub, "dnsbl": dnsbl}


def token(c: TestClient, path: str = "/") -> str:
    html = c.get(path).text
    m = re.search(r'name="csrf-token" content="([^"]+)"', html)
    assert m, "kein CSRF-Token"
    return m.group(1)


def as_user(c, name, pw):
    c.cookies.clear()
    assert login(c, name, pw).status_code == 303
    return token(c)


# ------------------------------------------------------------------ Seiten


PAGES = ["/", "/mailboxes", "/lists", "/lists?tab=white", "/lists?tab=heuristics", "/tester", "/tester?mode=mailbox",
         "/subscriptions", "/suggestions", "/log", "/profile"]


@pytest.mark.parametrize("path", PAGES)
def test_pages_render_for_user(web, data, path):
    c, _ = web
    as_user(c, "alice", "alice-passwort")
    r = c.get(path)
    assert r.status_code == 200, r.text[:500]
    assert "<main" in r.text and "Administration" not in r.text


def test_dashboard_content(web, data):
    c, _ = web
    as_user(c, "alice", "alice-passwort")
    html = c.get("/").text
    for text in ("Heute in Spam verschoben", "alice@example.test", "x@werbung.test", "geheim@alice-spam.test",
                 "Jetzt ausführen", "Dry-Run"):
        assert text in html
    assert 'class="nav-badge"' in html  # Zähler offener Vorschläge


def test_log_undo_button(web, data, db):
    from app.db.models import MailAction

    c, app = web
    alice, mb = data["alice"], data["mb"]
    act = MailAction(owner_id=alice.id, mailbox_id=mb.id, action="move_spam", message_id="<u1@x>",
                     src_folder="INBOX", dst_folder="Spam", sender="u1@spam.test")
    old = MailAction(owner_id=alice.id, mailbox_id=mb.id, action="move_spam", message_id="<u2@x>",
                     src_folder="INBOX", dst_folder="Spam", sender="u2@spam.test",
                     created_at=utcnow() - timedelta(days=8))
    db.add_all([act, old])
    db.flush()
    db.add_all([LogEntry(owner_id=alice.id, mailbox_id=mb.id, action="move_spam", sender="u1@spam.test",
                         action_id=act.id),
                LogEntry(owner_id=alice.id, mailbox_id=mb.id, action="move_spam", sender="u2@spam.test",
                         action_id=old.id)])
    db.commit()
    t = as_user(c, "alice", "alice-passwort")
    html = c.get("/log").text
    assert f"/log/actions/{act.id}/undo" in html and f"/log/actions/{old.id}/undo" not in html
    assert f"/log/actions/{act.id}/undo" in c.get("/").text  # auch auf dem Dashboard
    r = c.post(f"/log/actions/{act.id}/undo", data={"csrf_token": t}, follow_redirects=False)
    assert r.status_code == 303 and ("undo", alice.id, act.id, False, "Protokoll") in app.state.runner.calls
    # Bob sieht Alices Aktion nicht und bekommt für sie keinen Button
    as_user(c, "bob", "bob-passwort-1")
    assert f"/log/actions/{act.id}/undo" not in c.get("/log").text


def test_favicon_without_login(web):
    c, _ = web
    c.cookies.clear()
    r = c.get("/favicon.ico")
    assert r.status_code == 200 and r.headers["content-type"] == "image/x-icon" and r.content[:4] == b"\x00\x00\x01\x00"
    assert c.get("/static/apple-touch-icon.png").status_code == 200
    html = c.get("/login").text
    assert 'href="/favicon.ico"' in html and 'rel="apple-touch-icon"' in html


def test_dashboard_mailbox_counts_add_up(db, data):
    """Die Spalte "Heute" je Postfach ergibt in Summe die Kachel – Dry-Run-Treffer zählen nicht mit."""
    from app.services import stats

    alice, mb = data["alice"], data["mb"]
    for _ in range(2):
        db.add(LogEntry(owner_id=alice.id, mailbox_id=mb.id, action="move_spam", source="DNSBL", subject=None))
    for src in ("Heuristik", "DNSBL", "Heuristik"):
        db.add(LogEntry(owner_id=alice.id, mailbox_id=mb.id, action="dry_run", source=src, dry_run=True))
    db.add(LogEntry(owner_id=alice.id, mailbox_id=mb.id, action="dry_run", source="System", dry_run=True,
                    subject="Täglicher Aufräumlauf"))
    db.commit()
    d = stats.dashboard(db, get_settings(), alice)
    (row,) = d.mailboxes
    assert d.today == row.hits_today == 3  # 1 aus den Testdaten + 2 (auch ohne Betreff)
    assert row.dry_today == 3


@pytest.mark.parametrize("path", ["/admin/users", "/admin/lists", "/admin/system"])
def test_admin_pages(web, data, path):
    c, _ = web
    as_user(c, "admin", ADMIN_PW)
    r = c.get(path)
    assert r.status_code == 200 and "Administration" in r.text
    as_user(c, "alice", "alice-passwort")
    assert c.get(path).status_code == 403


def test_admin_users_show_no_mail_details(web, data):
    c, _ = web
    as_user(c, "admin", ADMIN_PW)
    html = c.get("/admin/users").text
    assert "alice" in html and "geheim@alice-spam.test" not in html and "Alices Geheimnis" not in html
    assert "alice@example.test" not in html


def test_admin_system_hides_secrets(web, data):
    c, _ = web
    as_user(c, "admin", ADMIN_PW)
    html = c.get("/admin/system").text
    assert "test-secret-key" not in html and ADMIN_PW not in html and "gesetzt" in html


# ------------------------------------------------------------------ CSRF


def test_post_without_csrf_is_rejected(web, data):
    c, _ = web
    as_user(c, "alice", "alice-passwort")
    r = c.post("/lists/rules", data={"kind": "black", "value": "x.test"}, follow_redirects=False)
    assert r.status_code == 403
    r = c.post("/lists/rules", data={"kind": "black", "value": "x.test", "csrf_token": "falsch"}, follow_redirects=False)
    assert r.status_code == 403


FORM_PAGES = PAGES + ["/admin/users", "/admin/lists"]


@pytest.mark.parametrize("path", FORM_PAGES)
def test_every_post_form_carries_the_csrf_token(web, data, path):
    """Regression: Makros ohne 'with context' renderten ein leeres csrf_token – normale Formulare scheiterten."""
    c, _ = web
    as_user(c, "admin" if path.startswith("/admin") else "alice", ADMIN_PW if path.startswith("/admin") else "alice-passwort")
    html = c.get(path).text
    meta = re.search(r'name="csrf-token" content="([^"]+)"', html).group(1)
    forms = re.findall(r"<form[^>]*method=\"post\"[^>]*>(.*?)</form>", html, re.S)
    assert forms, f"keine Formulare auf {path}"
    for body in forms:
        tokens = re.findall(r'name="csrf_token" value="([^"]*)"', body)
        assert tokens == [meta], f"{path}: Formular ohne gültiges Token: {body[:120]}"


def test_mailbox_form_submits_like_a_browser(web, data, db, monkeypatch):
    """Formular wie ein Browser absenden – Token aus dem Formular, nicht aus dem Meta-Tag."""
    c, _ = web
    as_user(c, "alice", "alice-passwort")
    html = c.get("/mailboxes").text
    form = re.search(r'<form method="post" action="/mailboxes">(.*?)</form>', html, re.S).group(1)
    token = re.search(r'name="csrf_token" value="([^"]*)"', form).group(1)

    async def fake_test(self, actor, mailbox_id):
        from app.services.mailboxes import ConnectionReport

        return ConnectionReport(True, "Verbindung erfolgreich.")

    monkeypatch.setattr(MailboxService, "test_connection", fake_test)
    r = c.post("/mailboxes", data={"csrf_token": token, "provider": "icloud", "email": "b@icloud.com",
                                   "password": "aaaa-bbbb-cccc-dddd", "action": "save"})
    assert r.status_code == 200 and "Postfach b@icloud.com angelegt" in r.text


def test_htmx_header_csrf(web, data, db):
    c, _ = web
    t = as_user(c, "alice", "alice-passwort")
    rid = data["rule"].id
    r = c.post(f"/lists/rules/{rid}/toggle", data={"enabled": "0"}, headers={"HX-Request": "true", "X-CSRF-Token": t})
    assert r.status_code == 200 and 'aria-checked="false"' in r.text
    db.expire_all()
    assert db.get(Rule, rid).enabled is False


def test_htmx_redirect_navigates_instead_of_swapping(web, data, db):
    """Regression: Antwortet eine htmx-Aktion mit Weiterleitung (z. B. globaler Schalter im Admin), setzte htmx
    die ganze Seite in den Schalter ein – die Seite wirkte, als aktualisiere sie nicht."""
    c, _ = web
    t = as_user(c, "admin", ADMIN_PW)
    admin = UserService(db, get_settings()).by_username("admin")
    rule = RuleService(db).add_rule(admin, "black", "domain", "global-spam.test", global_=True)
    assert rule.owner_id is None
    db.commit()
    r = c.post(f"/admin/lists/rules/{rule.id}/toggle", data={"enabled": "0"},
               headers={"HX-Request": "true", "X-CSRF-Token": t}, follow_redirects=False)
    assert r.status_code == 200 and r.headers["HX-Redirect"] == "/admin/lists"
    assert "location" not in r.headers
    # ohne htmx bleibt es eine normale Weiterleitung
    r = c.post(f"/admin/lists/rules/{rule.id}/toggle", data={"enabled": "1", "csrf_token": t}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/admin/lists"


def test_pages_are_not_cached_and_htmx_errors_are_shown(web, data):
    c, _ = web
    as_user(c, "alice", "alice-passwort")
    r = c.get("/lists")
    assert r.headers["cache-control"] == "no-store"
    assert "htmx:responseError" in r.text  # fehlgeschlagene htmx-Aktionen bekommen einen sichtbaren Hinweis
    assert "no-store" not in c.get("/static/mailguard.css").headers.get("cache-control", "")


def test_globally_disabled_heuristic_shows_how_to_enable(web, data):
    """DKIM ist standardmäßig global aus. Bisher stand nur „vom Admin aus“ da – auch für den Admin selbst."""
    c, _ = web
    as_user(c, "admin", ADMIN_PW)
    html = c.get("/lists?tab=heuristics").text
    assert "vom Admin aus" in html and 'href="/admin/lists#heuristic-dkim"' in html
    assert 'id="heuristic-dkim"' in c.get("/admin/lists").text
    as_user(c, "alice", "alice-passwort")
    html = c.get("/lists?tab=heuristics").text
    assert "nur ein Administrator kann sie einschalten" in html and "/admin/lists" not in html


def test_add_black_rule_can_check_existing_mails(web, data, db):
    c, app = web
    t = as_user(c, "alice", "alice-passwort")
    assert 'name="retro" value="1" checked' in c.get("/lists?tab=black").text
    assert 'name="retro"' not in c.get("/lists?tab=white").text
    r = c.post("/lists/rules", data={"csrf_token": t, "kind": "black", "type": "domain", "value": "neu-shop.test",
                                     "retro": "1"})
    assert r.status_code == 200 and "im Hintergrund geprüft" in r.text
    rule = db.scalar(select(Rule).where(Rule.value == "neu-shop.test"))
    assert app.state.runner.calls[-1] == ("retro_rule", data["alice"].id, rule.id, None)
    n = len(app.state.runner.calls)
    c.post("/lists/rules", data={"csrf_token": t, "kind": "black", "type": "domain", "value": "ohne-retro.test"})
    c.post("/lists/rules", data={"csrf_token": t, "kind": "white", "type": "domain", "value": "gut.test", "retro": "1"})
    assert len(app.state.runner.calls) == n


# ------------------------------------------------------------------ Mandantentrennung über URLs


def foreign_requests(d):
    mb, rule, sugg, sub, dnsbl = d["mb"].id, d["rule"].id, d["sugg"].id, d["sub"].id, d["dnsbl"].id
    return [
        ("GET", f"/mailboxes/{mb}/edit", {}),
        ("POST", f"/mailboxes/{mb}/edit", {"dry_run": "1"}),
        ("POST", f"/mailboxes/{mb}/test", {}),
        ("POST", f"/mailboxes/{mb}/retro", {"days": "30"}),
        ("POST", f"/mailboxes/{mb}/delete", {}),
        ("GET", f"/mailboxes/{mb}/login", {}),
        ("POST", f"/mailboxes/{mb}/login", {}),
        ("POST", f"/mailboxes/{mb}/login/poll", {}),
        ("POST", "/run", {"mailbox_id": str(mb)}),
        ("GET", f"/lists/rules/{rule}/edit", {}),
        ("POST", f"/lists/rules/{rule}/edit", {"value": "evil.test", "type": "domain"}),
        ("POST", f"/lists/rules/{rule}/toggle", {"enabled": "0"}),
        ("POST", f"/lists/rules/{rule}/delete", {}),
        ("POST", "/lists/override", {"target_type": "rule", "target_key": str(rule), "disabled": "1"}),
        ("POST", f"/suggestions/{sugg}/accept", {}),
        ("POST", f"/suggestions/{sugg}/dismiss", {}),
        ("POST", f"/subscriptions/{sub}/refresh", {}),
        ("POST", f"/subscriptions/{sub}/toggle", {"enabled": "0"}),
        ("POST", f"/subscriptions/{sub}/delete", {}),
        ("POST", f"/subscriptions/dnsbl/{dnsbl}/toggle", {"enabled": "1"}),
        ("POST", f"/subscriptions/dnsbl/{dnsbl}/test", {}),
        ("GET", f"/subscriptions/dnsbl/{dnsbl}/codes", {}),
        ("POST", f"/subscriptions/dnsbl/{dnsbl}/codes", {"return_codes": "127.0.0.2"}),
        ("POST", f"/subscriptions/dnsbl/{dnsbl}/delete", {}),
        ("GET", f"/tester/mails?mailbox_id={mb}", {}),
        ("POST", "/tester/mail", {"mailbox_id": str(mb), "uid": "1"}),
        ("POST", "/tester", {"headers": "From: a@b.test", "choice": f"mb:{mb}"}),
    ]


def test_foreign_ids_in_urls_are_not_found(web, data, db):
    c, _ = web
    t = as_user(c, "bob", "bob-passwort-1")
    for method, path, form in foreign_requests(data):
        if method == "GET":
            r = c.get(path, follow_redirects=False)
        else:
            r = c.post(path, data={**form, "csrf_token": t}, follow_redirects=False)
        assert r.status_code == 404, f"{method} {path} -> {r.status_code}"
    # Nichts von Alice wurde verändert
    db.expire_all()
    assert db.get(Mailbox, data["mb"].id) is not None and not db.get(Mailbox, data["mb"].id).dry_run
    assert db.get(Rule, data["rule"].id).enabled and db.get(Rule, data["rule"].id).value == "alice-spam.test"
    assert db.get(Suggestion, data["sugg"].id).status == "open"
    assert db.get(Subscription, data["sub"].id).enabled
    assert db.get(Dnsbl, data["dnsbl"].id) is not None


def test_manipulated_ids_are_not_found(web, data):
    c, _ = web
    t = as_user(c, "bob", "bob-passwort-1")
    for path in ("/mailboxes/99999/edit", "/lists/rules/99999/edit"):
        assert c.get(path).status_code == 404
    r = c.post("/run", data={"mailbox_id": "1 OR 1=1", "csrf_token": t}, follow_redirects=False)
    assert r.status_code in (404, 422)
    assert c.get("/mailboxes/abc/edit").status_code in (404, 422)


def test_foreign_data_never_listed(web, data):
    c, _ = web
    as_user(c, "bob", "bob-passwort-1")
    for path in ("/", "/mailboxes", "/lists", "/subscriptions", "/suggestions", "/log", "/log?mailbox=%d" % data["mb"].id):
        html = c.get(path).text
        for secret in ("alice@example.test", "alice-spam.test", "Alices Geheimnis", "x@werbung.test",
                       "Alices Liste", "Alices DNSBL"):
            assert secret not in html, f"{secret} auf {path}"


# ------------------------------------------------------------------ Aktionen


def test_add_rule_and_flash(web, data, db):
    c, _ = web
    t = as_user(c, "alice", "alice-passwort")
    r = c.post("/lists/rules", data={"kind": "black", "type": "wildcard", "value": "*@*.shop", "comment": "Shop-Spam",
                                     "csrf_token": t})
    assert r.status_code == 200 and "zur Blacklist hinzugefügt" in r.text and "*@*.shop" in r.text
    r = c.post("/lists/rules", data={"kind": "black", "type": "domain", "value": "kaputt wert", "csrf_token": t})
    assert r.status_code == 400 and "Keine gültige Domain" in r.text


def test_quick_whitelist_from_log(web, data, db):
    c, _ = web
    t = as_user(c, "alice", "alice-passwort")
    r = c.post("/lists/quick-white", data={"value": "geheim@alice-spam.test", "csrf_token": t},
               headers={"referer": "http://testserver/log"})
    assert "steht jetzt auf der Whitelist" in r.text
    db.expire_all()
    assert db.scalar(select(Rule).where(Rule.kind == "white", Rule.value == "geheim@alice-spam.test")) is not None


def test_import_and_export(web, data):
    c, _ = web
    t = as_user(c, "alice", "alice-passwort")
    r = c.post("/lists/import", data={"kind": "black", "csrf_token": t},
               files={"file": ("liste.txt", b"# Kommentar\nimport1.test\nimport2.test\nkaputt wert\n", "text/plain")})
    assert "2 Einträge übernommen" in r.text and "1 ungültig" in r.text
    r = c.get("/lists/export?fmt=csv")
    assert r.status_code == 200 and "import1.test" in r.text and "attachment" in r.headers["content-disposition"]


def test_suggestion_accept_via_web(web, data, db):
    c, _ = web
    t = as_user(c, "alice", "alice-passwort")
    r = c.post(f"/suggestions/{data['sugg'].id}/accept", data={"csrf_token": t})
    assert "auf die Blacklist übernommen" in r.text
    db.expire_all()
    assert db.get(Suggestion, data["sugg"].id).status == "accepted"


def test_tester_shows_steps(web, data):
    c, _ = web
    t = as_user(c, "alice", "alice-passwort")
    raw = fixture_headers("gmail_phish_injected.eml").decode()
    r = c.post("/tester", data={"headers": raw, "choice": "profile:gmail", "csrf_token": t})
    assert r.status_code == 200
    for text in ("Ergebnis: in den Spam verschieben", "Prüfreihenfolge", "Heuristik: DMARC / SPF",
                 "Gefälschter Anzeigename", "203.0.113.45", "aus Received von mx.google.com",
                 "spf=fail · dkim=none · dmarc=fail", "Domain auf Blacklist"):
        assert text in r.text, text
    r = c.post("/tester", data={"headers": raw, "choice": "profile:gmail", "csrf_token": t},
               headers={"HX-Request": "true"})
    assert r.status_code == 200 and "<html" not in r.text and "Prüfreihenfolge" in r.text
    r = c.post("/tester", data={"headers": "kein header", "csrf_token": t})
    assert "nicht nach Mail-Headern" in r.text


def test_mailbox_create_generic_and_provider_fields(web, data, db, monkeypatch):
    c, app = web
    t = as_user(c, "alice", "alice-passwort")
    assert "App-Passwort" in c.get("/mailboxes/form-fields?provider=gmail").text
    assert "Server" in c.get("/mailboxes/form-fields?provider=generic").text
    assert "MS_CLIENT_ID" in c.get("/mailboxes/form-fields?provider=outlook").text

    async def fake_test(self, actor, mailbox_id):
        from app.services.mailboxes import ConnectionReport

        return ConnectionReport(True, "Verbindung erfolgreich. Spam-Ordner: Junk.")

    monkeypatch.setattr(MailboxService, "test_connection", fake_test)
    r = c.post("/mailboxes", data={"provider": "icloud", "email": "t@icloud.com", "password": "aaaa-bbbb-cccc-dddd",
                                   "learn_sent": "1", "dry_run": "1", "retention_days": "14", "action": "save",
                                   "csrf_token": t})
    assert "Postfach t@icloud.com angelegt" in r.text
    db.expire_all()
    mb = db.scalar(select(Mailbox).where(Mailbox.email == "t@icloud.com"))
    assert mb.retention_days == 14 and mb.dry_run and mb.learn_sent and not mb.control_folders
    r = c.post("/mailboxes", data={"provider": "icloud", "email": "x@icloud.com", "retention_days": "99",
                                   "password": "x", "action": "save", "csrf_token": t})
    assert r.status_code == 400 and "Systemwert" in r.text


def test_run_now_and_dry_run_toggle(web, data, db):
    c, app = web
    t = as_user(c, "alice", "alice-passwort")
    r = c.post("/run", data={"csrf_token": t})
    assert "Prüfung gestartet" in r.text and app.state.runner.calls[-1] == ("run", [data["mb"].id])
    c.post("/dry-run", data={"enabled": "1", "csrf_token": t})
    db.expire_all()
    assert db.get(Mailbox, data["mb"].id).dry_run is True


def test_profile_password_and_notifications(web, data, db, monkeypatch):
    c, _ = web
    t = as_user(c, "alice", "alice-passwort")
    r = c.post("/profile/password", data={"current": "falsch", "new": "neues-passwort-1", "repeat": "neues-passwort-1",
                                          "csrf_token": t})
    assert r.status_code == 400 and "stimmt nicht" in r.text
    r = c.post("/profile/password", data={"current": "alice-passwort", "new": "neues-passwort-1",
                                          "repeat": "neues-passwort-1", "csrf_token": t})
    assert "Passwort geändert" in r.text
    r = c.post("/profile/notifications", data={"apprise_url": "kaputt://", "action": "save", "csrf_token": t})
    assert r.status_code == 400
    r = c.post("/profile/notifications", data={"apprise_url": "ntfys://ntfy.sh/mailguard-test", "action": "save",
                                               "events": ["mailbox_reauth"], "csrf_token": t})
    assert "gespeichert" in r.text
    db.expire_all()
    u = db.get(User, data["alice"].id)
    assert u.apprise_url_enc and "ntfy.sh" not in u.apprise_url_enc and u.notify_events == ["mailbox_reauth"]


def test_admin_create_user_and_brand(web, data, db):
    c, _ = web
    t = as_user(c, "admin", ADMIN_PW)
    r = c.post("/admin/users", data={"username": "carol", "password": "carol-passwort", "role": "user",
                                     "csrf_token": t})
    assert "Benutzer carol angelegt" in r.text
    r = c.post("/admin/brands", data={"name": "Commerzbank", "domains": "commerzbank.de, comdirect.de",
                                      "csrf_token": t})
    assert "Marke Commerzbank angelegt" in r.text
    db.expire_all()
    assert db.scalar(select(Brand).where(Brand.name == "Commerzbank")).domains == ["commerzbank.de", "comdirect.de"]
    r = c.post("/admin/heuristics/dkim", data={"enabled": "1", "opt_missing": "1", "csrf_token": t})
    assert "Heuristik gespeichert" in r.text


def test_error_pages_are_html(web, data):
    c, _ = web
    as_user(c, "alice", "alice-passwort")
    r = c.get("/mailboxes/99999/edit")
    assert r.status_code == 404 and "<html" in r.text and "Nicht gefunden" in r.text
    r = c.get("/admin/users")
    assert r.status_code == 403 and "Keine Berechtigung" in r.text


def test_accessibility_basics(web, data):
    c, _ = web
    as_user(c, "alice", "alice-passwort")
    for path in ("/mailboxes", "/lists", "/tester", "/profile", "/subscriptions"):
        html = c.get(path).text
        ids = set(re.findall(r'<label for="([^"]+)"', html))
        inputs = re.findall(r'<(?:input|select|textarea)[^>]*\sid="([^"]+)"', html)
        missing = [i for i in inputs if i not in ids and not i.startswith(("t-mb",))]
        assert not missing, f"{path}: Felder ohne Label: {missing}"
        assert 'lang="de"' in html and 'class="skip"' in html


def test_mobile_navigation_and_table_labels(web, data):
    """Handy: Menü-Knopf statt aufgeklappter Navigation, Tabellen werden per Skript beschriftet (Karten)."""
    c, _ = web
    as_user(c, "alice", "alice-passwort")
    html = c.get("/log").text
    assert 'class="nav-toggle"' in html and 'aria-controls="nav-links"' in html and 'id="nav-links"' in html
    assert "mgLabelTables" in html
    css = c.get("/static/mailguard.css").text
    assert "@media (max-width: 700px)" in css and "content: attr(data-label)" in css
    # Handy-Regeln stehen am Ende, damit sie die allgemeinen überschreiben
    assert css.rindex("@media (max-width: 700px)") > css.index(".popover[open] > .popover-body { position: absolute")


def test_home_screen_icon_and_manifest_without_login(web):
    """Homebildschirm: iOS holt das Symbol ohne Cookies (auch im Wurzelverzeichnis), Android liest das Manifest."""
    import struct

    def png_info(raw: bytes) -> tuple[int, int, int]:
        """(Breite, Höhe, Farbtyp) aus dem IHDR-Block; Farbtyp 2 = RGB ohne Alphakanal."""
        assert raw[:8] == b"\x89PNG\r\n\x1a\n" and raw[12:16] == b"IHDR"
        w, h, _depth, ctype = struct.unpack(">IIBB", raw[16:26])
        return w, h, ctype

    c, _ = web
    c.cookies.clear()
    for path in ("/apple-touch-icon.png", "/apple-touch-icon-precomposed.png"):
        r = c.get(path)
        assert r.status_code == 200 and r.headers["content-type"] == "image/png"
        assert png_info(r.content)[:2] == (180, 180)
    m = c.get("/manifest.webmanifest")
    assert m.status_code == 200 and m.headers["content-type"].startswith("application/manifest+json")
    data = m.json()
    assert data["display"] == "standalone" and data["start_url"] == "/"
    for icon in data["icons"]:
        r = c.get(icon["src"])
        assert r.status_code == 200, icon["src"]
        w, h, ctype = png_info(r.content)
        assert f"{w}x{h}" == icon["sizes"]
        assert ctype == 2  # RGB, deckend – iOS füllt durchsichtige Ecken sonst schwarz
    html = c.get("/login").text
    assert 'rel="manifest"' in html and 'rel="apple-touch-icon"' in html and "apple-mobile-web-app-title" in html


def test_pull_to_refresh_only_in_home_screen_app(web, data):
    c, _ = web
    as_user(c, "alice", "alice-passwort")
    html = c.get("/").text
    assert 'class="ptr"' in html and "display-mode: standalone" in html and "navigator.standalone" in html
