"""Listen: Parser, Regel-Service, Import/Export, Abos mit Schrumpfschutz."""
from __future__ import annotations

import json

import httpx
import pytest
from sqlalchemy import func, select

from app.config import get_settings
from app.db.models import Mailbox, Rule, Subscription, SubscriptionEntry
from app.events.bus import LIST_UPDATED, SUBSCRIPTION_ERROR, bus
from app.lists.fetch import FetchError, fetch_list
from app.lists.parsers import ParseError, parse
from app.lists.validation import guess_type
from app.rules.engine import RuleEngine
from app.rules.loader import context_for, install_cache_hooks, ruleset_cache
from app.rules.message import parse_headers
from app.services.errors import Forbidden, NotFound, ValidationError
from app.services.listio import export_lists, import_file
from app.services.rules import RuleFilter, RuleService
from app.services.subscriptions import SubscriptionService
from app.services.users import UserService

# ------------------------------------------------------------------ Parser


def test_parse_txt_comments_hosts_and_inline():
    text = "# Kopf\n\nspam.test\n0.0.0.0 ads.test   \n  junk.test # Kommentar\n; ini-Kommentar\nzwei werte hier\n"
    r = parse(text, "txt")
    assert [e.value for e in r.entries] == ["spam.test", "ads.test", "junk.test"]
    assert r.entries[2].comment == "Kommentar"
    assert r.skipped == 1 and "Zeile 7" in r.errors[0]


def test_parse_csv_variants():
    r = parse("domain;kommentar\nspam.test;böse\nads.test;\n", "csv")
    assert [(e.value, e.comment) for e in r.entries] == [("spam.test", "böse"), ("ads.test", None)]
    r = parse("spam.test\nads.test\n", "csv")  # ohne Kopfzeile
    assert [e.value for e in r.entries] == ["spam.test", "ads.test"]
    r = parse("kind,type,value\nwhite,address,oma@x.test\nblack,domain,spam.test\n", "csv")
    assert [(e.kind, e.type, e.value) for e in r.entries] == [("white", "address", "oma@x.test"), ("black", "domain", "spam.test")]
    with pytest.raises(ParseError):
        parse("type,comment\naddress,x\n", "csv")


def test_parse_json_variants():
    assert [e.value for e in parse('["a.test", "b.test", 5, ""]').entries] == ["a.test", "b.test"]
    r = parse('{"entries": [{"domain": "a.test", "comment": "x"}, {"email": "b@c.test"}, {"foo": 1}]}')
    assert [e.value for e in r.entries] == ["a.test", "b@c.test"] and r.skipped == 1
    with pytest.raises(ParseError, match="Ungültiges JSON"):
        parse('{"entries": [', "json")
    with pytest.raises(ParseError):
        parse('{"etwas": "anderes"}', "json")


def test_parse_detects_json_and_rejects_binary():
    assert parse(b'  ["x.test"]', filename="liste.txt").entries[0].value == "x.test"
    with pytest.raises(ParseError, match="Binär"):
        parse(b"\x89PNG\r\n\x1a\n\x00\x00\x00", "txt")


def test_parse_latin1_and_bom():
    assert parse("﻿spam.test\n".encode()).entries[0].value == "spam.test"
    assert parse("# Grüße\nspam.test\n".encode("latin-1")).entries[0].value == "spam.test"


@pytest.mark.parametrize(
    "value,expected",
    [("a@b.test", "address"), ("@b.test", "domain"), ("b.test", "domain"), ("*@*.xyz", "wildcard"),
     ("*.xyz", "wildcard"), ("kein wert!", None)],
)
def test_guess_type(value, expected):
    assert guess_type(value) == expected


# ------------------------------------------------------------------ Fixtures


@pytest.fixture
def users(db):
    s = UserService(db, get_settings())
    admin = s.by_username("admin")
    alice = s.create_user("alice", "alice-passwort", actor=admin)
    bob = s.create_user("bob", "bob-passwort-1", actor=admin)
    db.flush()
    return admin, alice, bob


# ------------------------------------------------------------------ Regel-Service


def test_add_rule_validation_and_duplicates(db, users):
    _, alice, _ = users
    svc = RuleService(db)
    r = svc.add_rule(alice, "black", None, "Spam@Example.TEST")
    assert (r.type, r.value, r.source, r.owner_id) == ("address", "spam@example.test", "manual", alice.id)
    with pytest.raises(ValidationError, match="schon"):
        svc.add_rule(alice, "black", "address", "spam@example.test")
    svc.add_rule(alice, "white", "address", "spam@example.test")  # andere Liste ist erlaubt
    for type_, value in (("domain", "kein domain"), ("address", "x"), ("regex", "(["), ("wildcard", "*@*"),
                         ("header", "OhneDoppelpunkt"), ("unbekannt", "x")):
        with pytest.raises(ValidationError):
            svc.add_rule(alice, "black", type_, value)
    h = svc.add_rule(alice, "black", "header", "X-Mailer: MassMail*")
    assert (h.header_name, h.value) == ("X-Mailer", "MassMail*")


def test_rule_mailbox_scope_must_be_own(db, users):
    _, alice, bob = users
    mb = Mailbox(owner_id=bob.id, provider="generic", email="b@x.test", host="h", username="b", auth_type="password")
    db.add(mb)
    db.flush()
    with pytest.raises(ValidationError, match="Postfach"):
        RuleService(db).add_rule(alice, "black", "domain", "x.test", mailbox_ids=[mb.id])


def test_global_rules_admin_only(db, users):
    admin, alice, _ = users
    svc = RuleService(db)
    with pytest.raises(Forbidden):
        svc.add_rule(alice, "black", "wildcard", "*.xyz", global_=True)
    g = svc.add_rule(admin, "black", "wildcard", "*.xyz", global_=True)
    assert g.owner_id is None and g.source == "global"
    with pytest.raises(Forbidden):
        svc.set_enabled(alice, g.id, False)
    with pytest.raises(Forbidden):
        svc.delete_rule(alice, g.id)
    # "Für mich aus" ist erlaubt
    svc.set_override(alice, "rule", g.id, True)
    assert svc.overrides(alice, "rule") == {str(g.id)}
    svc.set_override(alice, "rule", g.id, False)
    assert svc.overrides(alice, "rule") == set()


def test_foreign_rules_are_invisible(db, users):
    _, alice, bob = users
    svc = RuleService(db)
    r = svc.add_rule(alice, "black", "domain", "x.test")
    with pytest.raises(NotFound):
        svc.set_enabled(bob, r.id, False)
    with pytest.raises(NotFound):
        svc.update_rule(bob, r.id, value="y.test")
    with pytest.raises(NotFound):
        svc.set_override(bob, "rule", r.id, True)
    rows, total = svc.list_rules(bob, RuleFilter())
    assert total == 0


def test_list_rules_filters(db, users):
    admin, alice, _ = users
    svc = RuleService(db)
    svc.add_rule(alice, "black", "domain", "a.test")
    svc.add_rule(alice, "black", "domain", "b.test", source="control")
    svc.add_rule(alice, "white", "address", "x@a.test")
    svc.add_rule(admin, "black", "wildcard", "*.xyz", global_=True)
    assert svc.list_rules(alice, RuleFilter(kind="black"))[1] == 3
    assert [r.value for r in svc.list_rules(alice, RuleFilter(kind="black", source="control"))[0]] == ["b.test"]
    assert [r.value for r in svc.list_rules(alice, RuleFilter(source="global"))[0]] == ["*.xyz"]
    assert svc.list_rules(alice, RuleFilter(search="a.test"))[1] == 2
    assert svc.counts(alice) == {"black": 3, "white": 1}


# ------------------------------------------------------------------ Import / Export


def test_import_auto_types_duplicates_invalid(db, users):
    _, alice, _ = users
    RuleService(db).add_rule(alice, "black", "domain", "dupe.test")
    data = b"# Liste\nspam.test\nDUPE.test\nspam.test\noffer@x.test\n*@*.shop\n@at.test\nkein wert!\n"
    res = import_file(db, alice, data, filename="liste.txt", kind="black")
    assert (res.added, res.duplicates, res.invalid) == (4, 2, 1)
    assert "4 Einträge übernommen" in res.message
    rules = {(r.type, r.value, r.source) for r in db.scalars(select(Rule).where(Rule.owner_id == alice.id))}
    assert ("wildcard", "*@*.shop", "import") in rules and ("domain", "at.test", "import") in rules


def test_import_respects_kind_per_entry_and_global_rights(db, users):
    admin, alice, _ = users
    csv_data = "kind,type,value\nwhite,address,oma@x.test\nblack,domain,spam.test\n".encode()
    res = import_file(db, alice, csv_data, filename="x.csv", kind="black")
    assert res.added == 2
    kinds = dict(db.execute(select(Rule.value, Rule.kind).where(Rule.owner_id == alice.id)).all())
    assert kinds == {"oma@x.test": "white", "spam.test": "black"}
    with pytest.raises(Forbidden):
        import_file(db, alice, b"x.test", global_=True)
    assert import_file(db, admin, b"x.test", global_=True).added == 1


def test_import_broken_file(db, users):
    _, alice, _ = users
    with pytest.raises(ValidationError, match="JSON"):
        import_file(db, alice, b'{"entries": [', filename="x.json")
    with pytest.raises(ValidationError, match="Binär"):
        import_file(db, alice, b"\x00\x01\x02binary", filename="x.txt")


def test_export_import_roundtrip(db, users):
    _, alice, bob = users
    svc = RuleService(db)
    svc.add_rule(alice, "black", "domain", "spam.test", comment="Shop-Spam")
    svc.add_rule(alice, "black", "subject", r"^(viagra|casino)", match_mode="regex")
    svc.add_rule(alice, "black", "header", "X-Mailer: MassMail")
    svc.add_rule(alice, "white", "address", "oma@x.test", source="sent")

    content, mime, name = export_lists(db, alice, "json")
    doc = json.loads(content)
    assert doc["format"] == "mailguard-lists" and len(doc["rules"]) == 4 and mime == "application/json"
    assert name.startswith("mailguard-meine-") and name.endswith(".json")

    res = import_file(db, bob, content, filename=name)
    assert res.added == 4 and res.invalid == 0
    got = {(r.kind, r.type, r.value, r.match_mode, r.header_name) for r in db.scalars(select(Rule).where(Rule.owner_id == bob.id))}
    assert ("black", "subject", r"^(viagra|casino)", "regex", None) in got
    assert ("black", "header", "MassMail", None, "X-Mailer") in got
    assert ("white", "address", "oma@x.test", None, None) in got

    csv_bytes, _, _ = export_lists(db, alice, "csv")
    assert csv_bytes.startswith(b"\xef\xbb\xbfkind,type,value")
    assert import_file(db, bob, csv_bytes, filename="x.csv").duplicates == 4

    txt, _, _ = export_lists(db, alice, "txt", kind="black")
    assert b"spam.test  # Shop-Spam" in txt and b"viagra" not in txt
    with pytest.raises(ValidationError):
        export_lists(db, alice, "txt")


def test_export_only_own(db, users):
    admin, alice, bob = users
    RuleService(db).add_rule(alice, "black", "domain", "geheim.test")
    RuleService(db).add_rule(admin, "black", "domain", "global.test", global_=True)
    content, _, _ = export_lists(db, bob, "json")
    assert json.loads(content)["rules"] == []
    with pytest.raises(Forbidden):
        export_lists(db, bob, "json", global_=True)
    assert "global.test" in export_lists(db, admin, "csv", global_=True)[0].decode("utf-8-sig")


# ------------------------------------------------------------------ Abos: Abruf


class FakeServer:
    """Simulierter HTTPS-Server für httpx.MockTransport."""

    def __init__(self):
        self.routes: dict[str, httpx.Response | Exception] = {}
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        r = self.routes.get(str(request.url))
        if isinstance(r, Exception):
            raise r
        if r is None:
            return httpx.Response(404)
        if r.status_code == 200 and r.headers.get("etag") and request.headers.get("if-none-match") == r.headers["etag"]:
            return httpx.Response(304)
        return r

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self), follow_redirects=False)

    def text(self, url: str, body: str, etag: str | None = None, **headers):
        h = dict(headers)
        if etag:
            h["etag"] = etag
        self.routes[url] = httpx.Response(200, content=body.encode(), headers=h)


URL = "https://lists.example.test/disposable.txt"


def domains(n: int, prefix: str = "d") -> str:
    return "\n".join(f"{prefix}{i}.test" for i in range(n)) + "\n"


async def test_fetch_https_only_and_redirects():
    srv = FakeServer()
    with pytest.raises(FetchError, match="HTTPS"):
        await fetch_list("http://lists.example.test/x.txt", client=srv.client())
    srv.routes[URL] = httpx.Response(302, headers={"location": "http://lists.example.test/plain.txt"})
    with pytest.raises(FetchError, match="HTTPS"):
        await fetch_list(URL, client=srv.client())
    srv.routes[URL] = httpx.Response(301, headers={"location": "/neu.txt"})
    srv.text("https://lists.example.test/neu.txt", "a.test\n")
    res = await fetch_list(URL, client=srv.client())
    assert res.content == b"a.test\n" and res.final_url.endswith("/neu.txt")
    with pytest.raises(FetchError):
        await fetch_list("https://user:pw@lists.example.test/x", client=srv.client())


async def test_fetch_size_limit_and_errors():
    srv = FakeServer()
    srv.routes[URL] = httpx.Response(200, content=b"x" * 2000)
    with pytest.raises(FetchError, match="größer"):
        await fetch_list(URL, max_bytes=1000, client=srv.client())
    srv.routes[URL] = httpx.Response(500)
    with pytest.raises(FetchError, match="HTTP 500"):
        await fetch_list(URL, client=srv.client())
    srv.routes[URL] = httpx.ReadTimeout("zu langsam")
    with pytest.raises(FetchError, match="Zeitüberschreitung"):
        await fetch_list(URL, client=srv.client())
    srv.routes[URL] = httpx.ConnectError("weg")
    with pytest.raises(FetchError, match="ConnectError"):
        await fetch_list(URL, client=srv.client())


# ------------------------------------------------------------------ Abos: Service


def entries_of(db, sub) -> set[str]:
    return set(db.scalars(select(SubscriptionEntry.value).where(SubscriptionEntry.subscription_id == sub.id)))


async def test_subscription_refresh_cycle(db, users):
    admin, alice, _ = users
    srv = FakeServer()
    svc = SubscriptionService(db, get_settings(), http=srv.client())
    sub = svc.create(admin, name="Wegwerf", url=URL, global_=True)
    assert sub.status == "pending" and sub.owner_id is None

    srv.text(URL, "# Kopf\n" + domains(100) + "kaputt wert\nD1.test\n", etag='"v1"')
    out = await svc.refresh(sub)
    assert out.status == "ok" and sub.entry_count == 100 and sub.status == "ok"
    assert sub.etag == '"v1"' and sub.last_success_at is not None
    assert "1 ungültige" in sub.status_reason

    # 304 Not Modified: nichts ändert sich, ETag wurde mitgeschickt
    out = await svc.refresh(sub)
    assert out.status == "not_modified" and srv.requests[-1].headers["if-none-match"] == '"v1"'

    # Leicht kleiner (40 % Schwund) wird übernommen und vollständig ersetzt
    srv.text(URL, domains(60, "n"), etag='"v2"')
    out = await svc.refresh(sub)
    assert out.status == "ok" and sub.entry_count == 60
    assert entries_of(db, sub) == {f"n{i}.test" for i in range(60)}


async def test_subscription_shrink_and_empty_protection(db, users):
    admin, _, _ = users
    srv = FakeServer()
    events = []
    bus.subscribe(SUBSCRIPTION_ERROR, lambda e: events.append(e.data["reason"]))
    svc = SubscriptionService(db, get_settings(), http=srv.client())
    sub = svc.create(admin, name="Phishing", url=URL, global_=True)
    srv.text(URL, domains(1000), etag='"v1"')
    await svc.refresh(sub)

    srv.text(URL, domains(360, "k"), etag='"v2"')  # 64 % kleiner
    out = await svc.refresh(sub)
    assert out.status == "rejected" and sub.status == "rejected"
    assert sub.status_reason == "Neue Version 64 % kleiner, alte bleibt aktiv."
    assert sub.entry_count == 1000 and len(entries_of(db, sub)) == 1000 and "d999.test" in entries_of(db, sub)
    assert sub.etag == '"v1"'  # beim nächsten Lauf wird erneut geprüft

    srv.text(URL, "# nur Kommentare\n", etag='"v3"')
    out = await svc.refresh(sub)
    assert out.status == "rejected" and "leer" in sub.status_reason and sub.entry_count == 1000
    assert len(events) == 2


async def test_subscription_errors_keep_old_version(db, users):
    admin, _, _ = users
    srv = FakeServer()
    svc = SubscriptionService(db, get_settings(), http=srv.client())
    sub = svc.create(admin, name="X", url=URL, global_=True, fmt="json")
    srv.text(URL, json.dumps([f"j{i}.test" for i in range(10)]))
    await svc.refresh(sub)
    srv.routes[URL] = httpx.Response(503)
    out = await svc.refresh(sub)
    assert out.status == "error" and "HTTP 503" in sub.status_reason and sub.entry_count == 10
    srv.text(URL, "{kaputt")
    out = await svc.refresh(sub)
    assert out.status == "error" and "nicht lesbar" in sub.status_reason and len(entries_of(db, sub)) == 10


async def test_first_fetch_without_valid_entries(db, users):
    admin, _, _ = users
    srv = FakeServer()
    svc = SubscriptionService(db, get_settings(), http=srv.client())
    sub = svc.create(admin, name="X", url=URL, global_=True, rule_type="address")
    srv.text(URL, "nur.domains.test\nnoch.eine.test\n")
    out = await svc.refresh(sub)
    assert out.status == "rejected" and sub.status_reason == "Liste enthält keine gültigen Einträge."


def test_subscription_permissions(db, users, monkeypatch):
    admin, alice, bob = users
    svc = SubscriptionService(db, get_settings())
    with pytest.raises(Forbidden):
        svc.create(alice, name="G", url=URL, global_=True)
    own = svc.create(alice, name="Familie", url="https://nas.local/f.json", fmt="json", kind="white", rule_type="address")
    g = svc.create(admin, name="Global", url=URL, global_=True)
    assert {s.name for s in svc.list_visible(alice)} == {"Familie", "Global"}
    assert {s.name for s in svc.list_visible(bob)} == {"Global"}
    with pytest.raises(NotFound):
        svc.delete(bob, own.id)
    with pytest.raises(Forbidden):
        svc.update(alice, g.id, name="umbenannt")
    for bad in (dict(url="http://x.test/a"), dict(rule_type="regex"), dict(interval_hours=0), dict(name=" ")):
        with pytest.raises(ValidationError):
            svc.update(alice, own.id, **bad)

    monkeypatch.setenv("ALLOW_USER_SUBSCRIPTIONS", "false")
    get_settings.cache_clear()
    with pytest.raises(Forbidden):
        SubscriptionService(db, get_settings()).create(bob, name="B", url=URL)
    SubscriptionService(db, get_settings()).create(admin, name="Admin darf", url=URL)


async def test_refresh_global_by_user_forbidden(db, users):
    admin, alice, _ = users
    svc = SubscriptionService(db, get_settings(), http=FakeServer().client())
    g = svc.create(admin, name="Global", url=URL, global_=True)
    with pytest.raises(Forbidden):
        await svc.refresh_by_actor(alice, g.id)


def test_templates_and_due(db, users):
    admin, _, _ = users
    svc = SubscriptionService(db, get_settings())
    sub = svc.create_from_template(admin, "disposable_blocklist", global_=True)
    assert sub.template_key == "disposable_blocklist" and sub.enabled and sub.url.startswith("https://")
    assert sub in svc.due()
    from app.db.base import utcnow

    sub.last_fetch_at = utcnow()
    assert sub not in svc.due()
    with pytest.raises(NotFound):
        svc.create_from_template(admin, "gibt-es-nicht")


async def test_refresh_updates_engine(db, users):
    install_cache_hooks()
    admin, alice, _ = users
    srv = FakeServer()
    svc = SubscriptionService(db, get_settings(), http=srv.client())
    sub = svc.create(admin, name="Wegwerf-Domains", url=URL, global_=True)
    seen = []
    bus.subscribe(LIST_UPDATED, lambda e: seen.append(e.data["subscription_id"]))
    msg = parse_headers(b"From: x7k2@tempmail-box.net\n\n")

    def check():
        rs = ruleset_cache.get(db, alice)
        return RuleEngine(rs).evaluate(msg, context_for(None, rs))

    assert not check().is_spam
    srv.text(URL, "tempmail-box.net\nother.test\n")
    await svc.refresh(sub)
    db.flush()
    ev = check()
    assert seen == [sub.id]
    assert ev.is_spam and ev.deciding.source_label == "Abo: Wegwerf-Domains"
    assert db.scalar(select(func.count()).select_from(Subscription)) == 1
