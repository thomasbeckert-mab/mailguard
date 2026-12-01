"""DNSBL mit gemocktem DNS und Received-Parser mit Headern von Gmail, Outlook und iCloud."""
from __future__ import annotations

import asyncio
import time

import pytest

from app.config import get_settings
from app.db.models import Dnsbl, Mailbox
from app.dnsbl.checker import DnsblChecker, DnsblList, ip_query_name
from app.dnsbl.codes import CodeSpecError, classify, matches, validate_spec
from app.dnsbl.received import find_sender_ip, parse_received
from app.dnsbl.resolver import DnsAnswer, DnsResolver, DnsResolverBase, parse_resolver_setting
from app.dnsbl.templates import TEMPLATES
from app.dnsbl.uri import extract_link_domains
from app.events.bus import DNSBL_PAUSED, bus
from app.providers.base import get_profile
from app.rules.message import parse_headers
from app.services.dnsbl import PAUSE_AFTER_ERRORS, DnsblService
from app.services.errors import Forbidden, ValidationError
from app.services.evaluation import evaluate_message
from app.services.rules import RuleService
from app.services.users import UserService
from tests.conftest import fixture_headers

# ------------------------------------------------------------------ Fake-DNS


class FakeResolver(DnsResolverBase):
    def __init__(self, answers: dict | None = None, delay: float = 0.0):
        self.answers = answers or {}
        self.delay = delay
        self.queries: list[tuple[str, str]] = []

    def set(self, name: str, *values: str, rtype: str = "A"):
        self.answers[(name, rtype)] = DnsAnswer(values=list(values), ttl=600)

    async def query(self, name: str, rtype: str = "A") -> DnsAnswer:
        self.queries.append((name, rtype))
        if self.delay:
            await asyncio.sleep(self.delay)
        a = self.answers.get((name, rtype))
        if a == "timeout":
            return DnsAnswer(timeout=True)
        if isinstance(a, DnsAnswer):
            return DnsAnswer(a.values, a.nxdomain, a.timeout, a.error, a.ttl, 5)
        return DnsAnswer(nxdomain=True)


ZEN = DnsblList(1, "Spamhaus ZEN", "ip", "zen.spamhaus.org", return_codes=TEMPLATES["spamhaus_zen"].return_codes,
                error_codes=["127.255.255.0/24"])
DBL = DnsblList(2, "Spamhaus DBL", "rhsbl", "dbl.spamhaus.org", return_codes=TEMPLATES["spamhaus_dbl"].return_codes,
                error_codes=["127.255.255.0/24"], uri_check=True)
WL = DnsblList(3, "DNSWL.org", "dnswl", "list.dnswl.org", return_codes=TEMPLATES["dnswl"].return_codes,
               error_codes=["127.0.0.255"])
SURBL = DnsblList(4, "SURBL", "uribl", "multi.surbl.org", return_codes=TEMPLATES["surbl"].return_codes,
                  error_codes=["127.0.0.1"])

GMAIL = get_profile("gmail")
PHISH = parse_headers(fixture_headers("gmail_phish_injected.eml"))


def gmail_check(resolver, lists, message=PHISH, **kw):
    return DnsblChecker(resolver, **kw).check(message, lists, received_patterns=GMAIL.received_patterns,
                                              own_networks=GMAIL.own_networks)


# ------------------------------------------------------------------ Received-Parser


@pytest.mark.parametrize(
    "fixture,provider,ip,by",
    [
        ("gmail_pass.eml", "gmail", "198.51.100.23", "mx.google.com"),
        ("gmail_phish_injected.eml", "gmail", "203.0.113.45", "mx.google.com"),
        ("outlook_pass.eml", "outlook", "198.51.100.77", "du2pepf00028d01.mail.protection.outlook.com"),
        ("outlook_fail_injected.eml", "outlook", "192.0.2.66", "du2pepf00028d02.mail.protection.outlook.com"),
        ("icloud_fail.eml", "icloud", "192.0.2.99", "mx2.mail.icloud.com"),
        ("icloud_pass.eml", "icloud", "198.51.100.200", "mx1.mail.icloud.com"),
    ],
)
def test_sender_ip_real_headers(fixture, provider, ip, by):
    p = get_profile(provider)
    s = find_sender_ip(parse_headers(fixture_headers(fixture)), p.received_patterns, p.own_networks)
    assert (s.ip, s.by_host) == (ip, by)
    assert s.source_text == f"aus Received von {by}"


def test_received_formats():
    h = parse_received("from mail.x.test (mail.x.test. [198.51.100.23]) by mx.google.com with ESMTPS id 1")
    assert (h.from_host, h.from_ip, h.by_host) == ("mail.x.test", "198.51.100.23", "mx.google.com")
    h = parse_received("from mail.x.test (198.51.100.77) by DU2.mail.protection.outlook.com (10.1.2.3) with SMTP")
    assert (h.from_ip, h.by_host) == ("198.51.100.77", "du2.mail.protection.outlook.com")
    h = parse_received("from mx.x.test (mx.x.test [IPv6:2001:db8::25]) by mx.google.com")
    assert h.from_ip == "2001:db8::25"
    h = parse_received("from [203.0.113.9] (helo=x) by mx.google.com")
    assert h.from_ip == "203.0.113.9"
    h = parse_received("by 2002:a05:6a10:8f0e:b0:5a1:2b3c:4d5e with SMTP id x14csp")
    assert h.from_host is None and h.from_ip is None
    h = parse_received("from mail.x.test (unknown [999.1.1.1]) by mx.google.com")
    assert h.from_ip is None


def test_sender_ip_injected_received_below_is_ignored():
    raw = (
        b"Received: from mail.real.test (mail.real.test [203.0.113.7]) by mx.google.com with ESMTPS id 1;\n"
        b"Received: from fake (fake [198.51.100.250]) by mx.google.com with ESMTPS id 2;\n"
        b"From: a@real.test\n\n"
    )
    assert find_sender_ip(parse_headers(raw), GMAIL.received_patterns, GMAIL.own_networks).ip == "203.0.113.7"


def test_sender_ip_skips_provider_internal_hops():
    raw = (
        b"Received: from mail-sor-f41.google.com (mail-sor-f41.google.com. [209.85.220.41]) by mx.google.com;\n"
        b"Received: from relay.verein.test (relay.verein.test [198.51.100.9]) by mail-sor-f41.google.com;\n"
        b"From: a@verein.test\n\n"
    )
    s = find_sender_ip(parse_headers(raw), GMAIL.received_patterns, GMAIL.own_networks)
    assert (s.ip, s.by_host) == ("198.51.100.9", "mail-sor-f41.google.com")


@pytest.mark.parametrize(
    "raw,reason",
    [
        (b"From: a@b.test\n\n", "keine Received-Header"),
        (b"Received: from a (a [198.51.100.1]) by mail.other.test;\nFrom: a@b.test\n\n", "kein Received-Header des eigenen"),
        (b"Received: from a (a [10.1.2.3]) by mx.google.com;\nFrom: a@b.test\n\n", "keine externe"),
        (b"Received: from a.test by mx.google.com;\nFrom: a@b.test\n\n", "keine IP"),
    ],
)
def test_sender_ip_not_guessed(raw, reason):
    s = find_sender_ip(parse_headers(raw), GMAIL.received_patterns, GMAIL.own_networks)
    assert s.ip is None and reason in s.reason


def test_sender_ip_without_patterns():
    assert find_sender_ip(PHISH, ()).ip is None


# ------------------------------------------------------------------ Abfragenamen und Codes


def test_query_names():
    assert ip_query_name("1.2.3.4", "zen.spamhaus.org") == "4.3.2.1.zen.spamhaus.org"
    v6 = ip_query_name("2001:db8::1", "zen.spamhaus.org")
    assert v6 == "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.zen.spamhaus.org"


def test_code_matching():
    assert matches("127.0.0.2", "127.0.0.2") and not matches("127.0.0.2", "127.0.0.3")
    assert matches("127.0.1.0/24", "127.0.1.104") and not matches("127.0.1.0/24", "127.0.2.1")
    assert matches("bit:8", "127.0.0.254") and matches("bit:8", "127.0.0.8") and not matches("bit:8", "127.0.0.4")
    assert not matches("bit:8", "127.0.1.8")
    assert matches("last:1-3", "127.0.10.2") and not matches("last:1-3", "127.0.10.0")
    for bad in ("bit:0", "bit:x", "last:5-2", "999.0.0.1", "abc"):
        with pytest.raises(CodeSpecError):
            validate_spec(bad)


def test_classify_error_codes_never_hit():
    c = classify(["127.255.255.254"], [{"match": "127.0.0.0/8", "meaning": "alles"}], ["127.255.255.0/24"])
    assert c.error == "Fehlercode 127.255.255.254" and not c.listed
    c = classify(["127.0.0.4", "127.0.0.10"], TEMPLATES["spamhaus_zen"].return_codes, ["127.255.255.0/24"])
    assert c.listed and c.codes == ["127.0.0.4", "127.0.0.10"] and c.meaning == "XBL, PBL (ISP)"
    c = classify(["127.0.0.13"], TEMPLATES["mailspike"].return_codes, [])
    assert not c.listed and c.all_codes == ["127.0.0.13"]


# ------------------------------------------------------------------ Checker


async def test_ip_hit_with_txt():
    r = FakeResolver()
    r.set("45.113.0.203.zen.spamhaus.org", "127.0.0.4")
    r.set("45.113.0.203.zen.spamhaus.org", "Listed in XBL", rtype="TXT")
    zen = DnsblList(**{**ZEN.__dict__, "query_txt": True})
    res = await gmail_check(r, [zen])
    assert res.sender.ip == "203.0.113.45"
    (o,) = res.outcomes
    assert o.listed and o.codes == ["127.0.0.4"] and o.meaning == "XBL" and o.txt == "Listed in XBL"
    assert res.stats[1].hits == 1 and res.stats[1].queries == 1


async def test_no_hit():
    res = await gmail_check(FakeResolver(), [ZEN])
    (o,) = res.outcomes
    assert not o.listed and not o.error and not o.timeout
    assert res.stats[1].successes == 1


async def test_error_code_is_error_not_hit():
    r = FakeResolver()
    r.set("45.113.0.203.zen.spamhaus.org", "127.255.255.254")
    res = await gmail_check(r, [ZEN])
    (o,) = res.outcomes
    assert not o.listed and o.error == "Fehlercode 127.255.255.254"
    assert res.stats[1].error_codes == 1


async def test_resolver_timeout_and_servfail():
    r = FakeResolver({("45.113.0.203.zen.spamhaus.org", "A"): "timeout"})
    (o,) = (await gmail_check(r, [ZEN])).outcomes
    assert o.timeout and not o.listed
    r = FakeResolver({("45.113.0.203.zen.spamhaus.org", "A"): DnsAnswer(error="SERVFAIL/REFUSED")})
    (o,) = (await gmail_check(r, [ZEN])).outcomes
    assert o.error == "SERVFAIL/REFUSED"


async def test_total_budget_does_not_block():
    r = FakeResolver(delay=5)
    t0 = time.perf_counter()
    res = await gmail_check(r, [ZEN, DBL], budget=0.3)
    assert time.perf_counter() - t0 < 1.5
    assert res.outcomes and all(o.timeout for o in res.outcomes)


async def test_ipv6_sender():
    raw = b"Received: from mx.x.test (mx.x.test [IPv6:2001:db8::25]) by mx.google.com;\nFrom: a@x.test\n\n"
    r = FakeResolver()
    name = ip_query_name("2001:db8::25", "zen.spamhaus.org")
    r.set(name, "127.0.0.3")
    res = await gmail_check(r, [ZEN], message=parse_headers(raw))
    assert res.sender.ip == "2001:db8::25" and res.outcomes[0].listed and res.outcomes[0].meaning == "SBL CSS"


async def test_rhsbl_queries_from_and_envelope_domains():
    r = FakeResolver()
    r.set("paypa1-secure.top.dbl.spamhaus.org", "127.0.1.4")
    res = await gmail_check(r, [DBL])
    queried = {q for q, _ in r.queries}
    assert "paypa1-secure.top.dbl.spamhaus.org" in queried
    assert any(o.listed and o.meaning == "Phishing-Domain" for o in res.outcomes)
    # From und Envelope (bounce@paypa1-secure.top) haben dieselbe Domain -> nur eine Abfrage
    assert len([q for q in queried if q.endswith("dbl.spamhaus.org")]) == 1


async def test_uribl_link_domains_from_body():
    body = ('<a href="https://login.paypa1-konto.top/x?y=1">Hier</a> und www.track.example.test '
            'sowie https://cdn.example.test/bild.png und http://198.51.100.5/raw')

    async def loader():
        return body

    r = FakeResolver()
    r.set("paypa1-konto.top.multi.surbl.org", "127.0.0.8")
    res = await DnsblChecker(r).check(PHISH, [SURBL, DBL], received_patterns=GMAIL.received_patterns,
                                      body_loader=loader)
    assert res.link_domains == ["paypa1-konto.top", "example.test"]
    hit = [o for o in res.outcomes if o.listed]
    assert len(hit) == 1 and hit[0].name == "SURBL" and hit[0].meaning == "Phishing"
    assert ("example.test.dbl.spamhaus.org", "A") in r.queries  # DBL prüft auch Links (uri_check)


async def test_links_not_loaded_without_uri_lists():
    called = []

    async def loader():
        called.append(1)
        return "https://x.test"

    await DnsblChecker(FakeResolver()).check(PHISH, [ZEN], received_patterns=GMAIL.received_patterns, body_loader=loader)
    assert called == []


async def test_without_sender_ip_ip_lists_are_skipped():
    msg = parse_headers(b"From: a@x.test\n\n")
    r = FakeResolver()
    res = await DnsblChecker(r).check(msg, [ZEN, WL], received_patterns=GMAIL.received_patterns)
    assert res.outcomes == [] and r.queries == [] and res.sender.ip is None


def test_extract_link_domains_limits_and_formats():
    text = "".join(f"https://d{i}.example{i}.test/ " for i in range(30))
    assert len(extract_link_domains(text)) == 20
    qp = "Link: https://ver=\r\nsand.example.test/track &amp; https://WWW.Example.TEST/"
    assert extract_link_domains(qp) == ["example.test"]
    assert extract_link_domains("http://[::1]/x http://10.0.0.1/ text ohne Links") == []


# ------------------------------------------------------------------ Resolver


def test_parse_resolver_setting():
    assert parse_resolver_setting("192.168.1.10") == (["192.168.1.10"], 53)
    assert parse_resolver_setting("172.20.0.53:5335") == (["172.20.0.53"], 5335)
    assert parse_resolver_setting("[fd00::53]:53") == (["fd00::53"], 53)
    assert parse_resolver_setting("") is None


async def test_resolver_cache_ttl_bounds(monkeypatch):
    r = DnsResolver("192.0.2.53")
    assert r.custom and r.nameservers == ["192.0.2.53"]
    calls = []

    async def fake(name, rtype):
        calls.append(name)
        return DnsAnswer(values=["127.0.0.2"], ttl=10)  # zu kurz -> min. 5 Minuten

    monkeypatch.setattr(r, "_query", fake)
    a = await r.query("2.0.0.127.zen.spamhaus.org")
    b = await r.query("2.0.0.127.zen.spamhaus.org")
    assert calls == ["2.0.0.127.zen.spamhaus.org"] and b.cached and b.values == ["127.0.0.2"]
    key = ("2.0.0.127.zen.spamhaus.org", "A")
    assert 290 < r._cache[key][0] - time.monotonic() <= 300

    async def slow(name, rtype):
        return DnsAnswer(values=["127.0.0.2"], ttl=86400)  # zu lang -> max. 1 Stunde

    monkeypatch.setattr(r, "_query", slow)
    await r.query("x.test")
    assert r._cache[("x.test", "A")][0] - time.monotonic() <= 3600

    async def to(name, rtype):
        return DnsAnswer(timeout=True)

    monkeypatch.setattr(r, "_query", to)
    await r.query("t.test")
    assert ("t.test", "A") not in r._cache  # Zeitüberschreitungen werden nicht gecacht


# ------------------------------------------------------------------ Service


@pytest.fixture
def users(db):
    s = UserService(db, get_settings())
    admin = s.by_username("admin")
    alice = s.create_user("alice", "alice-passwort", actor=admin)
    db.flush()
    return admin, alice


def test_templates_are_current():
    keys = set(TEMPLATES)
    assert {"spamhaus_zen", "spamhaus_dbl", "spamhaus_zrd", "spamcop", "mailspike", "barracuda", "surbl", "uribl",
            "dnswl"} == keys
    assert not any("sorbs" in t.zone for t in TEMPLATES.values())
    assert TEMPLATES["spamhaus_zrd"].requires_key and "{key}" in TEMPLATES["spamhaus_zrd"].zone
    for t in TEMPLATES.values():
        for rc in t.return_codes:
            validate_spec(rc["match"])
        assert t.terms_url and t.terms_url.startswith("https://")


def test_create_validation_and_rights(db, users, monkeypatch):
    admin, alice = users
    svc = DnsblService(db, get_settings(), resolver=FakeResolver())
    with pytest.raises(Forbidden):
        svc.create_from_template(alice, "spamhaus_zen", global_=True)
    g = svc.create_from_template(admin, "spamhaus_zen", global_=True)
    assert g.owner_id is None and not g.enabled and g.zone == "zen.spamhaus.org"
    for bad in (dict(zone="ohnepunkt"), dict(type_="xyz"), dict(return_codes=[]), dict(return_codes=[{"match": "x"}])):
        args = dict(name="X", type_="ip", zone="bl.example.test", return_codes=[{"match": "127.0.0.2"}])
        args.update(bad)
        with pytest.raises(ValidationError):
            svc.create(alice, **args)
    own = svc.create(alice, name="Meine", type_="ip", zone="bl.example.test", return_codes=[{"match": "127.0.0.2"}])
    assert [d.name for d in svc.list_visible(alice)] == ["Spamhaus ZEN", "Meine"]
    with pytest.raises(Forbidden):
        svc.set_enabled(alice, g.id, True)
    RuleService(db).set_override(alice, "dnsbl", g.id, True)  # "Für mich aus" erlaubt
    monkeypatch.setenv("ALLOW_USER_SUBSCRIPTIONS", "false")
    get_settings.cache_clear()
    with pytest.raises(Forbidden):
        DnsblService(db, get_settings()).create(alice, name="Y", type_="ip", zone="y.test", return_codes=[{"match": "127.0.0.2"}])
    assert own.id


def test_zrd_requires_key_and_dqs_zone(db, users, monkeypatch):
    admin, _ = users
    svc = DnsblService(db, get_settings(), resolver=FakeResolver())
    zrd = svc.create_from_template(admin, "spamhaus_zrd", global_=True)
    with pytest.raises(ValidationError, match="Zugangsschlüssel"):
        svc.set_enabled(admin, zrd.id, True)
    monkeypatch.setenv("SPAMHAUS_DQS_KEY", "abc123geheim")
    get_settings.cache_clear()
    svc = DnsblService(db, get_settings(), resolver=FakeResolver())
    svc.set_enabled(admin, zrd.id, True)
    zen = svc.create_from_template(admin, "spamhaus_zen", global_=True)
    assert zen.zone == "{key}.zen.dq.spamhaus.net"  # Schlüssel steht nicht in der DB


async def test_test_entry_results(db, users):
    admin, _ = users
    r = FakeResolver()
    svc = DnsblService(db, get_settings(), resolver=r)
    zen = svc.create_from_template(admin, "spamhaus_zen", global_=True)
    r.set("2.0.0.127.zen.spamhaus.org", "127.0.0.2", "127.0.0.10")
    res = await svc.test_entry(admin, zen.id)
    assert res.ok and "127.0.0.2, 127.0.0.10" in res.message and "SBL" in res.message
    r.set("2.0.0.127.zen.spamhaus.org", "127.255.255.254")
    res = await svc.test_entry(admin, zen.id)
    assert not res.ok and "127.255.255.254" in res.message and "DNSBL_RESOLVER" in res.message
    r.answers.clear()
    res = await svc.test_entry(admin, zen.id)  # Spamhaus ohne eigenen Resolver: NXDOMAIN von 8.8.8.8
    assert not res.ok and "öffentliche Resolver" in res.message and "DNSBL_RESOLVER" in res.message
    plain = svc.create(admin, name="Eigene", type_="ip", zone="bl.example.test",
                       return_codes=[{"match": "127.0.0.2"}], test_entry="127.0.0.2", global_=True)
    res = await svc.test_entry(admin, plain.id)
    assert not res.ok and "nicht gelistet" in res.message
    dbl = svc.create_from_template(admin, "spamhaus_dbl", global_=True)
    r.set("dbltest.com.dbl.spamhaus.org", "127.0.1.2")
    assert (await svc.test_entry(admin, dbl.id)).ok
    wl = svc.create_from_template(admin, "dnswl", global_=True)
    r.set("2.0.0.127.list.dnswl.org", "127.0.10.0")
    res = await svc.test_entry(admin, wl.id)
    assert res.ok and "nicht als Treffer" in res.message


async def test_test_entry_hides_dqs_key(db, users, monkeypatch):
    admin, _ = users
    monkeypatch.setenv("SPAMHAUS_DQS_KEY", "abc123geheim")
    get_settings.cache_clear()
    r = FakeResolver()
    svc = DnsblService(db, get_settings(), resolver=r)
    zen = svc.create_from_template(admin, "spamhaus_zen", global_=True)
    r.set("2.0.0.127.abc123geheim.zen.dq.spamhaus.net", "127.0.0.2")
    res = await svc.test_entry(admin, zen.id)
    assert res.ok and "abc123geheim" not in (res.query or "") and "abc123geheim" not in res.message


def test_auto_pause_after_errors(db, users):
    from app.dnsbl.checker import ListStats

    admin, _ = users
    events = []
    bus.subscribe(DNSBL_PAUSED, lambda e: events.append(e.data["list_name"]))
    svc = DnsblService(db, get_settings(), resolver=FakeResolver())
    d = svc.create_from_template(admin, "spamhaus_zen", global_=True)
    svc.set_enabled(admin, d.id, True)
    for _ in range(PAUSE_AFTER_ERRORS - 1):
        svc.record_stats({d.id: ListStats(queries=1, errors=1, error_codes=1)})
    assert not d.paused and d.consecutive_errors == PAUSE_AFTER_ERRORS - 1
    svc.record_stats({d.id: ListStats(queries=1, successes=1, last_ms=12)})
    assert d.consecutive_errors == 0 and d.last_response_ms == 12
    for _ in range(PAUSE_AFTER_ERRORS):
        svc.record_stats({d.id: ListStats(queries=1, errors=1, error_codes=1)})
    assert d.paused and "pausiert" in d.paused_reason and events == ["Spamhaus ZEN"]
    assert (d.queries, d.errors) == (2 * PAUSE_AFTER_ERRORS, 2 * PAUSE_AFTER_ERRORS - 1)
    svc.record_stats({d.id: ListStats(queries=1, errors=1)})  # Timeouts zählen nicht zur Pause
    svc.set_enabled(admin, d.id, True)
    assert not d.paused and d.consecutive_errors == 0


def test_resolver_status_warns_without_custom_resolver(db):
    st = DnsblService(db, get_settings(), resolver=FakeResolver()).resolver_status()
    assert not st["custom"] and "DNSBL_RESOLVER" in st["warning"]


# ------------------------------------------------------------------ Gesamtbewertung


async def test_evaluate_message_with_dnsbl(db, users):
    admin, alice = users
    r = FakeResolver()
    r.set("45.113.0.203.zen.spamhaus.org", "127.0.0.4")
    svc = DnsblService(db, get_settings(), resolver=r)
    zen = svc.create_from_template(admin, "spamhaus_zen", global_=True)
    svc.set_enabled(admin, zen.id, True)
    mb = Mailbox(owner_id=alice.id, provider="gmail", email="t.muster@gmail.com", host="imap.gmail.com",
                 username="t.muster@gmail.com", auth_type="app_password")
    db.add(mb)
    db.flush()
    ev, check = await evaluate_message(db, get_settings(), alice, PHISH, mb, dnsbl_service=svc)
    assert ev.sender_ip == "203.0.113.45" and ev.sender_ip_source == "aus Received von mx.google.com"
    assert "dnsbl:%d" % zen.id in {h.ref for h in ev.hits}
    step = [s for s in ev.steps if s.title == "DNSBL: Spamhaus ZEN"][0]
    assert step.status == "hit" and "127.0.0.4" in step.detail
    assert db.get(Dnsbl, zen.id).queries == 1 and db.get(Dnsbl, zen.id).hits == 1

    # Whitelist: keine DNSBL-Abfrage nötig
    RuleService(db).add_rule(alice, "white", "domain", "paypa1-secure.top")
    from app.rules.loader import ruleset_cache

    ruleset_cache.invalidate()
    r.queries.clear()
    ev, check = await evaluate_message(db, get_settings(), alice, PHISH, mb, dnsbl_service=svc)
    assert ev.whitelisted and check is None and r.queries == []
    # Regeltester kann trotzdem alles abfragen
    ev, check = await evaluate_message(db, get_settings(), alice, PHISH, mb, dnsbl_service=svc,
                                       skip_dnsbl_if_whitelisted=False)
    assert ev.whitelisted and check is not None and r.queries
