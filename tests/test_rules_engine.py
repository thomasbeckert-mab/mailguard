"""Regel-Engine: Regeltypen, Vorrang, Ebenen, deaktivierte Einträge, DNSBL-Ergebnisse, Loader."""
from __future__ import annotations

import time
from datetime import timedelta

import pytest

from app.config import get_settings
from app.db.base import utcnow
from app.db.models import (
    Dnsbl,
    HeuristicConfig,
    Mailbox,
    Rule,
    RuleList,
    RuleOverride,
    Subscription,
    SubscriptionEntry,
)
from app.events.bus import RULE_CHANGED, bus
from app.rules.base import BLACK, WHITE, DnsblOutcome, EvalContext
from app.rules.brands import default_brand_defs
from app.rules.display_name import DisplayNameHeuristic
from app.rules.engine import AbsoluteStrategy, DnsblDef, RuleEngine, RuleSet, entry, group_of
from app.rules.loader import build_ruleset, context_for, ruleset_cache
from app.rules.lookalike import LookalikeHeuristic
from app.rules.message import parse_headers
from app.services.users import UserService
from tests.conftest import fixture_headers

PHISH = fixture_headers("gmail_phish_injected.eml")


def m(sender: str = "x@spam.test", subject: str = "Hallo", extra: str = ""):
    return parse_headers(f"From: {sender}\nSubject: {subject}\n{extra}\n".encode())


def engine_with(layer_entries: dict[int, list], heuristics=None, dnsbls=None, disabled=()):
    rs = RuleSet(owner_id=1)
    for layer, entries in layer_entries.items():
        rs.add_group(layer, group_of(entries))
    rs.heuristics = heuristics or []
    rs.dnsbls = dnsbls or []
    rs.disabled_refs = frozenset(disabled)
    rs.brands = default_brand_defs()
    return RuleEngine(rs)


def ctx(**kw):
    kw.setdefault("brands", default_brand_defs())
    kw.setdefault("authserv_patterns", ("mx.google.com",))
    return EvalContext(**kw)


# ------------------------------------------------------------------ Regeltypen


@pytest.mark.parametrize(
    "type_,value,sender,subject,extra,expected",
    [
        ("address", "spam@x.test", "Spam@X.test", "", "", True),
        ("address", "spam@x.test", "other@x.test", "", "", False),
        ("domain", "x.test", "a@x.test", "", "", True),
        ("domain", "x.test", "a@mail.eu.x.test", "", "", True),
        ("domain", "@x.test", "a@x.test", "", "", True),
        ("domain", "x.test", "a@notx.test", "", "", False),
        ("domain", "x.test", "a@x.test.evil", "", "", False),
        ("wildcard", "*@*.xyz", "a@foo.xyz", "", "", True),
        ("wildcard", "*@*.xyz", "a@xyz.de", "", "", False),
        ("wildcard", "*.shop", "offer@cheap-meds.shop", "", "", True),
        ("wildcard", "news?@*", "news1@x.test", "", "", True),
        ("wildcard", "news?@*", "news12@x.test", "", "", False),
        ("regex", r"^\d{4,}@", "12345@x.test", "", "", True),
        ("regex", r"^\d{4,}@", "max@x.test", "", "", False),
        ("subject", "gewonnen", "a@x.test", "Sie haben GEWONNEN!", "", True),
        ("subject", "gewonnen", "a@x.test", "Rechnung", "", False),
        ("header", "X-Mailer: MassMail", "a@x.test", "", "X-Mailer: MassMailer 3.0", True),
        ("header", "X-Mailer: MassMail*", "a@x.test", "", "X-Mailer: MassMail Pro", True),
        ("header", "X-Mailer: MassMail*", "a@x.test", "", "X-Mailer: Outlook", False),
        ("header", "List-Id: spam", "a@x.test", "", "", False),
    ],
)
def test_rule_types(type_, value, sender, subject, extra, expected):
    e = engine_with({4: [entry("rule:1", BLACK, type_, value)]})
    ev = e.evaluate(m(sender, subject, extra), ctx())
    assert ev.is_spam is expected


def test_subject_and_header_regex_modes():
    e = engine_with(
        {
            4: [
                entry("rule:1", BLACK, "subject", r"^(viagra|casino|krypto)", match_mode="regex"),
                entry("rule:2", BLACK, "header", r"^bulk$", header_name="Precedence", match_mode="regex"),
            ]
        }
    )
    assert e.evaluate(m(subject="Casino Bonus"), ctx()).deciding.ref == "rule:1"
    assert e.evaluate(m(subject="Mein Casino"), ctx()).decision == "none"
    assert e.evaluate(m(extra="Precedence: bulk"), ctx()).deciding.ref == "rule:2"


def test_invalid_entries_are_skipped():
    g = group_of(
        [
            entry("rule:1", BLACK, "regex", "([unclosed"),
            entry("rule:2", BLACK, "wildcard", "*"),
            entry("rule:3", BLACK, "wildcard", "*@*"),
            entry("rule:4", BLACK, "address", "keine-adresse"),
            entry("rule:5", BLACK, "unbekannt", "x"),
            entry("rule:6", BLACK, "domain", "ok.test"),
        ]
    )
    assert g.count == 1 and g.invalid == 5


def test_mailbox_scope():
    e = engine_with({4: [entry("rule:1", BLACK, "domain", "x.test", mailbox_ids=(2,))]})
    assert e.evaluate(m("a@x.test"), ctx(mailbox_id=2)).is_spam
    assert not e.evaluate(m("a@x.test"), ctx(mailbox_id=3)).is_spam


# ------------------------------------------------------------------ Vorrang und Ebenen


def test_whitelist_always_wins_over_everything():
    e = engine_with(
        {
            1: [entry("rule:1", WHITE, "address", "service@paypa1-secure.top")],
            4: [entry("rule:2", BLACK, "domain", "paypa1-secure.top")],
            5: [entry("rule:3", BLACK, "wildcard", "*.top", source="global", label="Global (Admin)")],
        },
        heuristics=[DisplayNameHeuristic(), LookalikeHeuristic()],
    )
    ev = e.evaluate(parse_headers(PHISH), ctx())
    assert ev.decision == "ham" and ev.deciding.ref == "rule:1"
    # Trotzdem werden ALLE Treffer geliefert (Grundlage für das Punktesystem in Phase 2)
    refs = [h.ref for h in ev.hits]
    assert refs[0] == "rule:1"
    assert {"rule:2", "rule:3", "heuristic:display_name", "heuristic:lookalike"} <= set(refs)


@pytest.mark.parametrize(
    "white_layer,black_layer",
    [(1, 4), (1, 5), (2, 4), (2, 5), (1, 6), (2, 6)],
)
def test_layer_precedence_matrix(white_layer, black_layer):
    layers = {white_layer: [entry("w", WHITE, "domain", "x.test")]}
    heur = []
    if black_layer == 6:
        heur = [DisplayNameHeuristic()]
        msg = m('"PayPal" <a@x.test>')
    else:
        layers[black_layer] = [entry("b", BLACK, "domain", "x.test")]
        msg = m("a@x.test")
    ev = engine_with(layers, heuristics=heur).evaluate(msg, ctx())
    assert ev.decision == "ham" and ev.deciding.layer == white_layer


def test_personal_blacklist_before_global():
    e = engine_with({
        5: [entry("g", BLACK, "domain", "x.test", source="global", label="Global (Admin)")],
        4: [entry("p", BLACK, "address", "a@x.test")],
    })
    ev = e.evaluate(m("a@x.test"), ctx())
    assert ev.deciding.ref == "p" and ev.deciding.layer == 4
    assert [h.layer for h in ev.hits] == [4, 5]


def test_heuristics_order_and_summary_like_mockup():
    from app.rules.auth import AuthHeuristic

    e = engine_with({}, heuristics=[AuthHeuristic(), DisplayNameHeuristic(), LookalikeHeuristic()],
                    dnsbls=[DnsblDef(1, "Spamhaus ZEN", "ip", "zen.spamhaus.org")])
    c = ctx(sender_ip="203.0.113.45", dnsbl=[DnsblOutcome(1, "Spamhaus ZEN", "ip", "203.0.113.45", timeout=True)])
    ev = e.evaluate(parse_headers(PHISH), c)
    assert ev.is_spam
    assert ev.deciding.label == "DMARC = fail"
    assert ev.summary() == ("Spam nach Punkten, keine Whitelist: DMARC = fail 5 + Gefälschter Anzeigename 5 "
                            "+ Ähnliche Domain 5 = 15 / 5 Punkte.")
    old = RuleEngine(e.ruleset, AbsoluteStrategy()).evaluate(parse_headers(PHISH), c)
    assert old.summary() == "3 Regeln greifen, keine Whitelist. Entscheidend: DMARC = fail (erste Regel mit Treffer)."
    titles = [(s.title, s.status) for s in ev.steps]
    assert titles == [
        ("Persönliche Whitelist", "no_hit"),
        ("Globale Whitelist", "no_hit"),
        ("Persönliche Blacklist", "no_hit"),
        ("Globale Blacklist & Abos", "no_hit"),
        ("Heuristik: DMARC / SPF", "hit"),
        ("Heuristik: Gefälschter Anzeigename", "hit"),
        ("Heuristik: Ähnliche Domain", "hit"),
        ("DNSBL: Spamhaus ZEN", "timeout"),
    ]
    assert "Zeitüberschreitung" in ev.steps[-1].detail
    assert ev.auth.as_text() == "spf=fail · dkim=none · dmarc=fail"


def test_dnswl_hit_beats_personal_blacklist():
    e = engine_with(
        {4: [entry("p", BLACK, "domain", "x.test")]},
        dnsbls=[DnsblDef(7, "DNSWL.org", "dnswl", "list.dnswl.org")],
    )
    c = ctx(sender_ip="198.51.100.1",
            dnsbl=[DnsblOutcome(7, "DNSWL.org", "dnswl", "198.51.100.1", listed=True, codes=["127.0.10.2"])])
    ev = e.evaluate(m("a@x.test"), c)
    assert ev.decision == "ham" and ev.deciding.ref == "dnsbl:7" and ev.deciding.layer == 3


def test_dnsbl_outcomes():
    defs = [DnsblDef(1, "ZEN", "ip", "zen.spamhaus.org", weight=6.0), DnsblDef(2, "DBL", "rhsbl", "dbl.spamhaus.org")]
    e = engine_with({}, dnsbls=defs)
    hit = ctx(sender_ip="1.2.3.4", dnsbl=[
        DnsblOutcome(1, "ZEN", "ip", "1.2.3.4", listed=True, codes=["127.0.0.4"], meaning="XBL"),
        DnsblOutcome(2, "DBL", "rhsbl", "spam.test", error="127.255.255.254: Abfrage über öffentlichen Resolver"),
    ])
    ev = e.evaluate(m(), hit)
    assert ev.is_spam and ev.deciding.label == "ZEN (127.0.0.4)" and ev.deciding.weight == 6.0
    assert [s.status for s in ev.steps[-2:]] == ["hit", "error"]
    # Fehlercode zählt nie als Treffer
    only_err = ctx(dnsbl=[DnsblOutcome(2, "DBL", "rhsbl", "x.test", listed=True, error="127.255.255.254")])
    assert e.evaluate(m(), only_err).decision == "none"
    # Ohne Abfrage / ohne IP: übersprungen
    assert e.evaluate(m(), ctx()).steps[-1].status == "skipped"
    no_ip = e.evaluate(m(), ctx(dnsbl=[]))
    assert no_ip.steps[-2].detail == "keine Absender-IP sicher bestimmbar"


def test_disabled_subscription_entry():
    g = group_of([entry("sub:3", BLACK, "domain", "tempmail.test", source="subscription", label="Abo: Wegwerf")],
                 title="Abo: Wegwerf")
    rs = RuleSet(owner_id=1)
    rs.add_group(5, g)
    assert RuleEngine(rs).evaluate(m("a@tempmail.test"), ctx()).is_spam
    rs.disabled_refs = frozenset({"sub_entry:3:tempmail.test"})
    assert not RuleEngine(rs).evaluate(m("a@tempmail.test"), ctx()).is_spam


def test_weights_are_passed_through():
    e = engine_with({4: [entry("rule:1", BLACK, "domain", "x.test", weight=3.5)]})
    ev = e.evaluate(m("a@x.test"), ctx())
    assert ev.hits[0].weight == 3.5 and ev.decision == "none" and ev.score == 3.5  # unter dem Schwellwert
    assert RuleEngine(e.ruleset, AbsoluteStrategy()).evaluate(m("a@x.test"), ctx()).deciding.weight == 3.5
    e = engine_with({4: [entry("rule:1", BLACK, "domain", "x.test")]})
    ev = e.evaluate(m("a@x.test"), ctx())
    assert ev.deciding.weight is None and ev.is_spam and ev.absolute  # ohne Gewicht: absolut


def test_quick_whitelist_check():
    e = engine_with({1: [entry("w", WHITE, "domain", "x.test")]})
    assert e.whitelisted(m("a@x.test"), ctx())
    assert not e.whitelisted(m("a@y.test"), ctx())


def test_large_list_is_fast():
    entries = [entry("sub:1", BLACK, "domain", f"spam{i}.test", source="subscription", label="Abo: Groß")
               for i in range(150_000)]
    t0 = time.perf_counter()
    rs = RuleSet(owner_id=1)
    rs.add_group(5, group_of(entries, title="Abo: Groß"))
    build = time.perf_counter() - t0
    e = RuleEngine(rs)
    t0 = time.perf_counter()
    for i in range(2000):
        e.evaluate(m(f"a@mail.spam{i}.test"), ctx())
    per_mail = (time.perf_counter() - t0) / 2000
    assert build < 5 and per_mail < 0.005, (build, per_mail)
    ev = e.evaluate(m("a@x.spam149999.test"), ctx())
    assert ev.is_spam and "Abo: Groß (150 000): enthalten" in ev.steps[3].detail


# ------------------------------------------------------------------ Loader aus der DB


@pytest.fixture
def users(db):
    s = UserService(db, get_settings())
    admin = s.by_username("admin")
    alice = s.create_user("alice", "alice-passwort", actor=admin)
    bob = s.create_user("bob", "bob-passwort-1", actor=admin)
    db.flush()
    return admin, alice, bob


def add_rule(db, owner, kind, type_, value, **kw):
    lst = RuleList(owner_id=owner.id if owner else None, kind=kind, name="x")
    db.add(lst)
    db.flush()
    r = Rule(list_id=lst.id, owner_id=lst.owner_id, kind=kind, type=type_, value=value, **kw)
    db.add(r)
    db.flush()
    return r


def evaluate_for(db, user, raw, mailbox=None, **ctxkw):
    rs = build_ruleset(db, user)
    return RuleEngine(rs).evaluate(parse_headers(raw), context_for(mailbox, rs, **ctxkw))


def test_loader_isolates_users(db, users):
    _, alice, bob = users
    add_rule(db, alice, BLACK, "domain", "x.test")
    assert evaluate_for(db, alice, b"From: a@x.test\n\n").is_spam
    assert not evaluate_for(db, bob, b"From: a@x.test\n\n").is_spam


def test_loader_global_rules_and_override(db, users):
    _, alice, bob = users
    g = add_rule(db, None, BLACK, "wildcard", "*.xyz")
    assert evaluate_for(db, alice, b"From: a@b.xyz\n\n").deciding.source_label == "Global (Admin)"
    db.add(RuleOverride(user_id=alice.id, target_type="rule", target_key=str(g.id)))
    db.flush()
    assert not evaluate_for(db, alice, b"From: a@b.xyz\n\n").is_spam
    assert evaluate_for(db, bob, b"From: a@b.xyz\n\n").is_spam  # Bob nicht betroffen


def test_loader_disabled_and_expired(db, users):
    _, alice, _ = users
    add_rule(db, alice, BLACK, "domain", "off.test", enabled=False)
    add_rule(db, alice, BLACK, "domain", "old.test", expires_at=utcnow() - timedelta(days=1))
    add_rule(db, alice, BLACK, "domain", "future.test", expires_at=utcnow() + timedelta(days=1))
    assert not evaluate_for(db, alice, b"From: a@off.test\n\n").is_spam
    assert not evaluate_for(db, alice, b"From: a@old.test\n\n").is_spam
    assert evaluate_for(db, alice, b"From: a@future.test\n\n").is_spam


def test_loader_sources_and_labels(db, users):
    _, alice, _ = users
    add_rule(db, alice, WHITE, "address", "freund@x.test", source="sent")
    ev = evaluate_for(db, alice, b"From: freund@x.test\n\n")
    assert ev.whitelisted and ev.deciding.source_label == "Gesendet"
    assert "inkl. 1 aus Gesendet" in ev.steps[0].detail


def test_loader_subscriptions(db, users):
    admin, alice, bob = users
    sub = Subscription(owner_id=None, name="Wegwerf-Domains", url="https://x/y.txt", kind=BLACK, rule_type="domain",
                       entry_count=2, status="ok", last_success_at=utcnow())
    db.add(sub)
    db.flush()
    db.add_all([SubscriptionEntry(subscription_id=sub.id, value=v) for v in ("tempmail-box.net", "trash.test")])
    personal = Subscription(owner_id=alice.id, name="Familie", url="https://nas/f.json", kind=WHITE,
                            rule_type="address", entry_count=1, status="ok", last_success_at=utcnow())
    db.add(personal)
    db.flush()
    db.add(SubscriptionEntry(subscription_id=personal.id, value="oma@tempmail-box.net"))
    db.flush()

    ev = evaluate_for(db, alice, b"From: x7k2@tempmail-box.net\n\n")
    assert ev.is_spam and ev.deciding.source_label == "Abo: Wegwerf-Domains"
    assert evaluate_for(db, alice, b"From: oma@tempmail-box.net\n\n").whitelisted  # pers. Whitelist-Abo, Ebene 1
    assert evaluate_for(db, bob, b"From: oma@tempmail-box.net\n\n").is_spam  # Bob hat das Abo nicht

    # Einzelnen Abo-Eintrag für sich abschalten
    db.add(RuleOverride(user_id=bob.id, target_type="sub_entry", target_key=f"{sub.id}:tempmail-box.net"))
    db.flush()
    assert not evaluate_for(db, bob, b"From: oma@tempmail-box.net\n\n").is_spam
    assert evaluate_for(db, bob, b"From: a@trash.test\n\n").is_spam
    # Ganzes Abo abschalten
    db.add(RuleOverride(user_id=alice.id, target_type="subscription", target_key=str(sub.id)))
    db.flush()
    assert not evaluate_for(db, alice, b"From: a@trash.test\n\n").is_spam


def test_loader_heuristics_config_and_override(db, users):
    _, alice, bob = users
    phish = PHISH
    mb = Mailbox(owner_id=alice.id, provider="gmail", email="t.muster@gmail.com", host="imap.gmail.com",
                 username="t.muster@gmail.com", auth_type="app_password")
    db.add(mb)
    db.flush()
    ev = evaluate_for(db, alice, phish, mailbox=mb)
    assert ev.is_spam and {"heuristic:auth", "heuristic:display_name", "heuristic:lookalike"} <= {h.ref for h in ev.hits}
    assert "heuristic:dkim" not in {h.ref for h in ev.hits}  # standardmäßig aus

    db.add(RuleOverride(user_id=alice.id, target_type="heuristic", target_key="auth"))
    db.flush()
    ev = evaluate_for(db, alice, phish, mailbox=mb)
    assert "heuristic:auth" not in {h.ref for h in ev.hits}
    assert ev.deciding.ref == "heuristic:display_name"

    cfg = db.get(HeuristicConfig, "display_name")
    cfg.enabled = False  # global durch den Admin
    db.flush()
    refs = {h.ref for h in evaluate_for(db, bob, phish).hits}
    assert "heuristic:display_name" not in refs and "heuristic:lookalike" in refs


def test_loader_dnsbl_defs(db, users):
    _, alice, _ = users
    db.add_all([
        Dnsbl(owner_id=None, name="ZEN", type="ip", zone="zen.spamhaus.org", enabled=True),
        Dnsbl(owner_id=None, name="aus", type="ip", zone="x.test", enabled=False),
        Dnsbl(owner_id=None, name="pausiert", type="ip", zone="y.test", enabled=True, paused=True),
        Dnsbl(owner_id=alice.id, name="Meine", type="rhsbl", zone="z.test", enabled=True),
    ])
    db.flush()
    names = [d.name for d in build_ruleset(db, alice).dnsbls]
    assert names == ["ZEN", "Meine"]


def test_seed_brands_and_heuristics(db):
    from sqlalchemy import select

    from app.db.models import Brand

    names = {b.name for b in db.scalars(select(Brand))}
    assert {"PayPal", "Amazon", "Sparkasse", "Volksbank", "DHL", "DPD", "Telekom", "Apple", "Microsoft"} <= names
    assert db.get(HeuristicConfig, "dkim").enabled is False
    assert db.get(HeuristicConfig, "auth").enabled is True


def test_cache_invalidated_by_event(db, users):
    from app.rules.loader import install_cache_hooks

    install_cache_hooks()
    _, alice, _ = users
    assert not RuleEngine(ruleset_cache.get(db, alice)).evaluate(m("a@neu.test"), ctx()).is_spam
    add_rule(db, alice, BLACK, "domain", "neu.test")
    assert not RuleEngine(ruleset_cache.get(db, alice)).evaluate(m("a@neu.test"), ctx()).is_spam  # noch gecacht
    bus.publish(RULE_CHANGED, owner_id=alice.id)
    assert RuleEngine(ruleset_cache.get(db, alice)).evaluate(m("a@neu.test"), ctx()).is_spam
