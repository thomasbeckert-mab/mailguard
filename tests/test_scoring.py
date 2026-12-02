"""Punktesystem (Phase 2): Gewichte, Schwellwert je Postfach, absolute Einträge, Anzeige."""
from __future__ import annotations

import json
import re
import sqlite3

import pytest
from alembic import command
from sqlalchemy import select

from app.config import get_settings
from app.db.migrate import alembic_config
from app.db.models import Dnsbl, HeuristicConfig, LogEntry
from app.dnsbl.codes import classify
from app.dnsbl.templates import TEMPLATES
from app.rules.auth import AuthHeuristic, DkimHeuristic
from app.rules.base import BLACK, WHITE, DnsblOutcome, Hit
from app.rules.display_name import DisplayNameHeuristic
from app.rules.engine import DEFAULT_THRESHOLD, DnsblDef, RuleEngine, ScoreStrategy, entry
from app.services.admin import AdminService
from app.services.dnsbl import DnsblService
from app.services.errors import ValidationError
from app.services.mailboxes import MailboxService
from app.services.users import UserService
from tests.test_rules_engine import PHISH, ctx, engine_with, m


def hit(ref: str, weight: float | None, kind: str = BLACK, layer: int = 6, label: str | None = None) -> Hit:
    return Hit(ref=ref, kind=kind, rule_type="x", source="x", label=label or ref, weight=weight, layer=layer)


# ------------------------------------------------------------------ Strategie


def test_weighted_hits_add_up_to_threshold():
    s = ScoreStrategy(5)
    assert s.decide([hit("heuristic:dkim", 1), hit("dnsbl:1", 2)]).decision == "none"
    d = s.decide([hit("heuristic:dkim", 1), hit("dnsbl:1", 2), hit("dnsbl:2", 3)])
    assert d.decision == "spam" and d.score == 6 and d.threshold == 5
    assert d.deciding.ref == "dnsbl:2"  # stärkster Treffer wird als Grund angezeigt
    assert [w for _, w in d.parts] == [3, 2, 1]


def test_each_rule_counts_once_with_its_strongest_hit():
    """URIBL mit mehreren gelisteten Link-Domains zählt einmal, nicht je Domain."""
    d = ScoreStrategy(5).decide([hit("dnsbl:7", 4), hit("dnsbl:7", 4), hit("dnsbl:7", 2)])
    assert d.score == 4 and d.decision == "none" and len(d.parts) == 1


def test_whitelist_and_absolute_entries_win_over_points():
    s = ScoreStrategy(5)
    d = s.decide([hit("dnsbl:1", 50), hit("rule:1", None, kind=WHITE, layer=1)])
    assert d.decision == "ham" and d.score == 50  # Whitelist gewinnt immer
    d = s.decide([hit("rule:2", None, layer=4), hit("heuristic:dkim", 1)])
    assert d.decision == "spam" and d.absolute and d.deciding.ref == "rule:2"


def test_threshold_defaults_and_bounds():
    assert ScoreStrategy().threshold == DEFAULT_THRESHOLD == 5
    assert ScoreStrategy(0).threshold == DEFAULT_THRESHOLD
    assert ScoreStrategy(12.5).threshold == 12.5


# ------------------------------------------------------------------ Heuristiken und DNSBL in der Engine


def test_auth_heuristic_counts_strongest_signal_not_the_sum():
    """PHISH hat spf=fail und dmarc=fail: zählt 5 (DMARC), nicht 5 + 3."""
    from app.rules.message import parse_headers

    e = engine_with({}, heuristics=[AuthHeuristic()])
    ev = e.evaluate(parse_headers(PHISH), ctx())
    assert ev.score == 5 and ev.is_spam


def test_weak_signals_alone_do_not_move():
    from app.rules.message import parse_headers

    e = engine_with({}, heuristics=[DkimHeuristic()])
    ev = e.evaluate(parse_headers(PHISH), ctx())  # dkim=none -> 1 Punkt
    assert ev.decision == "none" and ev.score == 1
    assert ev.summary() == "Unter dem Schwellwert, kein Spam: DKIM fehlt 1 = 1 / 5 Punkte."


def test_heuristic_weights_are_configurable():
    h = AuthHeuristic(options={"weights": {"dmarc_fail": 2.5, "spf_fail": "x", "unknown": 9}})
    assert h.weights == {"dmarc_fail": 2.5, "spf_fail": 3.0, "spf_softfail": 1.0}
    assert DisplayNameHeuristic(weight=7).weight == 7  # Altfeld HeuristicConfig.weight
    assert DisplayNameHeuristic(options={"weights": {"default": 200}}).weight == 5  # außerhalb 0–100: ignoriert


def test_spamhaus_pbl_counts_less_than_sbl():
    zen = TEMPLATES["spamhaus_zen"]
    assert classify(["127.0.0.10"], zen.return_codes, zen.error_codes).weights == [2.0]
    assert classify(["127.0.0.2"], zen.return_codes, zen.error_codes).weights == [None]


async def test_checker_uses_code_weight_with_list_weight_as_base():
    from app.dnsbl.checker import DnsblChecker, DnsblList
    from tests.test_dnsbl import FakeResolver

    zen = TEMPLATES["spamhaus_zen"]
    lst = DnsblList(id=1, name="ZEN", type="ip", zone="zen.test", return_codes=zen.return_codes,
                    error_codes=zen.error_codes, weight=6.0)
    fake = FakeResolver()
    fake.set("4.3.2.1.zen.test", "127.0.0.10")
    out, _ = await DnsblChecker(fake).query_one(lst, "1.2.3.4", True)
    assert out.listed and out.weight == 2.0
    fake.set("4.3.2.1.zen.test", "127.0.0.2", "127.0.0.10")  # SBL + PBL: das Stärkere zählt
    fake_resolver_cache_clear(fake)
    out, _ = await DnsblChecker(fake).query_one(lst, "1.2.3.4", True)
    assert out.weight == 6.0


def fake_resolver_cache_clear(fake) -> None:
    if hasattr(fake, "clear_cache"):
        fake.clear_cache()


def test_dnsbl_without_weight_uses_default_and_dnswl_stays_absolute():
    e = engine_with({4: []}, dnsbls=[DnsblDef(1, "Eigene", "ip", "bl.test"),
                                     DnsblDef(2, "DNSWL", "dnswl", "wl.test", weight=3)])
    ev = e.evaluate(m(), ctx(sender_ip="1.2.3.4", dnsbl=[
        DnsblOutcome(1, "Eigene", "ip", "1.2.3.4", listed=True, codes=["127.0.0.2"]),
        DnsblOutcome(2, "DNSWL", "dnswl", "1.2.3.4", listed=True, codes=["127.0.10.1"]),
    ]))
    assert ev.decision == "ham" and ev.deciding.weight is None
    assert ev.score == 5  # 5 = Standard für DNSBL ohne eigenes Gewicht


def test_score_text_lists_points_per_rule():
    e = engine_with({}, dnsbls=[DnsblDef(1, "URIBL", "uribl", "u.test", weight=4),
                                DnsblDef(2, "ZEN", "ip", "z.test", weight=2.5)])
    ev = e.evaluate(m(), ctx(sender_ip="1.2.3.4", dnsbl=[
        DnsblOutcome(1, "URIBL", "uribl", "x.test", listed=True, codes=["127.0.0.2"]),
        DnsblOutcome(2, "ZEN", "ip", "1.2.3.4", listed=True, codes=["127.0.0.10"]),
    ]))
    assert ev.is_spam
    assert ev.score_text() == "URIBL (127.0.0.2) 4 + ZEN (127.0.0.10) 2,5 = 6,5 / 5 Punkte"


def test_personal_blacklist_entry_stays_absolute():
    e = engine_with({4: [entry("rule:1", BLACK, "domain", "spam.test")]}, heuristics=[DkimHeuristic()])
    ev = e.evaluate(m("a@spam.test"), ctx())
    assert ev.is_spam and ev.absolute and ev.summary().endswith("(fester Blacklist-Eintrag).")


# ------------------------------------------------------------------ Postfach-Schwellwert, Verwaltung, DNSBL-Codes


def _alice(db):
    s = UserService(db, get_settings())
    return s.create_user("alice", "alice-passwort", actor=s.by_username("admin"))


def test_mailbox_threshold_validation_and_use(db):
    alice = _alice(db)
    svc = MailboxService(db, get_settings())
    data = {"provider": "generic", "email": "a@x.test", "host": "imap.x.test", "password": "geheim"}
    mb = svc.create(alice, dict(data))
    assert mb.score_threshold == 5
    mb = svc.update(alice, mb.id, {**data, "password": "", "score_threshold": "7,5"})
    assert mb.score_threshold == 7.5
    for bad in ("0", "abc", "1000"):
        with pytest.raises(ValidationError):
            svc.update(alice, mb.id, {**data, "password": "", "score_threshold": bad})


async def test_evaluation_uses_the_mailbox_threshold(db):
    from app.rules.message import parse_headers
    from app.services.evaluation import evaluate_message

    alice = _alice(db)
    mb = MailboxService(db, get_settings()).create(alice, {
        "provider": "gmail", "email": "a@gmail.com", "password": "geheim1234567890"})
    db.commit()
    ev, _ = await evaluate_message(db, get_settings(), alice, parse_headers(PHISH), mb, query_dnsbl=False)
    assert ev.is_spam and ev.threshold == 5
    mb.score_threshold = 100
    ev, _ = await evaluate_message(db, get_settings(), alice, parse_headers(PHISH), mb, query_dnsbl=False)
    assert not ev.is_spam and ev.threshold == 100 and ev.score > 0


def test_admin_sets_heuristic_weights(db):
    admin = UserService(db, get_settings()).by_username("admin")
    svc = AdminService(db, get_settings())
    svc.set_heuristic(admin, "auth", weights={"dmarc_fail": "4,5", "spf_fail": "", "nope": 3})
    cfg = db.get(HeuristicConfig, "auth")
    assert cfg.options["weights"] == {"dmarc_fail": 4.5}
    auth = next(h for h in svc.heuristics(admin) if h["key"] == "auth")
    assert [(w["signal"], w["value"]) for w in auth["weights"]] == [
        ("dmarc_fail", 4.5), ("spf_fail", 3.0), ("spf_softfail", 1.0)]
    assert "weights" not in auth["options"]
    svc.set_heuristic(admin, "auth", options={"dmarc_fail": True, "spf_fail": False})  # Optionen behalten Punkte
    assert db.get(HeuristicConfig, "auth").options["weights"] == {"dmarc_fail": 4.5}
    with pytest.raises(ValidationError):
        svc.set_heuristic(admin, "auth", weights={"dmarc_fail": "-1"})


def test_dnsbl_weights_from_template_and_codes_editor(db):
    admin = UserService(db, get_settings()).by_username("admin")
    svc = DnsblService(db, get_settings())
    zen = svc.create_from_template(admin, "spamhaus_zen", global_=True)
    uribl = svc.create_from_template(admin, "uribl", global_=True)
    dnswl = svc.create_from_template(admin, "dnswl", global_=True)
    assert (zen.weight, uribl.weight, dnswl.weight) == (5.0, 4.0, None)
    assert {"match": "127.0.0.10", "meaning": "PBL (ISP)", "weight": 2.0} in zen.return_codes
    assert {"match": "bit:2", "meaning": "black", "weight": 5.0} in uribl.return_codes  # URIBL black allein reicht
    svc.update(admin, uribl.id, weight="3,5", return_codes=[{"match": "bit:2", "meaning": "black", "weight": "1"}])
    assert uribl.weight == 3.5 and uribl.return_codes == [{"match": "bit:2", "meaning": "black", "weight": 1.0}]
    svc.update(admin, uribl.id, weight="")
    assert uribl.weight is None
    with pytest.raises(ValidationError):
        svc.update(admin, uribl.id, return_codes=[{"match": "bit:2", "weight": "viel"}])


# ------------------------------------------------------------------ Migration


def test_migration_fills_weights_for_existing_dnsbls(tmp_path):
    url = f"sqlite:///{tmp_path / 'alt.db'}"
    cfg = alembic_config(url)
    command.upgrade(cfg, "0002")
    con = sqlite3.connect(tmp_path / "alt.db")
    zen_codes = [{"match": "127.0.0.2", "meaning": "SBL"}, {"match": "127.0.0.10", "meaning": "PBL (ISP)"}]
    con.execute("INSERT INTO dnsbls (id, name, type, zone, return_codes, error_codes, enabled, template_key, "
                "query_txt, uri_check, queries, hits, errors, consecutive_errors, paused, blocks_public_resolvers, "
                "created_at) VALUES (1, 'ZEN', 'ip', 'zen.spamhaus.org', ?, '[]', 1, 'spamhaus_zen', 0, 0, 0, 0, 0, 0, "
                "0, 1, '2026-12-01 00:00:00')",
                (json.dumps(zen_codes),))
    con.execute("INSERT INTO dnsbls (id, name, type, zone, return_codes, error_codes, enabled, template_key, weight, "
                "query_txt, uri_check, queries, hits, errors, consecutive_errors, paused, blocks_public_resolvers, "
                "created_at) VALUES (2, 'URIBL', 'uribl', 'multi.uribl.com', ?, '[]', 1, 'uribl', 1.5, 0, 0, 0, 0, "
                "0, 0, 0, 1, '2026-12-01 00:00:00')",
                (json.dumps([{"match": "bit:2", "meaning": "black"}, {"match": "bit:8", "meaning": "red"}]),))
    con.commit()
    con.close()
    command.upgrade(cfg, "head")
    con = sqlite3.connect(tmp_path / "alt.db")
    rows = {r[0]: (r[1], json.loads(r[2])) for r in con.execute("SELECT id, weight, return_codes FROM dnsbls")}
    assert rows[1][0] == 5.0 and rows[1][1][1] == {"match": "127.0.0.10", "meaning": "PBL (ISP)", "weight": 2.0}
    assert rows[2][0] == 1.5  # eigenes Gewicht bleibt
    assert rows[2][1] == [{"match": "bit:2", "meaning": "black", "weight": 5.0}, {"match": "bit:8", "meaning": "red"}]
    con.close()


# ------------------------------------------------------------------ Oberfläche und Protokoll


def test_ui_shows_and_saves_points(db, settings):
    from fastapi.testclient import TestClient

    from app.main import create_app
    from tests.test_web import ADMIN_PW, FakeRunner, as_user

    with TestClient(create_app(settings, run_startup=False)) as c:
        c.app.state.runner = FakeRunner()
        t = as_user(c, "admin", ADMIN_PW)
        html = c.get("/admin/lists").text
        assert 'name="w_dmarc_fail" value="5"' in html and 'name="w_missing" value="1"' in html
        r = c.post("/admin/heuristics/auth", data={"csrf_token": t, "enabled": "1", "opt_dmarc_fail": "1",
                                                   "opt_spf_fail": "1", "w_dmarc_fail": "6", "w_spf_fail": "2.5"})
        assert r.status_code == 200
        db.expire_all()
        assert db.get(HeuristicConfig, "auth").options["weights"] == {"dmarc_fail": 6.0, "spf_fail": 2.5}
        assert "DMARC = fail 6 · SPF = fail 2,5 · SPF = softfail 1" in c.get("/lists?tab=heuristics").text
        r = c.post("/tester", data={"csrf_token": t, "headers": PHISH.decode(errors="replace"),
                                    "choice": "profile:gmail"})
        assert re.search(r"Punkte</dt><dd class=\"score\">[\d,]+ / 5", r.text)
        assert "(+6)" in r.text


async def test_log_shows_points_per_rule(db, monkeypatch):
    import app.services.dnsbl as dnsbl_mod
    from tests.test_dnsbl import FakeResolver
    from tests.test_processing import Env, mail

    env = Env(db, monkeypatch)
    fake = FakeResolver()
    fake.set("phish-link.test.multi.surbl.org", "127.0.0.8")
    monkeypatch.setattr(dnsbl_mod, "_resolver", fake)
    admin = UserService(db, get_settings()).by_username("admin")
    svc = DnsblService(db, get_settings(), resolver=fake)
    d = svc.create_from_template(admin, "surbl", global_=True)
    svc.set_enabled(admin, d.id, True)
    db.commit()
    mb, srv = env.mailbox()
    runner = env.runner()
    await runner.run_mailbox(mb.id)
    srv.add("INBOX", mail("info@harmlos.test", body="https://login.phish-link.test/konto"))
    assert (await runner.run_mailbox(mb.id)).moved == 1
    db.expire_all()
    entry_ = db.scalar(select(LogEntry).where(LogEntry.action == "move_spam"))
    assert entry_.message == "SURBL (127.0.0.8) 5 = 5 / 5 Punkte"
    assert db.scalar(select(Dnsbl).where(Dnsbl.id == d.id)).weight == 4.0
