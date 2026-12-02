"""rspamd-Anbindung: Urteil als Punkte, Fehler ohne Punkte, nur mit RSPAMD_URL."""
from __future__ import annotations

import dataclasses
import json

import httpx
import pytest
from sqlalchemy import select

from app.config import get_settings
from app.db.models import LogEntry
from app.rules.base import EvalContext, load_plugins
from app.rules.message import parse_headers
from app.rules.rspamd import RspamdHeuristic
from app.services import rspamd
from app.services.rspamd import RspamdResult
from tests.test_processing import env, mail  # noqa: F401  (Fixture)

load_plugins()


def fake_rspamd(monkeypatch, action="add header", score=8.2, status=200, seen=None):
    def handler(request: httpx.Request):
        if seen is not None:
            seen.append(request)
        body = {"action": action, "score": score, "required_score": 15,
                "symbols": {"BAYES_SPAM": {"score": 5.1}, "URIBL_BLACK": {"score": 3.0}, "R_DKIM_ALLOW": {"score": -0.2}}}
        return httpx.Response(status, content=json.dumps(body))

    monkeypatch.setattr(rspamd, "_client", lambda s: httpx.AsyncClient(transport=httpx.MockTransport(handler)))


@pytest.mark.parametrize("action,points", [("reject", 5.0), ("add header", 3.0), ("rewrite subject", 3.0),
                                           ("greylist", 1.0), ("no action", None)])
def test_heuristic_points(action, points):
    ctx = EvalContext(rspamd=RspamdResult(action=action, score=9, required=15, symbols=["BAYES_SPAM"]))
    hits = RspamdHeuristic().evaluate(parse_headers(b"From: a@b.test\r\n\r\n"), ctx)
    if points is None:
        assert hits == []
    else:
        (h,) = hits
        assert h.weight == points and "BAYES_SPAM" in h.reason
    assert RspamdHeuristic().evaluate(parse_headers(b"From: a@b.test\r\n\r\n"), EvalContext()) == []
    assert RspamdHeuristic().evaluate(parse_headers(b"From: a@b.test\r\n\r\n"),
                                      EvalContext(rspamd=RspamdResult(error="timeout"))) == []


async def test_check_request_and_errors(monkeypatch):
    s = dataclasses.replace(get_settings(), rspamd_url="http://rspamd:11333", rspamd_password="geheim")
    seen = []
    fake_rspamd(monkeypatch, seen=seen)
    res = await rspamd.check(s, b"From: a@b.test\r\n\r\nHallo", ip="203.0.113.5", sender="a@b.test")
    assert (res.action, res.score, res.symbols) == ("add header", 8.2, ["BAYES_SPAM", "URIBL_BLACK"])
    (req,) = seen
    assert str(req.url) == "http://rspamd:11333/checkv2" and req.headers["IP"] == "203.0.113.5"
    assert req.content.startswith(b"From: a@b.test")
    assert (await rspamd.check(s, None)).error == "Mail zu groß für rspamd"
    fake_rspamd(monkeypatch, status=500)
    assert (await rspamd.check(s, b"x")).error == "HTTP 500"
    assert await rspamd.check(get_settings(), b"x") is None  # ohne RSPAMD_URL


async def test_processing_uses_rspamd_when_configured(env, db, monkeypatch):
    seen = []
    fake_rspamd(monkeypatch, action="reject", score=20, seen=seen)
    env.set_env(RSPAMD_URL="http://rspamd:11333")
    mb, srv = env.mailbox()
    runner = env.runner()
    await runner.run_mailbox(mb.id)
    srv.add("INBOX", mail("unbekannt@irgendwo.example", "Gewinn!"))
    res = await runner.run_mailbox(mb.id)
    assert res.moved == 1 and len(seen) == 1
    db.expire_all()
    assert "rspamd" in db.scalar(select(LogEntry).where(LogEntry.action == "move_spam")).rule_label
    assert all("\\Seen" not in m.flags for m in srv.folders["Spam"].messages.values())
    env.set_env(RSPAMD_URL="")
