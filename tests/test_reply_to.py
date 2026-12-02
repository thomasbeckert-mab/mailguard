"""Heuristik „Antwortadresse weicht ab“."""
from __future__ import annotations

import pytest

from app.rules.base import EvalContext, load_plugins
from app.rules.message import parse_headers
from app.rules.reply_to import ReplyToHeuristic

load_plugins()


def hits(from_, reply):
    msg = parse_headers(f"From: {from_}\r\n" + (f"Reply-To: {reply}\r\n" if reply else "") + "Subject: x\r\n\r\n")
    return ReplyToHeuristic().evaluate(msg, EvalContext())


@pytest.mark.parametrize("from_,reply,expected", [
    ("rechnung@firma.example", "firma.buchhaltung@gmail.com", ("Antworten an Freemail-Adresse", 3.0)),
    ("news@shop.example", "support@helpdesk.example", ("Antwortadresse weicht ab", 1.0)),
    ("news@mail.shop.example", "service@shop.example", None),  # gleiche registrierbare Domain
    ("a@shop.co.uk", "b@other.shop.co.uk", None),
    ("privat@gmail.com", "privat@gmx.de", ("Antwortadresse weicht ab", 1.0)),  # beide Freemail
    ("a@firma.example", None, None),
    ("a@firma.example", "kaputt", None),
])
def test_reply_to(from_, reply, expected):
    res = hits(from_, reply)
    if expected is None:
        assert res == []
    else:
        (h,) = res
        assert (h.label, h.weight) == expected and h.ref == "heuristic:reply_to"


def test_registered_and_seeded(db):
    from app.db.models import HeuristicConfig
    from app.rules.base import HEURISTICS

    assert "reply_to" in HEURISTICS
    assert db.get(HeuristicConfig, "reply_to") is not None
