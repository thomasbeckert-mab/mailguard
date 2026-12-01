"""Authentication-Results mit echten Header-Formaten von Gmail, Outlook und iCloud."""
from __future__ import annotations

from app.providers.base import get_profile
from app.rules.auth import AuthHeuristic, DkimHeuristic
from app.rules.authresults import evaluate_auth, parse_auth_results
from app.rules.base import EvalContext
from app.rules.message import parse_headers
from tests.conftest import fixture_headers


def ctx_for(provider: str) -> EvalContext:
    p = get_profile(provider)
    return EvalContext(provider=p, authserv_patterns=p.authserv_patterns, allow_missing_authserv=p.allow_missing_authserv)


def summary(fixture: str, provider: str):
    p = get_profile(provider)
    return evaluate_auth(parse_headers(fixture_headers(fixture)), p.authserv_patterns, p.allow_missing_authserv)


def test_parser_handles_comments_with_semicolons():
    h = parse_auth_results(
        "mx.google.com; spf=pass (google.com: x; y; z) smtp.mailfrom=a@b.de; dkim=pass header.d=b.de"
    )
    assert h.authserv_id == "mx.google.com"
    assert [(r.method, r.result) for r in h.results] == [("spf", "pass"), ("dkim", "pass")]
    assert h.results[0].props["smtp.mailfrom"] == "a@b.de"


def test_parser_none_and_version():
    h = parse_auth_results("mail.example.org 1; none")
    assert h.authserv_id == "mail.example.org" and h.results == []


def test_gmail_pass():
    s = summary("gmail_pass.eml", "gmail")
    assert (s.spf, s.dkim, s.dmarc) == ("pass", "pass", "pass")
    assert s.authserv_id == "mx.google.com"
    assert s.trusted_headers == 1  # ARC-Authentication-Results zählt nicht


def test_gmail_injected_headers_are_ignored():
    s = summary("gmail_phish_injected.eml", "gmail")
    # oben: echter Header von Gmail (fail); darunter eingeschleust: gleicher authserv-id (pass) + fremder
    assert s.spf == "fail" and s.dmarc == "fail"
    assert s.dkim is None  # das eingeschleuste dkim=pass darf nicht übernommen werden
    assert s.trusted_headers == 1 and s.ignored_headers == 2


def test_outlook_without_authserv_id():
    s = summary("outlook_pass.eml", "outlook")
    assert (s.spf, s.dkim, s.dmarc) == ("pass", "pass", "pass")


def test_outlook_injected_header_without_authserv_is_ignored():
    s = summary("outlook_fail_injected.eml", "outlook")
    assert (s.spf, s.dkim, s.dmarc) == ("fail", "none", "fail")
    assert s.ignored_headers == 1


def test_missing_authserv_not_trusted_for_other_providers():
    # Ein Header ohne authserv-id wird bei Gmail NIE gewertet
    s = evaluate_auth(parse_headers(fixture_headers("outlook_fail_injected.eml")), ("mx.google.com",), False)
    assert s.trusted_headers == 0 and s.dmarc is None


def test_icloud_multiple_headers():
    s = summary("icloud_fail.eml", "icloud")
    assert (s.spf, s.dkim, s.dmarc) == ("softfail", "none", "fail")  # eingeschleustes dmarc=pass ignoriert
    s = summary("icloud_pass.eml", "icloud")
    assert (s.spf, s.dkim, s.dmarc) == ("pass", "pass", "pass")


def test_dkim_best_result_wins():
    m = parse_headers("Authentication-Results: mx.google.com; dkim=fail header.d=a.de; dkim=pass header.d=b.de\n\n")
    assert evaluate_auth(m, ("mx.google.com",)).dkim == "pass"


def test_auth_heuristic_hits_and_misses():
    h = AuthHeuristic()
    hits = h.evaluate(parse_headers(fixture_headers("gmail_phish_injected.eml")), ctx_for("gmail"))
    assert len(hits) == 1 and hits[0].label == "DMARC = fail"
    assert "dmarc=fail, spf=fail" in hits[0].reason and "mx.google.com" in hits[0].reason
    assert h.evaluate(parse_headers(fixture_headers("gmail_pass.eml")), ctx_for("gmail")) == []
    assert h.evaluate(parse_headers(fixture_headers("outlook_fail_injected.eml")), ctx_for("outlook"))
    # iCloud: DMARC fail greift, softfail standardmäßig nicht
    hits = h.evaluate(parse_headers(fixture_headers("icloud_fail.eml")), ctx_for("icloud"))
    assert hits and "softfail" not in hits[0].reason
    assert AuthHeuristic(options={"spf_softfail": True, "dmarc_fail": False}).evaluate(
        parse_headers(fixture_headers("icloud_fail.eml")), ctx_for("icloud")
    )[0].label == "SPF = softfail"


def test_auth_heuristic_without_trusted_header_does_nothing():
    m = parse_headers("Authentication-Results: evil.test; dmarc=fail\nFrom: a@b.test\n\n")
    assert AuthHeuristic().evaluate(m, ctx_for("gmail")) == []


def test_dkim_heuristic():
    hits = DkimHeuristic().evaluate(parse_headers(fixture_headers("icloud_fail.eml")), ctx_for("icloud"))
    assert hits and hits[0].label == "DKIM fehlt"
    assert DkimHeuristic().evaluate(parse_headers(fixture_headers("icloud_pass.eml")), ctx_for("icloud")) == []
