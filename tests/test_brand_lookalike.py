"""Gefälschter Anzeigename und ähnliche Domains: Treffer und Nicht-Treffer."""
from __future__ import annotations

import pytest

from app.rules.base import EvalContext
from app.rules.brands import default_brand_defs
from app.rules.confusables import levenshtein, registrable_domain, skeleton
from app.rules.display_name import DisplayNameHeuristic
from app.rules.lookalike import LookalikeHeuristic
from app.rules.message import parse_headers
from tests.conftest import fixture_headers

CTX = EvalContext(brands=default_brand_defs())


def msg(from_header: str):
    return parse_headers(f"From: {from_header}\nSubject: x\n\n".encode())


def lookalike(domain: str):
    return LookalikeHeuristic().evaluate(msg(f"x@{domain}"), EvalContext(brands=default_brand_defs()))


@pytest.mark.parametrize(
    "domain",
    [
        "paypal.de", "paypal.com", "mail.paypal.de", "amazon.de", "marketplace.amazon.de", "sparkasse.de",
        "sparkasse-koelnbonn.de", "volksbank-mittelhessen.de", "dhl.de", "telekom.de", "t-online.de",
        "apple.com", "icloud.com", "microsoft.com", "example.de", "gmx.de", "web.de", "stadtwerke-musterstadt.de",
        "verein-musterstadt.de", "dpd.de",
    ],
)
def test_lookalike_no_hit(domain):
    assert lookalike(domain) == []


@pytest.mark.parametrize(
    "domain,needle",
    [
        ("paypa1.de", "Ziffer 1 statt l"),
        ("paypa1-secure.top", "enthält"),
        ("paypal-secure.top", "enthält"),
        ("arnazon.de", "rn statt m"),
        ("amaz0n.de", "Ziffer 0 statt o"),
        ("amaz0n-konto.shop", "enthält"),
        ("amazom.de", "Tippfehler"),
        ("paypla.com", "Tippfehler"),
        ("micros0ft.com", "Ziffer 0"),
        ("paypal.com.konto-check.top", "Subdomain"),
        ("sparkasse.de.login-sicher.info", "Subdomain"),
    ],
)
def test_lookalike_hit(domain, needle):
    hits = lookalike(domain)
    assert hits, domain
    assert needle in hits[0].reason


def test_lookalike_idn_homoglyph_punycode():
    fake = "раypal.com"  # erste beiden Buchstaben kyrillisch
    puny = fake.encode("idna").decode()
    assert puny.startswith("xn--")
    hits = lookalike(puny)
    assert hits and "IDN/Punycode" in hits[0].reason


def test_lookalike_checks_envelope_domain_too():
    m = parse_headers(b"From: Shop <news@example.de>\nReturn-Path: <bounce@paypa1.de>\n\n")
    assert LookalikeHeuristic().evaluate(m, CTX)


def test_lookalike_extra_domains():
    h = LookalikeHeuristic(options={"extra_domains": ["meinebank.de"]})
    assert h.evaluate(msg("x@meinebamk.de"), EvalContext(brands=[]))
    assert h.evaluate(msg("x@meinebank.de"), EvalContext(brands=[])) == []


@pytest.mark.parametrize(
    "header",
    [
        '"PayPal" <service@paypal.de>',
        '"PayPal Deutschland" <service@mail.paypal.de>',
        '"Sparkasse KölnBonn" <info@sparkasse-koelnbonn.de>',
        '"Amazon.de" <versandbestaetigung@amazon.de>',
        '"Max Mustermann" <max@example.de>',
        '"Telekom" <rechnung@telekom-dienste.de>',
        '"Microsoft-Konto" <account-security-noreply@accountprotection.microsoft.com>',
        "news@example.de",
    ],
)
def test_display_name_no_hit(header):
    assert DisplayNameHeuristic().evaluate(msg(header), CTX) == []


@pytest.mark.parametrize(
    "header,brand",
    [
        ('"PayPal" <service@paypa1-secure.top>', "PayPal"),
        ('"PayPal Service" <info@kontohilfe.click>', "PayPal"),
        ('"PayPaI" <x@evil.test>', "PayPal"),  # großes I statt l
        ('"Amaz0n Kundenservice" <x@evil.test>', "Amazon"),
        ('"DHL Paket" <info@dhl-zustellung.click>', "DHL"),
        ('"Ihre Sparkasse" <alert@sicher-banking.info>', "Sparkasse"),
        ('"service@paypal.de" <x@evil.test>', "PayPal"),
    ],
)
def test_display_name_hit(header, brand):
    hits = DisplayNameHeuristic().evaluate(msg(header), CTX)
    assert hits and f"„{brand}“" in hits[0].reason


def test_display_name_icloud_fixture_with_special_char():
    hits = DisplayNameHeuristic().evaluate(parse_headers(fixture_headers("icloud_fail.eml")), CTX)
    assert hits and "Amazon" in hits[0].reason


def test_helpers():
    assert skeleton("PayPa1") == skeleton("paypal")
    assert registrable_domain("a.b.example.co.uk") == "example.co.uk"
    assert levenshtein("paypal", "paypla") == 1  # Vertauschung
    assert levenshtein("amazon", "amazom") == 1
    assert levenshtein("kitten", "sitting", limit=5) == 3
