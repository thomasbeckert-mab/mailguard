from app.rules.message import parse_headers
from tests.conftest import fixture_headers


def test_parse_gmail_fixture():
    m = parse_headers(fixture_headers("gmail_pass.eml"))
    assert m.from_addr == "news@example.de"
    assert m.from_name == "Example Shop"
    assert m.from_domain == "example.de"
    assert m.envelope_from == "bounce@newsletter.example.de"
    assert m.envelope_domain == "newsletter.example.de"
    assert m.subject == "Ihre Bestellung ist unterwegs 📦"
    assert m.message_id == "<20261201084106.abc123@example.de>"
    assert len(m.get_all("Received")) == 3
    assert m.sender_domains == ["example.de", "newsletter.example.de"]


def test_encoded_display_name_and_subject():
    m = parse_headers(fixture_headers("icloud_fail.eml"))
    assert m.from_name == "AmazØn Kundenservice"
    assert m.subject == "Ihre Zahlung wurde abgelehnt"
    assert m.reply_to == ""


def test_body_is_ignored_and_case_normalized():
    raw = b"From: Max <MAX@Example.ORG>\r\nSubject: Hi\r\n\r\nFrom: evil@spam.test\r\n"
    m = parse_headers(raw)
    assert m.from_addr == "max@example.org"
    assert m.get_all("From") == ["Max <MAX@Example.ORG>"]


def test_multiple_from_and_missing_from():
    m = parse_headers("From: a@x.test, b@y.test\nSubject: x\n\n")
    assert m.from_addr == "a@x.test" and m.multiple_from
    m = parse_headers("Subject: ohne Absender\n\n")
    assert m.from_addr == "" and m.from_domain == ""


def test_idn_domain_to_punycode():
    m = parse_headers("From: =?UTF-8?Q?Test?= <info@bücher.de>\n\n".encode())
    assert m.from_domain == "xn--bcher-kva.de"


def test_broken_encoding_does_not_crash():
    m = parse_headers(b"From: =?UTF-8?B?!!!kaputt?= <x@y.test>\nSubject: =?bogus?Q?abc?=\n\n")
    assert m.from_addr == "x@y.test"
    assert m.subject
