"""Anhang-Regeln aus der BODYSTRUCTURE (ohne den Inhalt zu laden)."""
from __future__ import annotations

import base64
import struct
from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

import pytest
from imapclient.response_parser import parse_fetch_response
from sqlalchemy import select

from app.db.models import LogEntry
from app.imap import bodystructure as bs
from app.rules.attachments import AttachmentHeuristic
from app.rules.base import EvalContext, load_plugins
from app.rules.message import parse_headers
from tests.test_processing import env  # noqa: F401  (Fixture)

load_plugins()


def zip_bytes(encrypted: bool) -> bytes:
    flags = 0x0001 if encrypted else 0x0000
    return b"PK\x03\x04" + struct.pack("<HHHHHIIIHH", 20, flags, 8, 0, 0, 0, 10, 10, 5, 0) + b"a.txt" + b"x" * 40


def mail_with(*files: tuple[str, bytes, str], sender="rechnung@firma.example") -> bytes:
    m = MIMEMultipart()
    m["From"], m["To"], m["Subject"], m["Message-ID"] = sender, "user@example.test", "Ihre Rechnung", f"<{abs(hash(files))}@x>"
    m.attach(MIMEText("Siehe Anhang", "plain", "utf-8"))
    for name, data, ctype in files:
        part = MIMEApplication(data, _subtype=ctype)
        part.add_header("Content-Disposition", "attachment", filename=name)
        m.attach(part)
    return m.as_bytes()


def test_parse_imapclient_structure_with_rfc2231_and_text_parts():
    raw = (b'1 (UID 7 BODYSTRUCTURE (("TEXT" "PLAIN" ("CHARSET" "utf-8") NIL NIL "7BIT" 12 1 NIL NIL NIL NIL)'
           b'("TEXT" "HTML" ("CHARSET" "utf-8") NIL NIL "BASE64" 90 2 NIL ("ATTACHMENT" ("FILENAME" "login.html")) NIL NIL)'
           b'(("APPLICATION" "OCTET-STREAM" ("NAME" "x") NIL NIL "BASE64" 400 NIL '
           b'("ATTACHMENT" ("FILENAME*" "utf-8\'\'Rechnung%20M%C3%A4rz.pdf.exe")) NIL NIL) "MIXED" NIL NIL NIL NIL)'
           b' "MIXED" ("BOUNDARY" "x") NIL NIL NIL))')
    structure = parse_fetch_response([raw])[7][b"BODYSTRUCTURE"]
    parts = bs.parse(structure)
    assert [(p.part, p.ctype, p.filename) for p in parts] == [
        ("1", "text/plain", None), ("2", "text/html", "login.html"),
        ("3.1", "application/octet-stream", "Rechnung März.pdf.exe")]
    assert [p.extension for p in bs.attachments(parts)] == ["html", "exe"]


def test_zip_encryption_flag():
    for enc in (True, False):
        data = zip_bytes(enc)
        assert bs.zip_encrypted(base64.encodebytes(data)[:200], "base64") is enc
        assert bs.zip_encrypted(data, "binary") is enc
    assert bs.zip_encrypted(b"kein zip", "7bit") is None


@pytest.mark.parametrize("files,label,points", [
    ([("Rechnung.pdf.exe", b"MZ", "octet-stream")], "Anhang: Programm oder Skript", 5.0),
    ([("Lieferschein.iso", b"x", "octet-stream")], "Anhang: Datenträger-Abbild", 5.0),
    ([("Angebot.xlsm", b"x", "octet-stream")], "Anhang: Office-Datei mit Makros", 4.0),
    ([("Zahlung.html", b"<html>", "octet-stream")], "Anhang: HTML-/SVG-Datei", 3.0),
    ([("Daten.zip", zip_bytes(True), "zip")], "Anhang: verschlüsseltes ZIP", 4.0),
    ([("Daten.zip", zip_bytes(False), "zip"), ("Rechnung.pdf", b"%PDF", "pdf")], None, 0),
])
def test_heuristic_from_full_mail(files, label, points):
    raw = mail_with(*files)
    msg = parse_headers(raw)
    msg.attachments = bs.attachments(bs.from_message(raw))
    hits = AttachmentHeuristic().evaluate(msg, EvalContext())
    if label is None:
        assert hits == []
    else:
        (h,) = hits
        assert (h.label, h.weight) == (label, points)


def test_unknown_structure_is_no_hit():
    msg = parse_headers(b"From: a@b.test\r\nSubject: x\r\n\r\n")
    assert msg.attachments is None and AttachmentHeuristic().evaluate(msg, EvalContext()) == []


async def test_processing_reads_structure_not_content(env, db):
    mb, srv = env.mailbox()
    runner = env.runner()
    await runner.run_mailbox(mb.id)
    srv.add("INBOX", mail_with(("Rechnung.pdf.exe", b"MZ" * 50, "octet-stream")))
    srv.add("INBOX", mail_with(("Archiv.zip", zip_bytes(True), "zip"), sender="kunde@shop.example"))
    srv.add("INBOX", mail_with(("Foto.jpg", b"\xff\xd8", "octet-stream"), sender="oma@familie.example"))
    srv.commands.clear()
    res = await runner.run_mailbox(mb.id)
    assert res.moved == 1  # .exe = 5 Punkte; verschlüsseltes ZIP allein 4 < 5
    db.expire_all()
    entry = db.scalar(select(LogEntry).where(LogEntry.action == "move_spam"))
    assert "Anhang" in (entry.rule_label or "")
    # Kein ganzer Inhalt geladen: nur Header, Struktur und der Kopf des ZIP-Teils
    fetches = [c for c in srv.commands if c.startswith("FETCH")]
    assert any("BODYSTRUCTURE" in c for c in fetches)
    assert not any("BODY.PEEK[TEXT]" in c or c.endswith("RFC822") for c in fetches)
    part_fetches = [c for c in fetches if "BODY.PEEK[2]<0." in c]
    assert len(part_fetches) == 1  # nur für das ZIP
    assert all("\\Seen" not in m.flags for m in srv.folders["INBOX"].messages.values())


async def test_rule_tester_sees_attachments(db):
    from app.db.models import User
    from app.config import get_settings
    from app.services.tester import run_test

    admin = db.scalar(select(User).where(User.username == "admin"))
    raw = mail_with(("Rechnung.pdf.exe", b"MZ", "octet-stream")).decode()
    out = await run_test(db, get_settings(), admin, raw, None, live_dnsbl=False)
    assert any(h.ref == "heuristic:attachments" for h in out.evaluation.hits)
