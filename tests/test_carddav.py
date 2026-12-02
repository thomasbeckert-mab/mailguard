"""CardDAV-Kontakte als Whitelist-Abo."""
from __future__ import annotations

import httpx
import pytest
from sqlalchemy import select

from app.config import get_settings
from app.db.models import Subscription, SubscriptionEntry
from app.lists import carddav
from app.lists.fetch import FetchError
from app.services.subscriptions import SubscriptionService
from tests.test_web import as_user, data, web  # noqa: F401  (Fixtures)

VCARDS = [
    "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Oma\r\nEMAIL;TYPE=home:Oma@Familie.example\r\nEND:VCARD\r\n",
    "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Verein\r\nitem1.EMAIL;type=INTERNET;type=pref:vorstand@verein.exa\r\n mple\r\n"
    "EMAIL:mailto:kasse@verein.example\r\nEND:VCARD\r\n",
    "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Ohne Mail\r\nTEL:123\r\nEND:VCARD\r\n",
]


def multistatus(*responses: str) -> bytes:
    return ('<?xml version="1.0"?><d:multistatus xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:carddav">'
            + "".join(responses) + "</d:multistatus>").encode()


def resp(href: str, prop: str) -> str:
    return (f"<d:response><d:href>{href}</d:href><d:propstat><d:prop>{prop}</d:prop>"
            "<d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>")


def server(requests: list, *, password="app-pw", direct=False):
    """Nextcloud-ähnlich: Wurzel -> Principal -> Home -> zwei Adressbücher (eins leer)."""
    def handler(req: httpx.Request):
        requests.append(req)
        if req.headers.get("authorization") != httpx.BasicAuth("thomas", password)._auth_header:
            return httpx.Response(401)
        path, method = req.url.path, req.method
        if method == "PROPFIND" and path == "/remote.php/dav":
            return httpx.Response(207, content=multistatus(resp(path, "<d:resourcetype><d:collection/></d:resourcetype>"
                "<d:current-user-principal><d:href>/remote.php/dav/principals/users/thomas/</d:href></d:current-user-principal>")))
        if method == "PROPFIND" and path.startswith("/remote.php/dav/principals"):
            return httpx.Response(207, content=multistatus(resp(path,
                "<c:addressbook-home-set><d:href>/remote.php/dav/addressbooks/users/thomas/</d:href></c:addressbook-home-set>")))
        if method == "PROPFIND" and path == "/remote.php/dav/addressbooks/users/thomas/":
            return httpx.Response(207, content=multistatus(
                resp(path, "<d:resourcetype><d:collection/></d:resourcetype>"),
                resp(path + "contacts/", "<d:resourcetype><d:collection/><c:addressbook/></d:resourcetype>"),
                resp(path + "leer/", "<d:resourcetype><d:collection/><c:addressbook/></d:resourcetype>")))
        if method == "PROPFIND" and path.endswith("/contacts/"):  # direkt angegeben
            return httpx.Response(207, content=multistatus(resp(path,
                "<d:resourcetype><d:collection/><c:addressbook/></d:resourcetype>")))
        if method == "REPORT" and path.endswith("/contacts/"):
            assert b"addressbook-query" in req.content and req.headers["depth"] == "1"
            cards = "".join(resp(f"{path}{i}.vcf", f"<c:address-data>{v}</c:address-data>") for i, v in enumerate(VCARDS))
            return httpx.Response(207, content=multistatus(cards))
        if method == "REPORT" and path.endswith("/leer/"):
            return httpx.Response(207, content=multistatus())
        return httpx.Response(404)
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def test_emails_from_vcards():
    assert carddav.emails_from_vcards("".join(VCARDS)) == [
        "oma@familie.example", "vorstand@verein.example", "kasse@verein.example"]


async def test_discovery_from_server_root():
    reqs = []
    res = await carddav.fetch_contacts("https://cloud.example/remote.php/dav", "thomas", "app-pw", client=server(reqs))
    assert res.books == 2 and sorted(res.emails) == ["kasse@verein.example", "oma@familie.example",
                                                      "vorstand@verein.example"]


async def test_direct_addressbook_and_errors():
    reqs = []
    url = "https://cloud.example/remote.php/dav/addressbooks/users/thomas/contacts/"
    res = await carddav.fetch_contacts(url, "thomas", "app-pw", client=server(reqs))
    assert res.books == 1 and len(res.emails) == 3
    with pytest.raises(FetchError, match="Anmeldung abgelehnt"):
        await carddav.fetch_contacts(url, "thomas", "falsch", client=server([]))
    with pytest.raises(FetchError, match="HTTPS"):
        await carddav.fetch_contacts("http://cloud.example/dav", "thomas", "app-pw", client=server([]))


async def test_subscription_refresh_whitelists_contacts(db, data):
    reqs = []
    svc = SubscriptionService(db, get_settings(), http=server(reqs))
    sub = svc.create_carddav(data["alice"], name="Kontakte", url="https://cloud.example/remote.php/dav",
                             username="thomas", password="app-pw")
    db.commit()
    assert "app-pw" not in (sub.auth_enc or "") and sub.kind == "white" and sub.format == "carddav"
    out = await svc.refresh(sub)
    db.commit()
    assert out.status == "ok" and "3 Einträge" in out.message and "2 Adressbüchern" in out.message
    values = set(db.scalars(select(SubscriptionEntry.value).where(SubscriptionEntry.subscription_id == sub.id)))
    assert values == {"oma@familie.example", "vorstand@verein.example", "kasse@verein.example"}
    # Engine: Kontakt ist auf der Whitelist
    from app.rules.engine import RuleEngine, ScoreStrategy
    from app.rules.loader import context_for, ruleset_cache
    from app.rules.message import parse_headers

    ruleset_cache.invalidate()
    rs = ruleset_cache.get(db, data["alice"])
    ev = RuleEngine(rs, ScoreStrategy(None)).evaluate(parse_headers(b"From: Oma@familie.example\r\n\r\n"),
                                                     context_for(None, rs))
    assert ev.whitelisted


def test_web_form_never_echoes_password(web, data, db, monkeypatch):
    c, _ = web
    t = as_user(c, "alice", "alice-passwort")
    assert "Kontakte als Whitelist (CardDAV)" in c.get("/subscriptions").text
    r = c.post("/subscriptions/carddav", data={"csrf_token": t, "name": "K", "url": "http://unsicher.example",
                                               "username": "thomas", "password": "super-geheim-123"})
    assert r.status_code == 400 and "super-geheim-123" not in r.text and "HTTPS" in r.text
    r = c.post("/subscriptions/carddav", data={"csrf_token": t, "name": "K", "url": "https://cloud.example/dav",
                                               "username": "", "password": ""})
    assert r.status_code == 400
    assert db.scalar(select(Subscription).where(Subscription.format == "carddav")) is None
