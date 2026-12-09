"""CardDAV-Adressbücher lesen (RFC 6352) – für die Whitelist aus Kontakten.

Ablauf: Ist die angegebene Adresse selbst ein Adressbuch, wird es direkt gelesen. Sonst wird sie als
Server-Adresse aufgefasst und das Adressbuch gesucht (current-user-principal → addressbook-home-set →
Adressbücher). Alle Adressbücher werden per REPORT addressbook-query abgefragt, aus den vCards zählen nur
die E-Mail-Adressen. Nur HTTPS, Weiterleitungen nur auf HTTPS (Zugangsdaten gehen mit, auch zu
iClouds pXX-Servern), Antworten höchstens 20 MB.
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

import httpx

from app.config import VERSION
from app.i18n import _
from app.lists.fetch import FetchError, check_url

DAV = "DAV:"
CARD = "urn:ietf:params:xml:ns:carddav"
NS = {"d": DAV, "c": CARD}
MAX_BYTES = 20 * 1024 * 1024
MAX_REDIRECTS = 5
MAX_BOOKS = 20
TIMEOUT = 30.0

PROPFIND_DISCOVERY = (b'<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:" '
                      b'xmlns:c="urn:ietf:params:xml:ns:carddav"><d:prop><d:resourcetype/>'
                      b'<d:current-user-principal/><c:addressbook-home-set/></d:prop></d:propfind>')
PROPFIND_BOOKS = (b'<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="DAV:"><d:prop><d:resourcetype/>'
                  b'<d:displayname/></d:prop></d:propfind>')
REPORT_QUERY = (b'<?xml version="1.0" encoding="utf-8"?><c:addressbook-query xmlns:d="DAV:" '
                b'xmlns:c="urn:ietf:params:xml:ns:carddav"><d:prop><c:address-data>'
                b'<c:prop name="EMAIL"/></c:address-data></d:prop></c:addressbook-query>')

_EMAIL_LINE = re.compile(r"^(?:[\w-]+\.)?EMAIL(?:;[^:]*)?:(.+)$", re.IGNORECASE)


@dataclass
class CardDavResult:
    emails: list[str]
    books: int


def emails_from_vcards(text: str) -> list[str]:
    """E-Mail-Adressen aus vCard-Text (auch mit gefalteten Zeilen und item1.EMAIL;TYPE=…)."""
    unfolded = re.sub(r"\r?\n[ \t]", "", text)
    out = []
    for line in unfolded.splitlines():
        m = _EMAIL_LINE.match(line.strip())
        if m:
            value = m.group(1).strip().strip("<>").removeprefix("mailto:").strip()
            if "@" in value and " " not in value:
                out.append(value.lower())
    return out


def _parse(content: bytes) -> ET.Element:
    try:
        return ET.fromstring(content)
    except ET.ParseError as exc:
        raise FetchError(_("Antwort des Servers nicht lesbar (%(exc)s).", exc=exc)) from None


class _Dav:
    def __init__(self, client: httpx.AsyncClient):
        self.client = client

    async def request(self, method: str, url: str, body: bytes, depth: str) -> tuple[str, bytes]:
        headers = {"Depth": depth, "Content-Type": "application/xml; charset=utf-8"}
        for _x in range(MAX_REDIRECTS + 1):
            check_url(url)
            async with self.client.stream(method, url, content=body, headers=headers) as resp:
                if resp.status_code in (301, 302, 303, 307, 308):
                    loc = resp.headers.get("location")
                    if not loc:
                        raise FetchError(_("Weiterleitung ohne Ziel."))
                    url = urljoin(url, loc)
                    continue
                if resp.status_code == 401:
                    raise FetchError(_("Anmeldung abgelehnt – Benutzername oder (App-)Passwort prüfen."))
                if resp.status_code not in (200, 207):
                    raise FetchError(_("Server antwortete mit HTTP %(status_code)s.", status_code=resp.status_code))
                data = b""
                async for chunk in resp.aiter_bytes():
                    data += chunk
                    if len(data) > MAX_BYTES:
                        raise FetchError(_("Antwort größer als 20 MB."))
                return url, data
        raise FetchError(_("Zu viele Weiterleitungen."))


def _responses(root: ET.Element):
    for r in root.findall("d:response", NS):
        href = (r.findtext("d:href", default="", namespaces=NS) or "").strip()
        props = [p for ps in r.findall("d:propstat", NS) if "200" in (ps.findtext("d:status", "", NS) or "")
                 for p in ps.findall("d:prop", NS)]
        yield href, props


def _is_book(props) -> bool:
    return any(p.find("d:resourcetype/c:addressbook", NS) is not None for p in props)


def _href_of(props, path: str) -> str | None:
    for p in props:
        el = p.find(path, NS)
        if el is not None:
            text = el.findtext("d:href", default="", namespaces=NS).strip()
            if text:
                return text
    return None


async def fetch_contacts(url: str, username: str, password: str, *, client: httpx.AsyncClient | None = None
                         ) -> CardDavResult:
    url = check_url(url)
    own = client is None
    client = client or httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=False,
                                         headers={"User-Agent": f"mailguard/{VERSION} (CardDAV)"})
    client.auth = httpx.BasicAuth(username, password)
    dav = _Dav(client)
    try:
        books = await _find_books(dav, url)
        if not books:
            raise FetchError(_("Kein Adressbuch gefunden – bitte die Adresse des Adressbuchs angeben."))
        emails: list[str] = []
        for book in books[:MAX_BOOKS]:
            _x, content = await dav.request("REPORT", book, REPORT_QUERY, "1")
            root = _parse(content)
            for data in root.iter(f"{{{CARD}}}address-data"):
                emails.extend(emails_from_vcards(data.text or ""))
        return CardDavResult(list(dict.fromkeys(emails)), min(len(books), MAX_BOOKS))
    except httpx.HTTPError as exc:
        raise FetchError(_("Verbindung fehlgeschlagen (%(error)s).", error=type(exc).__name__)) from None
    finally:
        if own:
            await client.aclose()


async def _find_books(dav: _Dav, url: str) -> list[str]:
    final, content = await dav.request("PROPFIND", url, PROPFIND_DISCOVERY, "0")
    responses = list(_responses(_parse(content)))
    if any(_is_book(props) for _x, props in responses):
        return [final]
    home = next((h for _x, props in responses if (h := _href_of(props, "c:addressbook-home-set"))), None)
    if home is None:
        principal = next((h for _x, props in responses if (h := _href_of(props, "d:current-user-principal"))), None)
        if principal is None:
            return []
        p_url, content = await dav.request("PROPFIND", urljoin(final, principal), PROPFIND_DISCOVERY, "0")
        home = next((h for _x, props in _responses(_parse(content))
                     if (h := _href_of(props, "c:addressbook-home-set"))), None)
        final = p_url
        if home is None:
            return []
    home_url = urljoin(final, home)
    h_final, content = await dav.request("PROPFIND", home_url, PROPFIND_BOOKS, "1")
    books = [urljoin(h_final, href) for href, props in _responses(_parse(content)) if _is_book(props)]
    return [b for b in books if urlsplit(b).scheme == "https"]
