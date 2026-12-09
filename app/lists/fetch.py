"""Abruf abonnierter Listen: nur HTTPS, ETag/Last-Modified, Größenlimit, Timeout."""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

import httpx

from app.config import VERSION
from app.i18n import _

MAX_BYTES = 50 * 1024 * 1024
TIMEOUT = httpx.Timeout(30.0, connect=10.0)
MAX_REDIRECTS = 5
USER_AGENT = f"mailguard/{VERSION} (list subscription)"


class FetchError(Exception):
    pass


@dataclass
class FetchResult:
    not_modified: bool
    content: bytes = b""
    etag: str | None = None
    last_modified: str | None = None
    final_url: str | None = None


def check_url(url: str) -> str:
    url = (url or "").strip()
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise FetchError(_("Nur HTTPS-Adressen sind erlaubt."))
    if not parts.hostname:
        raise FetchError(_("Ungültige Adresse."))
    if parts.username or parts.password:
        raise FetchError(_("Zugangsdaten in der Adresse sind nicht erlaubt."))
    return url


async def fetch_list(
    url: str,
    etag: str | None = None,
    last_modified: str | None = None,
    *,
    max_bytes: int = MAX_BYTES,
    client: httpx.AsyncClient | None = None,
) -> FetchResult:
    url = check_url(url)
    headers = {"User-Agent": USER_AGENT, "Accept": "text/plain, text/csv, application/json, */*;q=0.5"}
    if etag:
        headers["If-None-Match"] = etag
    if last_modified:
        headers["If-Modified-Since"] = last_modified
    own = client is None
    client = client or httpx.AsyncClient(timeout=TIMEOUT, follow_redirects=False)
    try:
        for _x in range(MAX_REDIRECTS + 1):
            try:
                async with client.stream("GET", url, headers=headers) as resp:
                    if resp.status_code in (301, 302, 303, 307, 308):
                        location = resp.headers.get("location")
                        if not location:
                            raise FetchError(_("Weiterleitung ohne Ziel."))
                        url = check_url(urljoin(url, location))  # auch Weiterleitungen nur per HTTPS
                        continue
                    if resp.status_code == 304:
                        return FetchResult(not_modified=True, etag=etag, last_modified=last_modified, final_url=url)
                    if resp.status_code != 200:
                        raise FetchError(_("Server antwortet mit HTTP %(status_code)s.", status_code=resp.status_code))
                    length = resp.headers.get("content-length")
                    if length and length.isdigit() and int(length) > max_bytes:
                        raise FetchError(_("Liste ist größer als %(v)s MB.", v=max_bytes // (1024 * 1024)))
                    chunks, size = [], 0
                    async for chunk in resp.aiter_bytes():
                        size += len(chunk)
                        if size > max_bytes:  # zählt entpackte Bytes – schützt auch vor gzip-Bomben
                            raise FetchError(_("Liste ist größer als %(v)s MB.", v=max_bytes // (1024 * 1024)))
                        chunks.append(chunk)
                    return FetchResult(
                        not_modified=False,
                        content=b"".join(chunks),
                        etag=resp.headers.get("etag"),
                        last_modified=resp.headers.get("last-modified"),
                        final_url=url,
                    )
            except httpx.TimeoutException:
                raise FetchError(_("Zeitüberschreitung beim Abruf.")) from None
            except httpx.HTTPError as exc:
                raise FetchError(_("Abruf fehlgeschlagen: %(error)s", error=type(exc).__name__)) from None
        raise FetchError(_("Zu viele Weiterleitungen."))
    finally:
        if own:
            await client.aclose()
