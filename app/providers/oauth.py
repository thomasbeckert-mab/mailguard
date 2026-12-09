"""OAuth2 für IMAP (XOAUTH2).

- Microsoft (Outlook.com): Gerätecode-Flow – funktioniert ohne öffentliche Redirect-URL.
  Scopes: https://outlook.office.com/IMAP.AccessAsUser.All offline_access
- Google (Gmail): Authorization-Code-Flow mit PKCE, Redirect auf BASE_URL/oauth/google/callback.
  Scope: https://mail.google.com/

Tokens werden vom Aufrufer verschlüsselt gespeichert. Ein ungültiger Refresh-Token führt zu
ReauthRequired – das Postfach wird dann als "Neu anmelden erforderlich" markiert.
"""
from __future__ import annotations

import base64
import hashlib
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

import httpx

from app.config import Settings
from app.i18n import _

MS_SCOPE = "https://outlook.office.com/IMAP.AccessAsUser.All offline_access"
GOOGLE_SCOPE = "https://mail.google.com/"
GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
REFRESH_MARGIN = 300  # Sekunden vor Ablauf erneuern
HTTP_TIMEOUT = httpx.Timeout(20.0, connect=10.0)


class OAuthError(Exception):
    pass


class ReauthRequired(OAuthError):
    """Refresh-Token abgelaufen oder widerrufen – Benutzer muss sich neu anmelden."""


@dataclass
class TokenSet:
    access_token: str
    refresh_token: str | None
    expires_at: float  # Unix-Zeit

    @classmethod
    def from_response(cls, data: dict[str, Any], old_refresh: str | None = None) -> "TokenSet":
        if "access_token" not in data:
            raise OAuthError(_("Antwort ohne access_token"))
        return cls(
            access_token=data["access_token"],
            # Google schickt bei der Erneuerung meist keinen neuen Refresh-Token
            refresh_token=data.get("refresh_token") or old_refresh,
            expires_at=time.time() + int(data.get("expires_in", 3600)),
        )

    def to_credentials(self) -> dict[str, Any]:
        return {"access_token": self.access_token, "refresh_token": self.refresh_token, "expires_at": self.expires_at}

    @classmethod
    def from_credentials(cls, creds: dict[str, Any]) -> "TokenSet | None":
        if not creds.get("access_token") and not creds.get("refresh_token"):
            return None
        return cls(creds.get("access_token") or "", creds.get("refresh_token"), float(creds.get("expires_at") or 0))

    def needs_refresh(self, now: float | None = None) -> bool:
        return not self.access_token or (now or time.time()) >= self.expires_at - REFRESH_MARGIN


def _error_code(resp: httpx.Response) -> tuple[str, str]:
    try:
        data = resp.json()
    except ValueError:
        return "http_error", f"HTTP {resp.status_code}"
    return str(data.get("error", "http_error")), str(data.get("error_description", ""))[:300]


# --------------------------------------------------------------------------- Microsoft


@dataclass
class DeviceCode:
    device_code: str
    user_code: str
    verification_uri: str
    expires_at: float
    interval: int
    message: str = ""

    @property
    def seconds_left(self) -> int:
        return max(0, int(self.expires_at - time.time()))


@dataclass
class DevicePoll:
    state: str  # pending | slow_down | success | expired | declined | error
    tokens: TokenSet | None = None
    message: str = ""


class MicrosoftOAuth:
    def __init__(self, settings: Settings, http: httpx.AsyncClient | None = None):
        if not settings.ms_client_id:
            raise OAuthError(_("MS_CLIENT_ID ist nicht gesetzt – Outlook.com braucht eine App-Registrierung."))
        self.client_id = settings.ms_client_id
        self.base = f"https://login.microsoftonline.com/{settings.ms_tenant or 'consumers'}/oauth2/v2.0"
        self._http = http

    async def _post(self, url: str, data: dict) -> httpx.Response:
        if self._http is not None:
            return await self._http.post(url, data=data)
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as c:
            return await c.post(url, data=data)

    async def start_device_flow(self) -> DeviceCode:
        try:
            resp = await self._post(f"{self.base}/devicecode", {"client_id": self.client_id, "scope": MS_SCOPE})
        except httpx.HTTPError as exc:
            raise OAuthError(_("Microsoft nicht erreichbar: %(error)s", error=type(exc).__name__)) from None
        if resp.status_code != 200:
            code, desc = _error_code(resp)
            raise OAuthError(_("Gerätecode abgelehnt: %(code)s %(desc)s", code=code, desc=desc).strip())
        d = resp.json()
        return DeviceCode(
            device_code=d["device_code"],
            user_code=d["user_code"],
            verification_uri=d.get("verification_uri", "https://microsoft.com/devicelogin"),
            expires_at=time.time() + int(d.get("expires_in", 900)),
            interval=int(d.get("interval", 5)),
            message=d.get("message", ""),
        )

    async def poll_device_flow(self, device: DeviceCode) -> DevicePoll:
        if time.time() >= device.expires_at:
            return DevicePoll("expired", message=_("Der Code ist abgelaufen. Bitte neu starten."))
        try:
            resp = await self._post(
                f"{self.base}/token",
                {"grant_type": "urn:ietf:params:oauth:grant-type:device_code", "client_id": self.client_id,
                 "device_code": device.device_code},
            )
        except httpx.HTTPError as exc:
            return DevicePoll("error", message=_("Microsoft nicht erreichbar: %(error)s", error=type(exc).__name__))
        if resp.status_code == 200:
            return DevicePoll("success", TokenSet.from_response(resp.json()))
        code, desc = _error_code(resp)
        if code == "authorization_pending":
            return DevicePoll("pending")
        if code == "slow_down":
            device.interval += 5
            return DevicePoll("slow_down")
        if code in ("expired_token", "code_expired"):
            return DevicePoll("expired", message=_("Der Code ist abgelaufen. Bitte neu starten."))
        if code in ("authorization_declined", "access_denied"):
            return DevicePoll("declined", message=_("Die Anmeldung wurde abgelehnt."))
        return DevicePoll("error", message=f"{code}: {desc}")

    async def refresh(self, tokens: TokenSet) -> TokenSet:
        if not tokens.refresh_token:
            raise ReauthRequired(_("Kein Refresh-Token vorhanden."))
        try:
            resp = await self._post(
                f"{self.base}/token",
                {"grant_type": "refresh_token", "client_id": self.client_id, "refresh_token": tokens.refresh_token,
                 "scope": MS_SCOPE},
            )
        except httpx.HTTPError as exc:
            raise OAuthError(_("Microsoft nicht erreichbar: %(error)s", error=type(exc).__name__)) from None
        if resp.status_code == 200:
            return TokenSet.from_response(resp.json(), tokens.refresh_token)
        code, desc = _error_code(resp)
        if code in ("invalid_grant", "interaction_required", "consent_required", "unauthorized_client"):
            raise ReauthRequired(_("Refresh-Token ungültig (%(code)s).", code=code))
        raise OAuthError(_("Token-Erneuerung fehlgeschlagen: %(code)s", code=code))


# --------------------------------------------------------------------------- Google


class GoogleOAuth:
    def __init__(self, settings: Settings, http: httpx.AsyncClient | None = None):
        if not settings.google_oauth_enabled:
            raise OAuthError(_("GOOGLE_CLIENT_ID/GOOGLE_CLIENT_SECRET sind nicht gesetzt."))
        if not settings.base_url:
            raise OAuthError(_("Für Google-OAuth muss BASE_URL gesetzt sein."))
        self.client_id = settings.google_client_id
        self.client_secret = settings.google_client_secret
        self.redirect_uri = f"{settings.base_url}/oauth/google/callback"
        self._http = http

    async def _post(self, data: dict) -> httpx.Response:
        if self._http is not None:
            return await self._http.post(GOOGLE_TOKEN_URL, data=data)
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as c:
            return await c.post(GOOGLE_TOKEN_URL, data=data)

    def authorization_url(self, state: str, login_hint: str | None = None) -> tuple[str, str]:
        """Liefert (URL, PKCE-Verifier)."""
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        params = {
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "response_type": "code",
            "scope": GOOGLE_SCOPE,
            "access_type": "offline",
            "prompt": "consent",  # sonst kommt beim zweiten Mal kein Refresh-Token
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        if login_hint:
            params["login_hint"] = login_hint
        return f"{GOOGLE_AUTH_URL}?{urlencode(params)}", verifier

    async def exchange(self, code: str, verifier: str) -> TokenSet:
        try:
            resp = await self._post({
                "grant_type": "authorization_code", "code": code, "redirect_uri": self.redirect_uri,
                "client_id": self.client_id, "client_secret": self.client_secret, "code_verifier": verifier,
            })
        except httpx.HTTPError as exc:
            raise OAuthError(_("Google nicht erreichbar: %(error)s", error=type(exc).__name__)) from None
        if resp.status_code != 200:
            code_, desc = _error_code(resp)
            raise OAuthError(_("Google-Anmeldung fehlgeschlagen: %(code_)s %(desc)s", code_=code_, desc=desc).strip())
        tokens = TokenSet.from_response(resp.json())
        if not tokens.refresh_token:
            raise OAuthError(_("Google hat keinen Refresh-Token geliefert. Zugriff unter myaccount.google.com "
                             "entfernen und erneut anmelden."))
        return tokens

    async def refresh(self, tokens: TokenSet) -> TokenSet:
        if not tokens.refresh_token:
            raise ReauthRequired(_("Kein Refresh-Token vorhanden."))
        try:
            resp = await self._post({
                "grant_type": "refresh_token", "refresh_token": tokens.refresh_token,
                "client_id": self.client_id, "client_secret": self.client_secret,
            })
        except httpx.HTTPError as exc:
            raise OAuthError(_("Google nicht erreichbar: %(error)s", error=type(exc).__name__)) from None
        if resp.status_code == 200:
            return TokenSet.from_response(resp.json(), tokens.refresh_token)
        code, _x = _error_code(resp)
        if code in ("invalid_grant", "unauthorized_client"):
            raise ReauthRequired(_("Refresh-Token ungültig (%(code)s). Im Testmodus der Google-App laufen Tokens nach 7 Tagen ab.", code=code))
        raise OAuthError(_("Token-Erneuerung fehlgeschlagen: %(code)s", code=code))


# --------------------------------------------------------------------------- Zwischenspeicher


class PendingStore:
    """Kurzlebige Zustände (Gerätecodes, PKCE-Verifier) im Speicher, mit Ablaufzeit."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._data: dict[str, tuple[float, Any]] = {}

    def put(self, key: str, value: Any, ttl: float) -> None:
        with self._lock:
            self._purge()
            self._data[key] = (time.time() + ttl, value)

    def get(self, key: str) -> Any:
        with self._lock:
            item = self._data.get(key)
            if not item or item[0] < time.time():
                self._data.pop(key, None)
                return None
            return item[1]

    def pop(self, key: str) -> Any:
        with self._lock:
            item = self._data.pop(key, None)
        return item[1] if item and item[0] >= time.time() else None

    def _purge(self) -> None:
        now = time.time()
        for k in [k for k, (exp, _) in self._data.items() if exp < now]:
            del self._data[k]


pending = PendingStore()


def oauth_client(provider: str, settings: Settings, http: httpx.AsyncClient | None = None):
    if provider == "outlook":
        return MicrosoftOAuth(settings, http)
    if provider == "gmail":
        return GoogleOAuth(settings, http)
    raise OAuthError(_("Kein OAuth2 für Anbieter %(provider)s", provider=provider))
