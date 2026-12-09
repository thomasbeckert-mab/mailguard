"""OIDC-Anmeldung (Authorization Code + PKCE), z. B. Authentik oder Authelia."""
from __future__ import annotations

import base64
import hashlib
import secrets
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

import httpx

from app.config import Settings
from app.i18n import _


class OIDCError(Exception):
    pass


@dataclass
class OIDCIdentity:
    sub: str
    username: str
    email: str | None


class OIDCClient:
    def __init__(self, settings: Settings, http: httpx.AsyncClient | None = None):
        if not settings.oidc_enabled:
            raise OIDCError(_("OIDC ist nicht konfiguriert"))
        if not settings.base_url:
            raise OIDCError(_("Für OIDC muss BASE_URL gesetzt sein"))
        self.settings = settings
        self._http = http
        self._meta: dict[str, Any] | None = None
        self._meta_at = 0.0

    @property
    def redirect_uri(self) -> str:
        return f"{self.settings.base_url}/auth/oidc/callback"

    async def _client(self) -> httpx.AsyncClient:
        return self._http or httpx.AsyncClient(timeout=10)

    async def metadata(self) -> dict[str, Any]:
        if self._meta and time.time() - self._meta_at < 3600:
            return self._meta
        issuer = self.settings.oidc_issuer.rstrip("/")  # type: ignore[union-attr]
        client = await self._client()
        try:
            resp = await client.get(f"{issuer}/.well-known/openid-configuration")
            resp.raise_for_status()
            self._meta = resp.json()
            self._meta_at = time.time()
        finally:
            if self._http is None:
                await client.aclose()
        return self._meta

    async def authorization_url(self) -> tuple[str, dict[str, str]]:
        """Liefert die Weiterleitungs-URL und den Zustand, der in einem Cookie landet."""
        meta = await self.metadata()
        state = secrets.token_urlsafe(24)
        nonce = secrets.token_urlsafe(24)
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        params = {
            "response_type": "code",
            "client_id": self.settings.oidc_client_id,
            "redirect_uri": self.redirect_uri,
            "scope": "openid email profile",
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        return f"{meta['authorization_endpoint']}?{urlencode(params)}", {
            "state": state,
            "nonce": nonce,
            "verifier": verifier,
        }

    async def exchange(self, code: str, state: str, saved: dict[str, str]) -> OIDCIdentity:
        if not saved or not secrets.compare_digest(state or "", saved.get("state", "")):
            raise OIDCError(_("Ungültiger OIDC-Status"))
        meta = await self.metadata()
        client = await self._client()
        try:
            data = {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": self.redirect_uri,
                "client_id": self.settings.oidc_client_id,
                "code_verifier": saved["verifier"],
            }
            if self.settings.oidc_client_secret:
                data["client_secret"] = self.settings.oidc_client_secret
            tok = await client.post(meta["token_endpoint"], data=data)
            if tok.status_code != 200:
                raise OIDCError(_("Token-Abruf fehlgeschlagen"))
            access_token = tok.json().get("access_token")
            # Identität über den userinfo-Endpunkt (TLS-gesichert, direkt vom Issuer) –
            # so ist keine eigene JWT-Signaturprüfung nötig.
            info = await client.get(meta["userinfo_endpoint"], headers={"Authorization": f"Bearer {access_token}"})
            if info.status_code != 200:
                raise OIDCError(_("userinfo-Abruf fehlgeschlagen"))
            claims = info.json()
        finally:
            if self._http is None:
                await client.aclose()
        sub = claims.get("sub")
        if not sub:
            raise OIDCError(_("Kein 'sub' in der Antwort"))
        username = claims.get("preferred_username") or claims.get("email") or sub
        return OIDCIdentity(sub=str(sub), username=str(username), email=claims.get("email"))
