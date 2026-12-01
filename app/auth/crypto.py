"""Verschlüsselung von Zugangsdaten und Tokens (Fernet)."""
from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

from cryptography.fernet import Fernet, InvalidToken


class SecretBoxError(Exception):
    pass


class SecretBox:
    """Fernet-Wrapper. Der Schlüssel aus MAILGUARD_SECRET_KEY darf beliebiger Text sein;
    daraus wird per SHA-256 ein gültiger Fernet-Schlüssel abgeleitet."""

    def __init__(self, secret: str):
        if not secret:
            raise SecretBoxError("MAILGUARD_SECRET_KEY ist nicht gesetzt")
        key = base64.urlsafe_b64encode(hashlib.sha256(("mailguard:" + secret).encode()).digest())
        self._fernet = Fernet(key)

    def encrypt(self, plaintext: str) -> str:
        return self._fernet.encrypt(plaintext.encode()).decode()

    def decrypt(self, token: str) -> str:
        try:
            return self._fernet.decrypt(token.encode()).decode()
        except InvalidToken as exc:  # falscher Schlüssel oder manipulierte Daten
            raise SecretBoxError("Entschlüsselung fehlgeschlagen (MAILGUARD_SECRET_KEY geändert?)") from exc

    def encrypt_json(self, data: dict[str, Any]) -> str:
        return self.encrypt(json.dumps(data, separators=(",", ":")))

    def decrypt_json(self, token: str | None) -> dict[str, Any]:
        if not token:
            return {}
        return json.loads(self.decrypt(token))


_box: SecretBox | None = None


def get_secret_box() -> SecretBox:
    global _box
    if _box is None:
        from app.config import get_settings

        _box = SecretBox(get_settings().secret_key or "")
    return _box


def reset_secret_box() -> None:
    global _box
    _box = None
