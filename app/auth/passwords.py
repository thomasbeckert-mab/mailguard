"""Passwort-Hashing mit Argon2id."""
from __future__ import annotations

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from app.i18n import _

_hasher = PasswordHasher()

# Hash eines Zufallspassworts – für gleichbleibende Laufzeit bei unbekannten Benutzern
_DUMMY_HASH = _hasher.hash("mailguard-dummy-password-for-timing")

MIN_PASSWORD_LENGTH = 10


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    try:
        return _hasher.check_needs_rehash(password_hash)
    except InvalidHashError:
        return True


def validate_password(password: str) -> str | None:
    """Gibt eine Fehlermeldung zurück oder None."""
    if len(password) < MIN_PASSWORD_LENGTH:
        return _("Das Passwort muss mindestens %(MIN_PASSWORD_LENGTH)s Zeichen lang sein.", MIN_PASSWORD_LENGTH=MIN_PASSWORD_LENGTH)
    return None
