"""Fehler der Service-Schicht (unabhängig von HTTP; die Web-/API-Schicht übersetzt sie)."""
from app.db.scoping import Forbidden, NotFound  # noqa: F401  (re-export)


class ValidationError(Exception):
    def __init__(self, message: str, field: str | None = None):
        super().__init__(message)
        self.message = message
        self.field = field


class AuthError(Exception):
    def __init__(self, message: str = "Benutzername oder Passwort falsch."):
        super().__init__(message)
        self.message = message
