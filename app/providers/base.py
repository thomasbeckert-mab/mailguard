"""Anbieterprofile: Vorbelegungen und anbieterspezifische Erkennungsmuster."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class ProviderProfile:
    key: str
    name: str
    host: str | None
    port: int = 993
    security: str = "ssl"
    auth_types: tuple[str, ...] = ("password",)
    default_auth: str = "password"
    spam_folder_fallback: str | None = None
    # authserv-id der eigenen Authentication-Results (fnmatch-Muster)
    authserv_patterns: tuple[str, ...] = ()
    # Outlook.com lässt die authserv-id weg (nicht RFC-konform) – dann zählt nur der oberste Header
    allow_missing_authserv: bool = False
    # Hostnamen-Muster im "by"-Teil der Received-Header des eigenen Anbieters
    received_patterns: tuple[str, ...] = ()
    # eigene Anbieter-Netze (werden bei der Absender-IP übersprungen)
    own_networks: tuple[str, ...] = ()
    hints: tuple[str, ...] = field(default_factory=tuple)


PROVIDERS: dict[str, ProviderProfile] = {}


def register(profile: ProviderProfile) -> ProviderProfile:
    PROVIDERS[profile.key] = profile
    return profile


def get_profile(key: str) -> ProviderProfile:
    from app.providers import generic, gmail, icloud, outlook  # noqa: F401

    return PROVIDERS.get(key) or PROVIDERS["generic"]


def generic_patterns_for(email: str | None, host: str | None) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Standardmuster für eigene IMAP-Server: Domain der Adresse und des IMAP-Hosts."""
    domains = []
    for value in (email.rsplit("@", 1)[-1] if email and "@" in email else None, host):
        if not value:
            continue
        parts = value.lower().strip(".").split(".")
        base = ".".join(parts[-2:]) if len(parts) >= 2 else value.lower()
        if base not in domains:
            domains.append(base)
    pats = tuple(p for d in domains for p in (d, f"*.{d}"))
    return pats, pats
