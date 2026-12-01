from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.auth.crypto import reset_secret_box
from app.config import Settings, get_settings
from app.db.base import session_factory
from app.events.bus import bus
from app.rules.loader import ruleset_cache, subscription_cache
from app.services.dnsbl import reset_resolver

ADMIN_PW = "admin-passwort-123"
FIXTURES = Path(__file__).parent / "fixtures"


def fixture_headers(name: str) -> bytes:
    return (FIXTURES / "headers" / name).read_bytes()


@pytest.fixture
def settings(tmp_path, monkeypatch) -> Settings:
    env = {
        "MAILGUARD_CONFIG_DIR": str(tmp_path),
        "MAILGUARD_SECRET_KEY": "test-secret-key",
        "ADMIN_USER": "admin",
        "ADMIN_PASSWORD": ADMIN_PW,
        "SPAM_RETENTION_DAYS": "30",
    }
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    for k in ("AUTH_PROXY_HEADER", "ALLOW_REGISTRATION", "BASE_URL", "OIDC_ISSUER"):
        monkeypatch.delenv(k, raising=False)
    get_settings.cache_clear()
    reset_secret_box()
    bus.clear()
    ruleset_cache.invalidate()
    subscription_cache.drop()
    reset_resolver()
    yield get_settings()
    reset_resolver()
    get_settings.cache_clear()
    reset_secret_box()
    bus.clear()


@pytest.fixture
def db(settings):
    from app.main import startup

    startup(settings)
    session = session_factory()()
    yield session
    session.close()


@pytest.fixture
def client(db, settings):
    from app.main import create_app

    with TestClient(create_app(settings, run_startup=False)) as c:
        yield c


def csrf_from(html: str) -> str:
    m = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert m, "kein CSRF-Token gefunden"
    return m.group(1)


def login(client: TestClient, username: str, password: str):
    page = client.get("/login")
    return client.post(
        "/login",
        data={"username": username, "password": password, "csrf_token": csrf_from(page.text)},
        follow_redirects=False,
    )
