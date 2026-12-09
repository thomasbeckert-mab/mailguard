"""App-Einstieg: Migrationen, Admin-Bootstrap, Router, Healthcheck."""
from __future__ import annotations

import logging
import os
import secrets
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.config import VERSION, Settings, get_settings
from app.db.base import init_engine, session_scope
from app.db.migrate import upgrade_to_head
from app.db.scoping import Forbidden, NotFound
from app.i18n import LANG_COOKIE, LANGUAGES, LanguageMiddleware, _, get_lang
from app.jobs.runner import MailboxRunner
from app.jobs.scheduler import JobScheduler
from app.logsetup import setup_logging
from app.rules.loader import install_cache_hooks, ruleset_cache
from app.services import metrics
from app.services.errors import ValidationError
from app.services.notify import Notifier
from app.services.seed import seed_defaults
from app.services.users import UserService
from app.web import (
    routes_admin,
    routes_api,
    routes_auth,
    routes_dashboard,
    routes_lists,
    routes_mailboxes,
    routes_misc,
    routes_newsletters,
    routes_oauth,
    routes_subscriptions,
    routes_tester,
)
from app.web.deps import SESSION_COOKIE, LoginRequired, TotpSetupRequired
from app.web.helpers import back
from app.web.templating import redirect, render

log = logging.getLogger("mailguard")

API_DESCRIPTION = (
    "REST-API von mailguard. Anmeldung mit einem API-Token aus **Profil → API-Tokens** im Header "
    "`Authorization: Bearer mg_…`. Jede Anfrage hat die Rechte des Token-Besitzers; Tokens mit der "
    "Berechtigung „read“ dürfen nur lesen. Zeiten sind UTC."
)


def startup(settings: Settings) -> None:
    if not settings.secret_key:
        raise RuntimeError("MAILGUARD_SECRET_KEY muss gesetzt sein")
    settings.config_dir.mkdir(parents=True, exist_ok=True)
    upgrade_to_head(settings.database_url)
    init_engine(settings.database_url)
    with session_scope() as db:
        UserService(db, settings).bootstrap_admin()
        seed_defaults(db)
    install_cache_hooks()
    Notifier().install()
    metrics.counters.install()
    ruleset_cache.invalidate()


def create_app(settings: Settings | None = None, run_startup: bool = True) -> FastAPI:
    settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app_: FastAPI):
        scheduler = None
        app_.state.runner = MailboxRunner(settings)
        app_.state.mqtt = None
        if run_startup:
            setup_logging(settings.log_level)
            startup(settings)
            if os.environ.get("MAILGUARD_DISABLE_SCHEDULER", "").lower() not in ("1", "true", "yes"):
                scheduler = JobScheduler(settings, app_.state.runner)
                scheduler.start()
            if settings.mqtt_host:
                from app.db.base import session_factory
                from app.services.mqtt import MqttBridge

                app_.state.mqtt = MqttBridge(settings, session_factory())
                app_.state.mqtt.start()
            log.info("mailguard %s gestartet", VERSION)
        app_.state.scheduler = scheduler
        yield
        log.info("mailguard wird beendet")
        if app_.state.mqtt is not None:
            app_.state.mqtt.stop()
        if scheduler is not None:
            await scheduler.shutdown()
        else:
            await app_.state.runner.shutdown()

    app = FastAPI(title="mailguard API", version=VERSION, lifespan=lifespan, docs_url="/docs", redoc_url=None,
                  openapi_url="/api/openapi.json", description=API_DESCRIPTION)
    static_dir = Path(__file__).parent / "web" / "static"
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    @app.get("/favicon.ico", include_in_schema=False)
    async def _favicon():  # Browser fragen das ohne <link> direkt ab (Safari ignoriert SVG-Favicons)
        return FileResponse(static_dir / "favicon.ico", media_type="image/x-icon",
                            headers={"Cache-Control": "public, max-age=604800"})

    def _touch_icon():  # iOS sucht das Symbol auch ohne <link> im Wurzelverzeichnis
        return FileResponse(static_dir / "apple-touch-icon.png", media_type="image/png",
                            headers={"Cache-Control": "public, max-age=86400"})

    app.add_api_route("/apple-touch-icon.png", _touch_icon, include_in_schema=False)
    app.add_api_route("/apple-touch-icon-precomposed.png", _touch_icon, include_in_schema=False)

    @app.get("/manifest.webmanifest", include_in_schema=False)
    async def _manifest():  # Homebildschirm-App (Android/iOS): Name, Symbole, eigenes Fenster
        return JSONResponse({
            "name": "mailguard", "short_name": "mailguard", "start_url": "/", "scope": "/", "display": "standalone",
            "background_color": "#0f1420", "theme_color": "#111827", "lang": get_lang(),
            "icons": [
                {"src": "/static/icon-192.png?v=2", "sizes": "192x192", "type": "image/png", "purpose": "any"},
                {"src": "/static/icon-512.png?v=2", "sizes": "512x512", "type": "image/png", "purpose": "any"},
                {"src": "/static/icon-maskable-512.png?v=2", "sizes": "512x512", "type": "image/png", "purpose": "maskable"},
                {"src": "/apple-touch-icon.png?v=2", "sizes": "180x180", "type": "image/png"},
            ],
        }, media_type="application/manifest+json", headers={"Cache-Control": "public, max-age=86400"})

    @app.exception_handler(TotpSetupRequired)
    async def _totp_required(request: Request, _exc: TotpSetupRequired):
        if request.headers.get("hx-request"):
            return JSONResponse({"detail": "Zwei-Faktor einrichten"}, status_code=403, headers={"HX-Redirect": "/profile/2fa"})
        return RedirectResponse("/profile/2fa", status_code=303)

    @app.exception_handler(LoginRequired)
    async def _login_required(request: Request, _exc: LoginRequired):
        if request.headers.get("hx-request"):
            return JSONResponse({"detail": "Anmeldung erforderlich"}, status_code=401, headers={"HX-Redirect": "/login"})
        return RedirectResponse("/login", status_code=303)

    def _error_page(request: Request, status: int, title: str, message: str):
        if request.headers.get("hx-request") or request.url.path.startswith("/api/"):
            return JSONResponse({"detail": title}, status_code=status)
        return render(request, "error.html", status_code=status, title=title, message=message,
                      user=getattr(request.state, "user_view", None))

    @app.exception_handler(NotFound)
    async def _not_found(request: Request, _exc: NotFound):
        return _error_page(request, 404, _("Nicht gefunden"), _("Diese Seite oder diesen Eintrag gibt es nicht."))

    @app.exception_handler(Forbidden)
    async def _forbidden(request: Request, _exc: Forbidden):
        return _error_page(request, 403, _("Keine Berechtigung"), _("Dafür fehlen dir die Rechte."))

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException):
        if request.url.path.startswith("/api/"):  # API: die genaue Meldung, keine Fehlerseite
            return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=getattr(exc, "headers", None))
        titles = {403: _("Keine Berechtigung"), 404: _("Nicht gefunden"), 405: _("Nicht erlaubt")}
        if exc.status_code in titles:
            return _error_page(request, exc.status_code, titles[exc.status_code], str(exc.detail or ""))
        return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=getattr(exc, "headers", None))

    @app.exception_handler(ValidationError)
    async def _validation(request: Request, exc: ValidationError):
        if request.url.path.startswith("/api/"):
            return JSONResponse({"detail": exc.message, "field": exc.field}, status_code=422)
        return redirect(back(request, "/"), exc.message, "err")

    @app.middleware("http")
    async def _security_headers(request: Request, call_next):
        response = await call_next(request)
        if request.headers.get("hx-request") == "true" and 300 <= response.status_code < 400 \
                and "location" in response.headers:
            # htmx folgt Weiterleitungen still und setzt die ganze Zielseite in das kleine Ziel-Element
            # (z. B. einen Schalter). Stattdessen echt navigieren – Flash-Cookie bleibt erhalten.
            response.headers["HX-Redirect"] = response.headers["location"]
            del response.headers["location"]
            response.status_code = 200
        if response.headers.get("content-type", "").startswith("text/html"):
            # Seiten zeigen Live-Daten – nie aus dem Browser-Cache (auch nicht per Zurück-Taste)
            response.headers.setdefault("Cache-Control", "no-store")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "same-origin")
        # Neue Session aus Proxy-Header-Anmeldung als Cookie setzen
        token = getattr(request.state, "new_session_token", None)
        if token:
            response.set_cookie(
                SESSION_COOKIE, token, httponly=True, secure=settings.secure_cookies, samesite="lax", path="/"
            )
        return response

    @app.get("/lang/{code}", include_in_schema=False)
    def _set_language(request: Request, code: str, next: str = "/"):  # noqa: A002
        """Sprache umschalten (Cookie, ein Jahr); zurück zur Seite, von der man kam."""
        target = next if next.startswith("/") and not next.startswith("//") and "\\" not in next else "/"
        resp = RedirectResponse(target, status_code=303)
        if code in LANGUAGES:
            resp.set_cookie(LANG_COOKIE, code, max_age=365 * 86400, httponly=True, samesite="lax",
                            secure=settings.secure_cookies, path="/")
        return resp

    @app.get("/metrics", include_in_schema=False)
    def prometheus(request: Request):
        if not settings.metrics_enabled:
            return JSONResponse({"detail": "Nicht gefunden"}, status_code=404)
        if settings.metrics_token:
            sent = request.headers.get("authorization", "")
            if not secrets.compare_digest(sent.encode(), f"Bearer {settings.metrics_token}".encode()):
                return JSONResponse({"detail": "Token fehlt oder falsch"}, status_code=401,
                                    headers={"WWW-Authenticate": "Bearer"})
        bridge = getattr(request.app.state, "mqtt", None)
        with session_scope() as db:
            body = metrics.render(db, settings, bridge.connected if bridge is not None else None)
        return PlainTextResponse(body, media_type="text/plain; version=0.0.4; charset=utf-8",
                                 headers={"Cache-Control": "no-store"})

    @app.get("/health", include_in_schema=False)
    def health():
        try:
            with session_scope() as db:
                db.execute(text("SELECT 1"))
        except Exception:  # noqa: BLE001
            return JSONResponse({"status": "error"}, status_code=503)
        return {"status": "ok", "version": VERSION}

    for module in (routes_auth, routes_dashboard, routes_mailboxes, routes_oauth, routes_lists, routes_tester,
                   routes_subscriptions, routes_newsletters, routes_misc, routes_admin):
        app.include_router(module.router, include_in_schema=False)  # HTML-Seiten gehören nicht in die API-Doku
    app.include_router(routes_api.router)
    app.add_middleware(LanguageMiddleware)  # außen: gilt auch für Fehlerseiten der Ausnahmebehandlung

    return app


app = create_app()
