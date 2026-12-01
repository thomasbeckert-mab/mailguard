"""App-Einstieg: Migrationen, Admin-Bootstrap, Router, Healthcheck."""
from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text

from app.config import VERSION, Settings, get_settings
from app.db.base import init_engine, session_scope
from app.db.migrate import upgrade_to_head
from app.db.scoping import Forbidden, NotFound
from app.jobs.runner import MailboxRunner
from app.jobs.scheduler import JobScheduler
from app.logsetup import setup_logging
from app.rules.loader import install_cache_hooks, ruleset_cache
from app.services.seed import seed_defaults
from app.services.users import UserService
from app.web import routes_auth
from app.web.deps import SESSION_COOKIE, LoginRequired, current_user
from app.web.templating import render

log = logging.getLogger("mailguard")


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
    ruleset_cache.invalidate()


def create_app(settings: Settings | None = None, run_startup: bool = True) -> FastAPI:
    settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app_: FastAPI):
        scheduler = None
        app_.state.runner = MailboxRunner(settings)
        if run_startup:
            setup_logging(settings.log_level)
            startup(settings)
            if os.environ.get("MAILGUARD_DISABLE_SCHEDULER", "").lower() not in ("1", "true", "yes"):
                scheduler = JobScheduler(settings, app_.state.runner)
                scheduler.start()
            log.info("mailguard %s gestartet", VERSION)
        app_.state.scheduler = scheduler
        yield
        log.info("mailguard wird beendet")
        if scheduler is not None:
            await scheduler.shutdown()
        else:
            await app_.state.runner.shutdown()

    app = FastAPI(title="mailguard", version=VERSION, lifespan=lifespan, docs_url=None, redoc_url=None)
    app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "web" / "static")), name="static")

    @app.exception_handler(LoginRequired)
    async def _login_required(request: Request, _exc: LoginRequired):
        if request.headers.get("hx-request"):
            return JSONResponse({"detail": "Anmeldung erforderlich"}, status_code=401, headers={"HX-Redirect": "/login"})
        return RedirectResponse("/login", status_code=303)

    @app.exception_handler(NotFound)
    async def _not_found(request: Request, _exc: NotFound):
        return JSONResponse({"detail": "Nicht gefunden"}, status_code=404)

    @app.exception_handler(Forbidden)
    async def _forbidden(request: Request, _exc: Forbidden):
        return JSONResponse({"detail": "Keine Berechtigung"}, status_code=403)

    @app.middleware("http")
    async def _security_headers(request: Request, call_next):
        response = await call_next(request)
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

    @app.get("/health")
    def health():
        try:
            with session_scope() as db:
                db.execute(text("SELECT 1"))
        except Exception:  # noqa: BLE001
            return JSONResponse({"status": "error"}, status_code=503)
        return {"status": "ok", "version": VERSION}

    app.include_router(routes_auth.router)

    @app.get("/")
    def dashboard(request: Request, user=Depends(current_user)):
        return render(request, "dashboard.html")

    return app


app = create_app()
