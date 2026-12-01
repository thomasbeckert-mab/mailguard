"""Vorschläge, Protokoll und Profil."""
from __future__ import annotations

from datetime import date

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.auth.crypto import get_secret_box
from app.config import Settings
from app.db.models import User
from app.services import logs
from app.services.errors import ValidationError
from app.services.notify import ADMIN_EVENTS, USER_EVENTS, Notifier, validate_apprise_url
from app.services.suggestions import SuggestionService
from app.services.users import UserService
from app.web.deps import current_user, get_db, settings_dep
from app.web.helpers import back, form_dict, int_or_none, write_guard
from app.web.templating import redirect, render

router = APIRouter()


# ------------------------------------------------------------------ Vorschläge


@router.get("/suggestions")
def suggestions(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return render(request, "suggestions.html", active_nav="suggestions",
                  items=SuggestionService(db).list_open(user))


@router.post("/suggestions/{sid}/accept", dependencies=write_guard)
async def accept(sid: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    data = await form_dict(request, checkboxes=("disable_rule",))
    try:
        s = SuggestionService(db).accept(user, sid, disable_rule=data["disable_rule"])
    except ValidationError as exc:
        return redirect(back(request, "/suggestions"), exc.message, "warn")
    target = "Whitelist" if s.kind == "white" else "Blacklist"
    extra = " Die Regel ist für dich abgeschaltet." if data["disable_rule"] else ""
    return redirect(back(request, "/suggestions"), f"„{s.value}“ auf die {target} übernommen.{extra}")


@router.post("/suggestions/{sid}/dismiss", dependencies=write_guard)
async def dismiss(sid: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    s = SuggestionService(db).dismiss(user, sid)
    return redirect(back(request, "/suggestions"), f"Vorschlag für „{s.value}“ verworfen.")


# ------------------------------------------------------------------ Protokoll


def _date(value: str | None) -> date | None:
    try:
        return date.fromisoformat(value) if value else None
    except ValueError:
        return None


@router.get("/log")
def log_page(request: Request, mailbox: str = "", action: str = "", source: str = "", date_from: str = "",
             date_to: str = "", q: str = "", page: int = 1, user: User = Depends(current_user),
             db: Session = Depends(get_db), settings: Settings = Depends(settings_dep)):
    f = logs.LogFilter(mailbox_id=int_or_none(mailbox), action=action or None, source=source or None,
                       date_from=_date(date_from), date_to=_date(date_to), search=q or None, page=max(1, page))
    entries, total = logs.query(db, settings, user, f)
    fac = logs.facets(db, user)
    return render(request, "log.html", active_nav="log", entries=entries, total=total, f=f, facets=fac,
                  mailbox_names={mid: email for mid, email in fac["mailboxes"]}, per_page=logs.PER_PAGE,
                  query={"mailbox": mailbox, "action": action, "source": source, "date_from": date_from,
                         "date_to": date_to, "q": q})


# ------------------------------------------------------------------ Profil


def _profile(request, user, error=None, status=200, apprise_url=""):
    events = dict(USER_EVENTS)
    if user.is_admin:
        events.update(ADMIN_EVENTS)
    return render(request, "profile.html", status_code=status, active_nav="profile", error=error, events=events,
                  has_apprise=bool(user.apprise_url_enc), selected=user.notify_events, apprise_url=apprise_url)


@router.get("/profile")
def profile(request: Request, user: User = Depends(current_user)):
    return _profile(request, user)


@router.post("/profile/password", dependencies=write_guard)
async def change_password(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
                          settings: Settings = Depends(settings_dep)):
    data = await form_dict(request)
    if data.get("new") != data.get("repeat"):
        return _profile(request, user, "Die neuen Passwörter stimmen nicht überein.", 400)
    try:
        UserService(db, settings).change_password(user, data.get("current", ""), data.get("new", ""))
    except ValidationError as exc:
        return _profile(request, user, exc.message, 400)
    return redirect("/profile", "Passwort geändert.")


@router.post("/profile/notifications", dependencies=write_guard)
async def notifications(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    form = await request.form()
    url = str(form.get("apprise_url") or "").strip()
    action = str(form.get("action") or "save")
    if url and not validate_apprise_url(url):
        return _profile(request, user, "Diese Apprise-URL wird nicht erkannt (z. B. ntfys://ntfy.sh/thema).", 400)
    if action == "test":
        target = url or (get_secret_box().decrypt(user.apprise_url_enc) if user.apprise_url_enc else "")
        if not target:
            return _profile(request, user, "Bitte zuerst eine Apprise-URL angeben.", 400)
        ok = Notifier(background=False).test(target)
        return redirect("/profile", "Testnachricht gesendet." if ok else "Testnachricht konnte nicht gesendet werden.",
                        "ok" if ok else "err")
    if action == "remove":
        user.apprise_url_enc = None
        return redirect("/profile", "Benachrichtigungen ausgeschaltet.")
    if url:
        user.apprise_url_enc = get_secret_box().encrypt(url)
    allowed = set(USER_EVENTS) | (set(ADMIN_EVENTS) if user.is_admin else set())
    user.notify_events = [e for e in form.getlist("events") if e in allowed]
    return redirect("/profile", "Benachrichtigungen gespeichert.")
