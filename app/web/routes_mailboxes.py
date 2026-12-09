"""Postfächer: Karten, Hinzufügen/Bearbeiten, Verbindung testen, OAuth2-Anmeldung, rückwirkend prüfen."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.config import Settings
from app.db.models import User
from app.i18n import _
from app.learning.sent import learned_count
from app.providers.base import get_profile
from app.providers.oauth import OAuthError
from app.services.errors import ValidationError
from app.services.mailboxes import MailboxService
from app.web.deps import current_user, get_db, settings_dep
from app.web.helpers import as_list, form_dict, int_or_none, write_guard
from app.web.templating import is_htmx, redirect, render

router = APIRouter(prefix="/mailboxes")

CHECKBOXES = ("learn_sent", "control_folders", "dry_run", "use_idle", "enabled")


def _form_to_data(data: dict) -> dict:
    out = dict(data)
    if "checked_folders" in out:
        out["checked_folders"] = as_list(out["checked_folders"])
    if not out.get("password"):
        out.pop("password", None)
    return out


def _page(request, db, settings, user, *, form=None, error=None, report=None, provider=None, status=200):
    svc = MailboxService(db, settings)
    boxes = svc.list(user)
    return render(request, "mailboxes.html", status_code=status, active_nav="mailboxes", boxes=boxes,
                  learned={b.id: learned_count(db, b) for b in boxes},
                  retention={b.id: svc.effective_retention(b) for b in boxes},
                  form=form or {}, error=error, report=report,
                  provider=provider or (form or {}).get("provider") or "gmail", profile=get_profile)


@router.get("")
def mailboxes(request: Request, provider: str | None = None, user: User = Depends(current_user),
              db: Session = Depends(get_db), settings: Settings = Depends(settings_dep)):
    return _page(request, db, settings, user, provider=provider)


@router.get("/form-fields")
def form_fields(request: Request, provider: str = "gmail", user: User = Depends(current_user),
                settings: Settings = Depends(settings_dep)):
    """htmx: Felder wechseln je Anbieter."""
    return render(request, "_mailbox_fields.html", provider=provider, form={}, profile=get_profile, mb=None)


@router.post("", dependencies=write_guard)
async def create(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
                 settings: Settings = Depends(settings_dep)):
    data = _form_to_data(await form_dict(request, checkboxes=CHECKBOXES))
    data["enabled"] = True
    svc = MailboxService(db, settings)
    if data.pop("action", "") == "test":
        try:
            report = await svc.test_unsaved(user, data)
        except ValidationError as exc:
            return _page(request, db, settings, user, form=data, error=exc.message, status=400)
        return _page(request, db, settings, user, form=data, report=report)
    try:
        mb = svc.create(user, data)
    except ValidationError as exc:
        return _page(request, db, settings, user, form=data, error=exc.message, status=400)
    db.commit()
    if mb.auth_type == "oauth2":
        return redirect(f"/mailboxes/{mb.id}/login", _("Postfach angelegt – jetzt anmelden."))
    report = await svc.test_connection(user, mb.id)
    db.commit()
    if report.ok:
        return redirect("/mailboxes", _("Postfach %(email)s angelegt. %(message)s", email=mb.email, message=report.message))
    return redirect("/mailboxes", _("Postfach %(email)s angelegt, aber: %(message)s", email=mb.email, message=report.message), "warn")


@router.get("/{mailbox_id}/edit")
def edit_form(mailbox_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
              settings: Settings = Depends(settings_dep)):
    mb = MailboxService(db, settings).get(user, mailbox_id)
    return render(request, "mailbox_edit.html", active_nav="mailboxes", mb=mb, form={}, error=None,
                  profile=get_profile, provider=mb.provider)


@router.post("/{mailbox_id}/edit", dependencies=write_guard)
async def edit(mailbox_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
               settings: Settings = Depends(settings_dep)):
    svc = MailboxService(db, settings)
    mb = svc.get(user, mailbox_id)
    data = _form_to_data(await form_dict(request, checkboxes=CHECKBOXES))
    data["provider"] = mb.provider
    try:
        svc.update(user, mailbox_id, data)
    except ValidationError as exc:
        db.rollback()
        mb = svc.get(user, mailbox_id)
        return render(request, "mailbox_edit.html", status_code=400, active_nav="mailboxes", mb=mb, form=data,
                      error=exc.message, profile=get_profile, provider=mb.provider)
    db.commit()
    return redirect("/mailboxes", _("Änderungen gespeichert."))


@router.post("/{mailbox_id}/test", dependencies=write_guard)
async def test(mailbox_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
               settings: Settings = Depends(settings_dep)):
    svc = MailboxService(db, settings)
    mb = svc.get(user, mailbox_id)
    report = await svc.test_connection(user, mailbox_id)
    db.commit()
    text = report.message + ("" if not report.warnings else " Hinweise: " + " ".join(report.warnings))
    return redirect("/mailboxes", _("%(email)s: %(text)s", email=mb.email, text=text), "ok" if report.ok and not report.warnings else
                    ("warn" if report.ok else "err"))


@router.post("/{mailbox_id}/retro", dependencies=write_guard)
async def retro(mailbox_id: int, request: Request, user: User = Depends(current_user)):
    data = await form_dict(request)
    if data.get("scope") == "all":
        request.app.state.runner.retro_now(user, mailbox_id, 0)
        return redirect("/mailboxes", _("Die Regeln werden jetzt auf alle Mails der geprüften Ordner angewendet. "
                                      "Das kann bei großen Postfächern dauern – Ergebnisse erscheinen im Protokoll."))
    days = max(1, min(int_or_none(data.get("days")) or 30, 3650))
    request.app.state.runner.retro_now(user, mailbox_id, days)
    return redirect("/mailboxes", _("Rückwirkende Prüfung der letzten %(days)s Tage gestartet. Ergebnisse erscheinen im Protokoll.", days=days))


@router.post("/{mailbox_id}/delete", dependencies=write_guard)
async def delete(mailbox_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
                 settings: Settings = Depends(settings_dep)):
    svc = MailboxService(db, settings)
    email = svc.get(user, mailbox_id).email
    svc.delete(user, mailbox_id)
    return redirect("/mailboxes", _("Postfach %(email)s entfernt. Im Postfach selbst wurde nichts gelöscht.", email=email))


# ------------------------------------------------------------------ OAuth2-Anmeldung


@router.get("/{mailbox_id}/login")
def login_page(mailbox_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
               settings: Settings = Depends(settings_dep)):
    mb = MailboxService(db, settings).get(user, mailbox_id)
    if mb.auth_type != "oauth2":
        return redirect(f"/mailboxes/{mb.id}/edit", _("Dieses Postfach nutzt ein Passwort – bitte hier ändern."), "warn")
    return render(request, "mailbox_login.html", active_nav="mailboxes", mb=mb, device=None, error=None)


@router.post("/{mailbox_id}/login", dependencies=write_guard)
async def login_start(mailbox_id: int, request: Request, user: User = Depends(current_user),
                      db: Session = Depends(get_db), settings: Settings = Depends(settings_dep)):
    svc = MailboxService(db, settings)
    mb = svc.get(user, mailbox_id)
    try:
        if mb.provider == "gmail":
            return RedirectResponse(svc.start_google_auth(user, mb.id), status_code=303)
        device = await svc.start_device_flow(user, mb.id)
    except (OAuthError, ValidationError) as exc:
        return render(request, "mailbox_login.html", status_code=400, active_nav="mailboxes", mb=mb, device=None,
                      error=getattr(exc, "message", str(exc)))
    return render(request, "mailbox_login.html", active_nav="mailboxes", mb=mb, device=device, error=None)


@router.post("/{mailbox_id}/login/poll", dependencies=write_guard)
async def login_poll(mailbox_id: int, request: Request, user: User = Depends(current_user),
                     db: Session = Depends(get_db), settings: Settings = Depends(settings_dep)):
    svc = MailboxService(db, settings)
    mb = svc.get(user, mailbox_id)
    res = await svc.poll_device_flow(user, mb.id)
    if res.state == "success":
        report = await svc.test_connection(user, mb.id)
        db.commit()
        text = _("Anmeldung erfolgreich. %(msg)s", msg=report.message)
        if is_htmx(request):
            resp = render(request, "_device_status.html", mb=mb, state="success", message=text)
            resp.headers["HX-Redirect"] = "/mailboxes"
            return resp
        return redirect("/mailboxes", text, "ok" if report.ok else "warn")
    db.commit()
    if is_htmx(request):
        return render(request, "_device_status.html", mb=mb, state=res.state, message=res.message)
    if res.state in ("expired", "declined", "error"):
        return redirect(f"/mailboxes/{mb.id}/login", res.message or _("Anmeldung fehlgeschlagen."), "err")
    return redirect(f"/mailboxes/{mb.id}/login", _("Noch nicht bestätigt – bitte den Code bei Microsoft eingeben."),
                    "warn")
