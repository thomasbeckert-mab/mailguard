"""Vorschläge, Protokoll und Profil."""
from __future__ import annotations

from datetime import date

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.auth import totp
from app.auth.crypto import get_secret_box
from app.config import Settings, get_settings
from app.db.base import utcnow
from app.db.models import MailAction, SystemSetting, User
from app.i18n import _
from app.services import digest, logs, undo
from app.services.api_tokens import ApiTokenService
from app.services.errors import ValidationError
from app.services.notify import ADMIN_EVENTS, USER_EVENTS, Notifier, validate_apprise_url
from app.services.suggestions import SuggestionService
from app.services.users import REQUIRE_TOTP_KEY, UserService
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
    text = _("„%(value)s“ auf die Whitelist übernommen.", value=s.value) if s.kind == "white" \
        else _("„%(value)s“ auf die Blacklist übernommen.", value=s.value)
    if data["disable_rule"]:
        text += " " + _("Die Regel ist für dich abgeschaltet.")
    return redirect(back(request, "/suggestions"), text)


@router.post("/suggestions/{sid}/dismiss", dependencies=write_guard)
async def dismiss(sid: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    s = SuggestionService(db).dismiss(user, sid)
    return redirect(back(request, "/suggestions"), _("Vorschlag für „%(value)s“ verworfen.", value=s.value))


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
                  undoable=undo.undoable_ids(db, user.id, [e.action_id for e in entries if e.action != "undone"]),
                  mailbox_names={mid: email for mid, email in fac["mailboxes"]}, per_page=logs.PER_PAGE,
                  query={"mailbox": mailbox, "action": action, "source": source, "date_from": date_from,
                         "date_to": date_to, "q": q})


@router.post("/log/actions/{aid}/undo", dependencies=write_guard)
async def undo_action(aid: int, request: Request, user: User = Depends(current_user)):
    data = await form_dict(request)
    try:
        res = await request.app.state.runner.undo(user.id, aid, whitelist=data.get("whitelist") == "1")
    except ValidationError as exc:
        return redirect(back(request, "/log"), exc.message, "err")
    return redirect(back(request, "/log"), _("Rückgängig gemacht. %(msg)s", msg=res.message) if res.ok
                    else _("Nicht möglich: %(msg)s", msg=res.message),
                    "ok" if res.ok else "err")


# ------------------------------------------------------------------ „Kein Spam“ aus der Zusammenfassung
# Ohne Anmeldung: der signierte, befristete Token im Link ist die Berechtigung. GET zeigt nur an,
# erst das Formular (POST) handelt – Link-Vorschauen in Messengern lösen so nichts aus.


def _nospam_context(db, settings, token: str):
    ids = digest.read_token(settings, token)
    if ids is None:
        return None, _("Der Link ist ungültig oder abgelaufen (Links gelten 7 Tage).")
    user_id, action_id = ids
    act = db.get(MailAction, action_id)
    user = db.get(User, user_id)
    if act is None or user is None or act.owner_id != user_id or not user.is_active:
        return None, _("Der Link ist ungültig oder abgelaufen (Links gelten 7 Tage).")
    return act, undo.blocker(act)


@router.get("/nospam/{token}")
def nospam_page(token: str, request: Request, db: Session = Depends(get_db),
                settings: Settings = Depends(settings_dep)):
    act, problem = _nospam_context(db, settings, token)
    resp = render(request, "nospam.html", status_code=404 if act is None else 200, act=act, problem=problem,
                  token=token, done=None)
    resp.headers["Referrer-Policy"] = "no-referrer"  # Token nicht an Dritte weitergeben
    resp.headers["X-Robots-Tag"] = "noindex"
    return resp


@router.post("/nospam/{token}")
async def nospam_do(token: str, request: Request, db: Session = Depends(get_db),
                    settings: Settings = Depends(settings_dep)):
    act, problem = _nospam_context(db, settings, token)
    if act is None or problem:
        return render(request, "nospam.html", status_code=404 if act is None else 409, act=act, problem=problem,
                      token=token, done=None)
    form = await request.form()
    owner_id, action_id = act.owner_id, act.id
    db.rollback()  # keine offene Lese-Transaktion während der IMAP-Wartezeit halten
    res = await request.app.state.runner.undo(owner_id, action_id, whitelist=form.get("whitelist") == "1",
                                              via="Zusammenfassung")
    act = db.get(MailAction, action_id)
    resp = render(request, "nospam.html", status_code=200 if res.ok else 409, act=act,
                  problem=None if res.ok else res.message, token=token, done=res if res.ok else None)
    resp.headers["Referrer-Policy"] = "no-referrer"
    return resp


@router.post("/profile/digest", dependencies=write_guard)
async def digest_settings(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
                          settings: Settings = Depends(settings_dep)):
    data = await form_dict(request, checkboxes=("enabled",))
    if data.get("action") == "test":
        if not user.apprise_url_enc:
            return redirect("/profile", _("Bitte zuerst eine Apprise-URL einrichten."), "err")
        n = digest.send_for_user(db, settings, user, force=True)
        if n is None:
            return redirect("/profile", _("Zusammenfassung konnte nicht gesendet werden."), "err")
        return redirect("/profile", _("Vorschau gesendet (%(n)s Mails der letzten 24 Stunden).", n=n) if n
                        else _("In den letzten 24 Stunden gab es keine neuen Spam-Mails – nichts gesendet."))
    on = bool(data.get("enabled"))
    if on and not user.apprise_url_enc:
        return redirect("/profile", _("Für die Zusammenfassung zuerst eine Apprise-URL einrichten."), "err")
    if on and not user.digest_enabled:
        user.digest_sent_at = utcnow()  # erst ab jetzt sammeln, nicht rückwirkend
    user.digest_enabled = on
    return redirect("/profile", _("Tägliche Zusammenfassung um %(h)s:00 Uhr eingeschaltet.", h=settings.digest_hour) if on
                    else _("Tägliche Zusammenfassung ausgeschaltet."))


# ------------------------------------------------------------------ Profil


def _profile(request, user, error=None, status=200, apprise_url="", new_token=None):
    db = Session.object_session(user)
    row = db.get(SystemSetting, REQUIRE_TOTP_KEY) if db is not None else None
    events = dict(USER_EVENTS)
    if user.is_admin:
        events.update(ADMIN_EVENTS)
    return render(request, "profile.html", status_code=status, active_nav="profile", error=error, events=events,
                  has_apprise=bool(user.apprise_url_enc), selected=user.notify_events, apprise_url=apprise_url,
                  recovery_left=len(user.totp_recovery or []),
                  totp_required=bool(row and row.value) and bool(user.password_hash),
                  digest_hour=get_settings().digest_hour, base_url=get_settings().base_url,
                  tokens=ApiTokenService(db).list(user) if db is not None else [], new_token=new_token,
                  now=utcnow())


# ------------------------------------------------------------------ Zwei-Faktor

TOTP_SETUP_COOKIE = "mg_totp_setup"


def _totp_page(request, db, user, settings, secret: str, error=None, status=200, codes=None):
    uri = totp.provisioning_uri(secret, user.username, issuer="mailguard") if secret else ""
    return render(request, "totp_setup.html", status_code=status, active_nav="profile", error=error,
                  secret=" ".join(secret[i:i + 4] for i in range(0, len(secret), 4)) if secret else "",
                  qr=totp.qr_svg(uri) if uri else "", codes=codes,
                  required=UserService(db, settings).totp_required_for(user))


@router.get("/profile/2fa")
def totp_setup(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
               settings: Settings = Depends(settings_dep)):
    if user.totp_enabled:
        return redirect("/profile")
    if not user.password_hash:
        return redirect("/profile", _("Bei Anmeldung über SSO bzw. Reverse-Proxy regelt dieser den zweiten Faktor."),
                        "err")
    secret = totp.new_secret()
    resp = _totp_page(request, db, user, settings, secret)
    resp.set_cookie(TOTP_SETUP_COOKIE, get_secret_box().encrypt_json({"s": secret, "u": user.id}), max_age=900,
                    httponly=True, secure=settings.secure_cookies, samesite="strict", path="/profile/2fa")
    return resp


@router.post("/profile/2fa", dependencies=write_guard)
async def totp_enable(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
                      settings: Settings = Depends(settings_dep)):
    data = await form_dict(request)
    try:
        pending = get_secret_box().decrypt_json(request.cookies.get(TOTP_SETUP_COOKIE))
    except Exception:  # noqa: BLE001
        pending = {}
    secret = pending.get("s") if pending.get("u") == user.id else None
    if not secret:
        return redirect("/profile/2fa", _("Die Einrichtung ist abgelaufen – bitte den neuen QR-Code scannen."), "err")
    try:
        codes = UserService(db, settings).enable_totp(user, secret, data.get("code", ""))
    except ValidationError as exc:
        return _totp_page(request, db, user, settings, secret, exc.message, 400)
    resp = _totp_page(request, db, user, settings, "", codes=codes)
    resp.delete_cookie(TOTP_SETUP_COOKIE, path="/profile/2fa")
    return resp


@router.post("/profile/2fa/recovery", dependencies=write_guard)
async def totp_recovery(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
                        settings: Settings = Depends(settings_dep)):
    data = await form_dict(request)
    try:
        codes = UserService(db, settings).new_recovery_codes(user, data.get("code", ""))
    except ValidationError as exc:
        return _profile(request, user, exc.message, 400)
    return _totp_page(request, db, user, settings, "", codes=codes)


@router.post("/profile/2fa/disable", dependencies=write_guard)
async def totp_disable(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
                       settings: Settings = Depends(settings_dep)):
    data = await form_dict(request)
    try:
        UserService(db, settings).disable_totp(user, data.get("password", ""), data.get("code", ""))
    except ValidationError as exc:
        return _profile(request, user, exc.message, 400)
    return redirect("/profile", _("Zwei-Faktor-Anmeldung ausgeschaltet."))


@router.get("/profile")
def profile(request: Request, user: User = Depends(current_user)):
    return _profile(request, user)


@router.post("/profile/password", dependencies=write_guard)
async def change_password(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
                          settings: Settings = Depends(settings_dep)):
    data = await form_dict(request)
    if data.get("new") != data.get("repeat"):
        return _profile(request, user, _("Die neuen Passwörter stimmen nicht überein."), 400)
    try:
        UserService(db, settings).change_password(user, data.get("current", ""), data.get("new", ""))
    except ValidationError as exc:
        return _profile(request, user, exc.message, 400)
    return redirect("/profile", _("Passwort geändert."))


@router.get("/profile/export")
def export_settings(user: User = Depends(current_user), db: Session = Depends(get_db)):
    from fastapi.responses import Response

    from app.services import settings_io

    stamp = utcnow().strftime("%Y%m%d")
    return Response(settings_io.dumps(settings_io.export(db, user)), media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="mailguard-einstellungen-{stamp}.json"',
                             "Cache-Control": "no-store"})


@router.post("/profile/import", dependencies=write_guard)
async def import_settings(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
                          settings: Settings = Depends(settings_dep)):
    from app.services import settings_io

    form = await request.form()
    upload = form.get("file")
    if upload is None or not hasattr(upload, "read"):
        return _profile(request, user, _("Bitte eine Exportdatei auswählen."), 400)
    raw = await upload.read(settings_io.MAX_BYTES + 1)
    try:
        report = settings_io.import_data(db, settings, user, raw)
    except ValidationError as exc:
        db.rollback()
        return _profile(request, user, exc.message, 400)
    return redirect("/profile#h-io", report.message)


@router.post("/profile/tokens", dependencies=write_guard)
async def create_token(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    data = await form_dict(request)
    days = int_or_none(data.get("days"))
    try:
        new = ApiTokenService(db).create(user, data.get("name", ""), data.get("scope", "read"), days)
    except ValidationError as exc:
        return _profile(request, user, exc.message, 400)
    # Klartext nur in dieser Antwort – gespeichert ist nur der Hash
    return _profile(request, user, new_token=new)


@router.post("/profile/tokens/{tid}/delete", dependencies=write_guard)
async def revoke_token(tid: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ok = ApiTokenService(db).revoke(user, tid)
    return redirect("/profile#h-api", _("API-Token widerrufen.") if ok else _("Dieses Token gibt es nicht mehr."),
                    "ok" if ok else "warn")


@router.post("/profile/notifications", dependencies=write_guard)
async def notifications(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    form = await request.form()
    url = str(form.get("apprise_url") or "").strip()
    action = str(form.get("action") or "save")
    if url and not validate_apprise_url(url):
        return _profile(request, user, _("Diese Apprise-URL wird nicht erkannt (z. B. ntfys://ntfy.sh/thema)."), 400)
    if action == "test":
        target = url or (get_secret_box().decrypt(user.apprise_url_enc) if user.apprise_url_enc else "")
        if not target:
            return _profile(request, user, _("Bitte zuerst eine Apprise-URL angeben."), 400)
        ok = Notifier(background=False).test(target)
        return redirect("/profile", _("Testnachricht gesendet.") if ok else _("Testnachricht konnte nicht gesendet werden."),
                        "ok" if ok else "err")
    if action == "remove":
        user.apprise_url_enc = None
        return redirect("/profile", _("Benachrichtigungen ausgeschaltet."))
    if url:
        user.apprise_url_enc = get_secret_box().encrypt(url)
    allowed = set(USER_EVENTS) | (set(ADMIN_EVENTS) if user.is_admin else set())
    user.notify_events = [e for e in form.getlist("events") if e in allowed]
    return redirect("/profile", _("Benachrichtigungen gespeichert."))
