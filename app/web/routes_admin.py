"""Administration: Benutzer, globale Listen (inkl. Marken und Heuristiken), System."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.config import Settings
from app.db.models import User
from app.i18n import _
from app.lists.validation import RULE_TYPE_LABELS
from app.services import audit
from app.services.admin import AdminService
from app.services.errors import ValidationError
from app.services.rules import RuleFilter, RuleService
from app.services.users import UserService
from app.web.deps import admin_user, get_db, settings_dep
from app.web.helpers import form_dict, int_or_none, write_guard
from app.web.templating import redirect, render

router = APIRouter(prefix="/admin")


# ------------------------------------------------------------------ Benutzer


def _users(request, db, settings, admin, error=None, status=200, form=None):
    svc = UserService(db, settings)
    return render(request, "admin_users.html", status_code=status, active_nav="users",
                  stats=svc.user_stats(admin), error=error, form=form or {}, require_totp=svc.require_totp())


@router.post("/users/require-totp", dependencies=write_guard)
async def require_totp(request: Request, admin: User = Depends(admin_user), db: Session = Depends(get_db),
                       settings: Settings = Depends(settings_dep)):
    data = await form_dict(request)
    on = data.get("enabled") == "1"
    try:
        UserService(db, settings).set_require_totp(admin, on)
    except ValidationError as exc:
        return redirect("/admin/users", exc.message, "err")
    return redirect("/admin/users", _("Zwei-Faktor-Anmeldung ist jetzt Pflicht.") if on
                    else _("Zwei-Faktor-Anmeldung ist wieder freiwillig."))


@router.post("/users/{uid}/totp-reset", dependencies=write_guard)
async def reset_totp(uid: int, request: Request, admin: User = Depends(admin_user), db: Session = Depends(get_db),
                     settings: Settings = Depends(settings_dep)):
    u = UserService(db, settings).admin_reset_totp(admin, uid)
    return redirect("/admin/users", _("Zwei-Faktor von %(username)s zurückgesetzt, Sitzungen beendet.", username=u.username))


@router.get("/users")
def users(request: Request, admin: User = Depends(admin_user), db: Session = Depends(get_db),
          settings: Settings = Depends(settings_dep)):
    return _users(request, db, settings, admin)


@router.post("/users", dependencies=write_guard)
async def create_user(request: Request, admin: User = Depends(admin_user), db: Session = Depends(get_db),
                      settings: Settings = Depends(settings_dep)):
    data = await form_dict(request)
    try:
        u = UserService(db, settings).create_user(data.get("username", ""), data.get("password", ""),
                                                  data.get("role", "user"), email=data.get("email") or None,
                                                  actor=admin)
    except ValidationError as exc:
        return _users(request, db, settings, admin, exc.message, 400, data)
    return redirect("/admin/users", _("Benutzer %(username)s angelegt.", username=u.username))


@router.post("/users/{uid}/active", dependencies=write_guard)
async def set_active(uid: int, request: Request, admin: User = Depends(admin_user), db: Session = Depends(get_db),
                     settings: Settings = Depends(settings_dep)):
    data = await form_dict(request)
    try:
        u = UserService(db, settings).set_active(admin, uid, data.get("active") == "1")
    except ValidationError as exc:
        return redirect("/admin/users", exc.message, "err")
    if data.get("active") == "1":
        u.locked_until, u.failed_logins = None, 0
    return redirect("/admin/users", _("%(name)s entsperrt.", name=u.username) if u.is_active
                    else _("%(name)s gesperrt.", name=u.username))


@router.post("/users/{uid}/role", dependencies=write_guard)
async def set_role(uid: int, request: Request, admin: User = Depends(admin_user), db: Session = Depends(get_db),
                   settings: Settings = Depends(settings_dep)):
    data = await form_dict(request)
    try:
        u = UserService(db, settings).set_role(admin, uid, data.get("role", "user"))
    except ValidationError as exc:
        return redirect("/admin/users", exc.message, "err")
    return redirect("/admin/users", _("Rolle von %(username)s geändert.", username=u.username))


@router.post("/users/{uid}/password", dependencies=write_guard)
async def reset_password(uid: int, request: Request, admin: User = Depends(admin_user), db: Session = Depends(get_db),
                         settings: Settings = Depends(settings_dep)):
    data = await form_dict(request)
    try:
        u = UserService(db, settings).admin_reset_password(admin, uid, data.get("password", ""))
    except ValidationError as exc:
        return redirect("/admin/users", exc.message, "err")
    return redirect("/admin/users", _("Passwort von %(username)s zurückgesetzt, Sitzungen beendet.", username=u.username))


@router.post("/users/{uid}/delete", dependencies=write_guard)
async def delete_user(uid: int, request: Request, admin: User = Depends(admin_user), db: Session = Depends(get_db),
                      settings: Settings = Depends(settings_dep)):
    try:
        UserService(db, settings).delete_user(admin, uid)
    except ValidationError as exc:
        return redirect("/admin/users", exc.message, "err")
    return redirect("/admin/users", _("Benutzer gelöscht – samt Postfächern, Listen und Protokoll."))


# ------------------------------------------------------------------ Globale Listen


def _lists(request, db, settings, admin, error=None, status=200, form=None):
    svc = RuleService(db)
    rows, _x = svc.list_rules(admin, RuleFilter(source="global", limit=1000))
    return render(request, "admin_lists.html", status_code=status, active_nav="global_lists", rows=rows,
                  types=RULE_TYPE_LABELS, brands=AdminService(db, settings).brands(admin),
                  heuristics=AdminService(db, settings).heuristics(admin), error=error, form=form or {})


@router.get("/lists")
def global_lists(request: Request, admin: User = Depends(admin_user), db: Session = Depends(get_db),
                 settings: Settings = Depends(settings_dep)):
    return _lists(request, db, settings, admin)


@router.post("/lists/rules", dependencies=write_guard)
async def add_global_rule(request: Request, admin: User = Depends(admin_user), db: Session = Depends(get_db),
                          settings: Settings = Depends(settings_dep)):
    data = await form_dict(request)
    try:
        r = RuleService(db).add_rule(admin, data.get("kind", "black"), data.get("type") or None,
                                     data.get("value", ""), comment=data.get("comment"), global_=True)
    except ValidationError as exc:
        return _lists(request, db, settings, admin, exc.message, 400, data)
    return redirect("/admin/lists", _("Globaler Eintrag „%(value)s“ angelegt.", value=r.value))


@router.post("/lists/rules/{rid}/toggle", dependencies=write_guard)
async def toggle_global_rule(rid: int, request: Request, admin: User = Depends(admin_user),
                             db: Session = Depends(get_db)):
    data = await form_dict(request)
    RuleService(db).set_enabled(admin, rid, data.get("enabled") == "1")
    return redirect("/admin/lists")


@router.post("/lists/rules/{rid}/delete", dependencies=write_guard)
async def delete_global_rule(rid: int, request: Request, admin: User = Depends(admin_user),
                             db: Session = Depends(get_db)):
    RuleService(db).delete_rule(admin, rid)
    return redirect("/admin/lists", _("Eintrag gelöscht."))


@router.post("/brands", dependencies=write_guard)
async def add_brand(request: Request, admin: User = Depends(admin_user), db: Session = Depends(get_db),
                    settings: Settings = Depends(settings_dep)):
    data = await form_dict(request)
    try:
        b = AdminService(db, settings).add_brand(admin, data.get("name", ""), data.get("domains", ""))
    except ValidationError as exc:
        return _lists(request, db, settings, admin, exc.message, 400, data)
    return redirect("/admin/lists#brands", _("Marke %(name)s angelegt.", name=b.name))


@router.post("/brands/{bid}", dependencies=write_guard)
async def update_brand(bid: int, request: Request, admin: User = Depends(admin_user), db: Session = Depends(get_db),
                       settings: Settings = Depends(settings_dep)):
    data = await form_dict(request)
    svc = AdminService(db, settings)
    try:
        if data.get("action") == "delete":
            svc.delete_brand(admin, bid)
            return redirect("/admin/lists#brands", _("Marke gelöscht."))
        svc.update_brand(admin, bid, domains=data.get("domains"),
                         enabled=(data.get("enabled") == "1") if "enabled" in data else None)
    except ValidationError as exc:
        return _lists(request, db, settings, admin, exc.message, 400)
    return redirect("/admin/lists#brands", _("Marke gespeichert."))


@router.post("/heuristics/{key}", dependencies=write_guard)
async def heuristic(key: str, request: Request, admin: User = Depends(admin_user), db: Session = Depends(get_db),
                    settings: Settings = Depends(settings_dep)):
    form = await request.form()
    svc = AdminService(db, settings)
    options = {k[4:]: (form.get(k) if k == "opt_extra_domains" else True) for k in form.keys() if k.startswith("opt_")}
    # nicht angehakte Optionen ausdrücklich auf False setzen
    for h in svc.heuristics(admin):
        if h["key"] == key:
            for opt, val in h["options"].items():
                if isinstance(val, bool) and opt not in options:
                    options[opt] = False
    try:
        weights = {k[2:]: form.get(k) for k in form.keys() if k.startswith("w_")}
        svc.set_heuristic(admin, key, enabled=form.get("enabled") == "1", options=options, weights=weights)
    except ValidationError as exc:
        return _lists(request, db, settings, admin, exc.message, 400)
    return redirect("/admin/lists#heuristics", _("Heuristik gespeichert."))


# ------------------------------------------------------------------ Admin-Protokoll


@router.get("/audit")
def audit_log(request: Request, type: str = "", actor: str = "", page: int = 1, admin: User = Depends(admin_user),
              db: Session = Depends(get_db)):
    entries, total = audit.query(db, type or None, int_or_none(actor), page)
    return render(request, "admin_audit.html", active_nav="audit", entries=entries, total=total, page=max(1, page),
                  per_page=audit.PER_PAGE, types=audit.TYPE_LABELS, actors=audit.actors(db),
                  query={"type": type, "actor": actor})


# ------------------------------------------------------------------ System


@router.get("/system")
def system(request: Request, admin: User = Depends(admin_user), db: Session = Depends(get_db),
           settings: Settings = Depends(settings_dep)):
    sched = getattr(request.app.state, "scheduler", None)
    info = AdminService(db, settings).system_info(admin, sched.jobs() if sched else [])
    bridge = getattr(request.app.state, "mqtt", None)
    return render(request, "admin_system.html", active_nav="system", info=info,
                  mqtt=bridge.status() if bridge is not None else {"enabled": False})
