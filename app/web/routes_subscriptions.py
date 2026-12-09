"""Abos & DNSBL: externe Listen per URL und Online-Reputationslisten (RFC 5782)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from app.config import Settings
from app.db.models import User
from app.dnsbl.templates import TEMPLATES as DNSBL_TEMPLATES
from app.i18n import _
from app.lists.templates import TEMPLATES as LIST_TEMPLATES
from app.services.dnsbl import TYPE_LABELS, DnsblService
from app.services.errors import ValidationError
from app.services.rules import RuleService
from app.services.subscriptions import SubscriptionService
from app.web.deps import current_user, get_db, settings_dep
from app.web.helpers import back, form_dict, write_guard
from app.web.templating import is_htmx, redirect, render

router = APIRouter(prefix="/subscriptions")


def _ctx(db: Session, settings: Settings, user: User) -> dict:
    dsvc = DnsblService(db, settings)
    rules = RuleService(db)
    return {
        "subs": SubscriptionService(db, settings).list_visible(user),
        "dnsbls": dsvc.list_visible(user),
        "resolver": dsvc.resolver_status(),
        "list_templates": LIST_TEMPLATES, "dnsbl_templates": DNSBL_TEMPLATES, "type_labels": TYPE_LABELS,
        "sub_off": rules.overrides(user, "subscription"), "dnsbl_off": rules.overrides(user, "dnsbl"),
        "may_add": settings.allow_user_subscriptions or user.is_admin,
    }


@router.get("")
def page(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
         settings: Settings = Depends(settings_dep)):
    return render(request, "subscriptions.html", active_nav="subscriptions", **_ctx(db, settings, user), error=None,
                  form={})


# ------------------------------------------------------------------ Abos


@router.post("/add", dependencies=write_guard)
async def add(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
              settings: Settings = Depends(settings_dep)):
    data = await form_dict(request, checkboxes=("global",))
    svc = SubscriptionService(db, settings)
    try:
        if data.get("template"):
            sub = svc.create_from_template(user, data["template"], global_=data["global"])
        else:
            sub = svc.create(user, name=data.get("name", ""), url=data.get("url", ""), fmt=data.get("format", "txt"),
                             kind=data.get("kind", "black"), rule_type=data.get("rule_type", "domain"),
                             interval_hours=int(data.get("interval_hours") or 24), global_=data["global"])
    except (ValidationError, ValueError) as exc:
        return render(request, "subscriptions.html", status_code=400, active_nav="subscriptions",
                      **_ctx(db, settings, user), error=getattr(exc, "message", str(exc)), form=data)
    db.commit()
    out = await svc.refresh(sub)
    db.commit()
    return redirect("/subscriptions", _("Abo „%(name)s“ angelegt: %(message)s", name=sub.name, message=out.message), "ok" if out.status == "ok" else "warn")


@router.post("/carddav", dependencies=write_guard)
async def add_carddav(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
                      settings: Settings = Depends(settings_dep)):
    data = await form_dict(request)
    svc = SubscriptionService(db, settings)
    try:
        sub = svc.create_carddav(user, name=data.get("name", "") or "Kontakte", url=data.get("url", ""),
                                 username=data.get("username", ""), password=data.get("password", ""),
                                 interval_hours=int(data.get("interval_hours") or 12))
    except (ValidationError, ValueError) as exc:
        data.pop("password", None)  # nie ins Formular zurückschreiben
        return render(request, "subscriptions.html", status_code=400, active_nav="subscriptions",
                      **_ctx(db, settings, user), error=getattr(exc, "message", str(exc)), form=data)
    db.commit()
    out = await svc.refresh(sub)
    db.commit()
    return redirect("/subscriptions", _("Kontakte „%(name)s“ abonniert: %(message)s", name=sub.name, message=out.message),
                    "ok" if out.status == "ok" else "warn")


@router.post("/{sub_id}/refresh", dependencies=write_guard)
async def refresh(sub_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
                  settings: Settings = Depends(settings_dep)):
    svc = SubscriptionService(db, settings)
    out = await svc.refresh_by_actor(user, sub_id)
    db.commit()
    return redirect("/subscriptions", out.message, {"ok": "ok", "not_modified": "ok"}.get(out.status, "warn"))


@router.post("/{sub_id}/toggle", dependencies=write_guard)
async def toggle(sub_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
                 settings: Settings = Depends(settings_dep)):
    data = await form_dict(request)
    SubscriptionService(db, settings).update(user, sub_id, enabled=data.get("enabled") == "1")
    return redirect(back(request, "/subscriptions"))


@router.post("/{sub_id}/delete", dependencies=write_guard)
async def delete(sub_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
                 settings: Settings = Depends(settings_dep)):
    svc = SubscriptionService(db, settings)
    name = svc.get(user, sub_id).name
    svc.delete(user, sub_id)
    return redirect("/subscriptions", _("Abo „%(name)s“ entfernt.", name=name))


# ------------------------------------------------------------------ DNSBL


@router.post("/dnsbl/add", dependencies=write_guard)
async def dnsbl_add(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
                    settings: Settings = Depends(settings_dep)):
    data = await form_dict(request, checkboxes=("global", "query_txt", "uri_check"))
    svc = DnsblService(db, settings)
    try:
        if data.get("template"):
            d = svc.create_from_template(user, data["template"], global_=data["global"])
        else:
            codes = [{"match": c.split("=", 1)[0].strip(), "meaning": (c.split("=", 1)[1].strip() if "=" in c else "")}
                     for c in (data.get("return_codes") or "127.0.0.2").splitlines() if c.strip()]
            d = svc.create(user, name=data.get("name", ""), type_=data.get("type", "ip"), zone=data.get("zone", ""),
                           return_codes=codes, error_codes=[c for c in (data.get("error_codes") or "").split() if c],
                           key=data.get("key") or None, query_txt=data["query_txt"], uri_check=data["uri_check"],
                           global_=data["global"], test_entry=data.get("test_entry") or None)
    except ValidationError as exc:
        return render(request, "subscriptions.html", status_code=400, active_nav="subscriptions",
                      **_ctx(db, settings, user), error=exc.message, form=data)
    return redirect("/subscriptions", _("DNSBL „%(name)s“ angelegt (noch nicht aktiv). Vor dem Einschalten „Testeintrag prüfen“ und die Nutzungsbedingungen beachten.", name=d.name))


@router.post("/dnsbl/{dnsbl_id}/toggle", dependencies=write_guard)
async def dnsbl_toggle(dnsbl_id: int, request: Request, user: User = Depends(current_user),
                       db: Session = Depends(get_db), settings: Settings = Depends(settings_dep)):
    data = await form_dict(request)
    svc = DnsblService(db, settings)
    d = svc.get(user, dnsbl_id)
    on = data.get("enabled") == "1"
    try:
        if d.owner_id is None and not user.is_admin:
            RuleService(db).set_override(user, "dnsbl", d.id, not on)
        else:
            svc.set_enabled(user, d.id, on)
    except ValidationError as exc:
        return redirect("/subscriptions", exc.message, "err")
    if is_htmx(request):
        return render(request, "_toggle.html", url=f"/subscriptions/dnsbl/{d.id}/toggle", on=on, label=f"{d.name} aktiv")
    return redirect("/subscriptions")


@router.post("/dnsbl/{dnsbl_id}/test", dependencies=write_guard)
async def dnsbl_test(dnsbl_id: int, request: Request, user: User = Depends(current_user),
                     db: Session = Depends(get_db), settings: Settings = Depends(settings_dep)):
    res = await DnsblService(db, settings).test_entry(user, dnsbl_id)
    if is_htmx(request):
        return render(request, "_dnsbl_test.html", res=res)
    return redirect("/subscriptions", res.message, "ok" if res.ok else "err")


@router.get("/dnsbl/{dnsbl_id}/codes")
def dnsbl_codes(dnsbl_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
                settings: Settings = Depends(settings_dep)):
    d = DnsblService(db, settings).get(user, dnsbl_id)
    editable = d.owner_id == user.id or (d.owner_id is None and user.is_admin)
    return render(request, "dnsbl_codes.html", active_nav="subscriptions", d=d, editable=editable, error=None)


@router.post("/dnsbl/{dnsbl_id}/codes", dependencies=write_guard)
async def dnsbl_codes_save(dnsbl_id: int, request: Request, user: User = Depends(current_user),
                           db: Session = Depends(get_db), settings: Settings = Depends(settings_dep)):
    data = await form_dict(request, checkboxes=("query_txt", "uri_check"))
    svc = DnsblService(db, settings)
    codes = []
    for line in (data.get("return_codes") or "").splitlines():
        if not line.strip():
            continue
        line, _, weight = line.partition("|")  # optional: „Code = Bedeutung | Punkte“
        match, _x, meaning = line.partition("=")
        codes.append({"match": match.strip(), "meaning": meaning.strip(), "weight": weight.strip() or None})
    fields = {"return_codes": codes, "error_codes": [c for c in (data.get("error_codes") or "").split() if c],
              "query_txt": data["query_txt"], "uri_check": data["uri_check"]}
    if "weight" in data:
        fields["weight"] = data.get("weight")
    if data.get("key"):
        fields["key"] = data["key"]
    try:
        svc.update(user, dnsbl_id, **fields)
    except ValidationError as exc:
        db.rollback()
        d = svc.get(user, dnsbl_id)
        return render(request, "dnsbl_codes.html", status_code=400, active_nav="subscriptions", d=d, editable=True,
                      error=exc.message)
    return redirect("/subscriptions", _("Rückgabecodes gespeichert."))


@router.post("/dnsbl/{dnsbl_id}/delete", dependencies=write_guard)
async def dnsbl_delete(dnsbl_id: int, request: Request, user: User = Depends(current_user),
                       db: Session = Depends(get_db), settings: Settings = Depends(settings_dep)):
    svc = DnsblService(db, settings)
    name = svc.get(user, dnsbl_id).name
    svc.delete(user, dnsbl_id)
    return redirect("/subscriptions", _("DNSBL „%(name)s“ entfernt.", name=name))
