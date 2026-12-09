"""Listen & Regeln: Whitelist, Blacklist, Heuristiken, Import und Export."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request, UploadFile
from fastapi.responses import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.db.models import HeuristicConfig, Mailbox, MovedMail, Rule, Subscription, User
from app.db.scoping import visible
from app.i18n import _
from app.lists.validation import RULE_TYPE_LABELS
from app.rules.base import HEURISTICS, load_plugins
from app.services.errors import ValidationError
from app.services.listio import export_lists, import_file
from app.services.shared_lists import SharedListService
from app.services.rules import EXPIRY_CHOICES, UNUSED_DAYS, RuleFilter, RuleService, expiry_from_days
from app.web.deps import current_user, get_db, settings_dep
from app.web.helpers import back, form_dict, int_or_none, write_guard
from app.db.base import utcnow
from app.jobs.runner import RETRO_RULE_DAYS
from app.web.templating import is_htmx, redirect, render

router = APIRouter(prefix="/lists")
load_plugins()

SOURCES = [("", "Alle"), ("manual", "Manuell"), ("sent", "Gesendet"), ("control", "Steuerordner"),
           ("suggestion", "Vorschlag"), ("import", "Import"), ("global", "Global"), ("subscriptions", "Abos"),
           ("unused", "Ungenutzt"), ("expired", "Abgelaufen")]


def heuristic_cards(db: Session, user: User) -> list[dict]:
    configs = {c.key: c for c in db.scalars(select(HeuristicConfig))}
    off = RuleService(db).overrides(user, "heuristic")
    hits = dict(db.execute(select(MovedMail.rule_ref, func.count(MovedMail.id)).where(
        MovedMail.owner_id == user.id, MovedMail.rule_ref.like("heuristic:%")).group_by(MovedMail.rule_ref)).all())
    cards = []
    for key, cls in HEURISTICS.items():
        cfg = configs.get(key)
        inst = cls(options=cfg.options if cfg else None)  # wirksame Punkte (inkl. Einstellung des Admins)
        points = [(cls.weight_labels.get(sig, ""), w) for sig, w in inst.weights.items()]
        cards.append({"key": key, "title": cls.title, "description": cls.description, "example": cls.example,
                      "global_on": cfg.enabled if cfg else cls.default_enabled, "mine_on": key not in off,
                      "hits": hits.get(f"heuristic:{key}", 0), "points": points})
    return cards


def page_context(db: Session, user: User, tab: str, source: str, q: str, kind: str | None = None) -> dict:
    svc = RuleService(db)
    counts = svc.counts(user)
    ctx: dict = {"tab": tab, "source": source, "q": q, "counts": counts, "sources": SOURCES, "retro_days": RETRO_RULE_DAYS,
                 "types": RULE_TYPE_LABELS, "rows": [], "subs": [], "total": 0,
                 "mailboxes": list(db.scalars(select(Mailbox).where(Mailbox.owner_id == user.id))),
                 "overrides": svc.overrides(user, "rule"), "sub_off": svc.overrides(user, "subscription"),
                 "shared_count": SharedListService(db).count(user), "expiry_choices": EXPIRY_CHOICES, "unused_days": UNUSED_DAYS, "now": utcnow(), "cleanup": {}}
    subs = [s for s in db.scalars(visible(Subscription, user).where(Subscription.enabled.is_(True)))]
    ctx["sub_counts"] = {k: sum(1 for s in subs if s.kind == k) for k in ("white", "black")}
    if tab == "heuristics":
        ctx["heuristics"] = heuristic_cards(db, user)
        return ctx
    if tab in ("white", "black"):
        ctx["cleanup"] = svc.cleanup_counts(user, tab)
    if source != "subscriptions":
        rows, total = svc.list_rules(user, RuleFilter(kind=tab, source=source or None, search=q or None))
        ctx["rows"], ctx["total"] = rows, total
    if source in ("", "subscriptions") and not q:  # bei „Ungenutzt“/„Abgelaufen“ keine Abos
        ctx["subs"] = [s for s in subs if s.kind == tab]
    return ctx


@router.get("")
def lists(request: Request, tab: str = "black", source: str = "", q: str = "", user: User = Depends(current_user),
          db: Session = Depends(get_db)):
    tab = tab if tab in ("white", "black", "heuristics") else "black"
    return render(request, "lists.html", active_nav="lists", **page_context(db, user, tab, source, q), error=None,
                  form={})


@router.post("/rules", dependencies=write_guard)
async def add_rule(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    data = await form_dict(request)
    kind = data.get("kind", "black")
    mb = int_or_none(data.get("mailbox_id"))
    try:
        rule = RuleService(db).add_rule(user, kind, data.get("type") or None, data.get("value", ""),
                                        comment=data.get("comment"), mailbox_ids=[mb] if mb else None,
                                        expires_at=expiry_from_days(data.get("days")))
    except ValidationError as exc:
        ctx = page_context(db, user, kind if kind in ("white", "black") else "black", "", "")
        return render(request, "lists.html", status_code=400, active_nav="lists", **ctx, error=exc.message, form=data)
    text = _("„%(value)s“ zur Whitelist hinzugefügt.", value=rule.value) if kind == "white" \
        else _("„%(value)s“ zur Blacklist hinzugefügt.", value=rule.value)
    if kind == "black" and data.get("retro") == "1":
        db.commit()  # der Hintergrundlauf muss den neuen Eintrag sehen
        if request.app.state.runner.retro_rule_now(user, rule.id, rule.mailbox_ids or None):
            text += " " + _("Vorhandene Mails der letzten %(n)s Tage werden im Hintergrund geprüft – Ergebnis im Protokoll.",
                            n=RETRO_RULE_DAYS)
    return redirect(f"/lists?tab={kind}", text)


@router.post("/rules/{rule_id}/toggle", dependencies=write_guard)
async def toggle_rule(rule_id: int, request: Request, user: User = Depends(current_user),
                      db: Session = Depends(get_db)):
    data = await form_dict(request)
    svc = RuleService(db)
    rule = svc.get_rule(user, rule_id)
    on = data.get("enabled") == "1"
    if rule.owner_id is None:  # globaler Eintrag: nur "für mich" an/aus
        svc.set_override(user, "rule", rule.id, not on)
    else:
        svc.set_enabled(user, rule.id, on)
    if is_htmx(request):
        return render(request, "_toggle.html", url=f"/lists/rules/{rule.id}/toggle", on=on,
                      label=f"{rule.value} aktiv")
    return redirect(back(request, "/lists"))


@router.post("/rules/{rule_id}/delete", dependencies=write_guard)
async def delete_rule(rule_id: int, request: Request, user: User = Depends(current_user),
                      db: Session = Depends(get_db)):
    svc = RuleService(db)
    value = svc.get_rule(user, rule_id).value
    svc.delete_rule(user, rule_id)
    return redirect(back(request, "/lists"), _("„%(value)s“ entfernt.", value=value))


@router.get("/rules/{rule_id}/edit")
def edit_rule_form(rule_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    rule = RuleService(db).get_rule(user, rule_id)
    if rule.owner_id is None and not user.is_admin:
        return redirect("/lists", _("Globale Einträge pflegt der Admin – du kannst sie nur für dich abschalten."), "warn")
    return render(request, "rule_edit.html", active_nav="lists", rule=rule, types=RULE_TYPE_LABELS, error=None,
                  mailboxes=list(db.scalars(select(Mailbox).where(Mailbox.owner_id == user.id))))


@router.post("/rules/{rule_id}/edit", dependencies=write_guard)
async def edit_rule(rule_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    data = await form_dict(request)
    svc = RuleService(db)
    rule = svc.get_rule(user, rule_id)
    mb = int_or_none(data.get("mailbox_id"))
    try:
        is_header = (data.get("type") or rule.type) == "header"
        svc.update_rule(user, rule_id, value=data.get("value"), type_=data.get("type"), comment=data.get("comment", ""),
                        mailbox_ids=[mb] if mb else ([] if rule.owner_id else None),
                        match_mode=data.get("match_mode") or None,
                        header_name="" if is_header else None,  # "Name: Wert" steht im Feld
                        **_expiry_change(data.get("expiry")))
    except ValidationError as exc:
        db.rollback()
        rule = svc.get_rule(user, rule_id)
        return render(request, "rule_edit.html", status_code=400, active_nav="lists", rule=rule,
                      types=RULE_TYPE_LABELS, error=exc.message,
                      mailboxes=list(db.scalars(select(Mailbox).where(Mailbox.owner_id == user.id))))
    tab = rule.kind
    return redirect(f"/lists?tab={tab}" if rule.owner_id else "/admin/lists", _("Eintrag gespeichert."))


def _expiry_change(choice: str | None) -> dict:
    """Auswahl im Bearbeiten-Formular: leer = unverändert, "none" = unbefristet, Zahl = ab jetzt so viele Tage."""
    if not choice:
        return {}
    if choice == "none":
        return {"expires_at": None}
    return {"expires_at": expiry_from_days(choice)}


# ------------------------------------------------------------------ Geteilte Listen


@router.get("/shared")
def shared_page(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return render(request, "lists_shared.html", active_nav="lists", views=SharedListService(db).views(user),
                  types=RULE_TYPE_LABELS, counts=RuleService(db).counts(user), error=None)


def _shared_redirect(list_id: int | None, text: str, kind: str = "ok"):
    return redirect("/lists/shared" + (f"#list-{list_id}" if list_id else ""), text, kind)


@router.post("/shared", dependencies=write_guard)
async def shared_create(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    data = await form_dict(request)
    try:
        lst = SharedListService(db).create(user, data.get("name", ""), data.get("kind", "black"))
    except ValidationError as exc:
        return _shared_redirect(None, exc.message, "err")
    return _shared_redirect(lst.id, _("Liste „%(name)s“ angelegt. Jetzt Mitglieder einladen.", name=lst.name))


@router.post("/shared/{list_id}/delete", dependencies=write_guard)
async def shared_delete(list_id: int, request: Request, user: User = Depends(current_user),
                        db: Session = Depends(get_db)):
    SharedListService(db).delete(user, list_id)
    return _shared_redirect(None, _("Geteilte Liste gelöscht."))


@router.post("/shared/{list_id}/members", dependencies=write_guard)
async def shared_invite(list_id: int, request: Request, user: User = Depends(current_user),
                        db: Session = Depends(get_db)):
    data = await form_dict(request, checkboxes=("can_edit",))
    try:
        other = SharedListService(db).share(user, list_id, data.get("username", ""), data["can_edit"])
    except ValidationError as exc:
        return _shared_redirect(list_id, exc.message, "err")
    return _shared_redirect(list_id, _("Mit %(name)s geteilt (darf bearbeiten).", name=other.username) if data["can_edit"]
                            else _("Mit %(name)s geteilt.", name=other.username))


@router.post("/shared/{list_id}/members/{member_id}/remove", dependencies=write_guard)
async def shared_remove_member(list_id: int, member_id: int, request: Request, user: User = Depends(current_user),
                               db: Session = Depends(get_db)):
    SharedListService(db).unshare(user, list_id, member_id)
    if member_id == user.id:
        return _shared_redirect(None, _("Du hast die Liste verlassen."))
    return _shared_redirect(list_id, _("Mitglied entfernt."))


@router.post("/shared/{list_id}/rules", dependencies=write_guard)
async def shared_add(list_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    data = await form_dict(request)
    try:
        rule = SharedListService(db).add_entry(user, list_id, data.get("value", ""), data.get("type") or None,
                                               data.get("comment"))
    except ValidationError as exc:
        return _shared_redirect(list_id, exc.message, "err")
    return _shared_redirect(list_id, _("„%(value)s“ hinzugefügt – gilt für alle Mitglieder.", value=rule.value))


@router.post("/shared/{list_id}/rules/{rule_id}/delete", dependencies=write_guard)
async def shared_remove(list_id: int, rule_id: int, request: Request, user: User = Depends(current_user),
                        db: Session = Depends(get_db)):
    value = SharedListService(db).remove_entry(user, list_id, rule_id)
    return _shared_redirect(list_id, f"„{value}“ entfernt.")


@router.post("/shared/{list_id}/rules/{rule_id}/toggle", dependencies=write_guard)
async def shared_toggle(list_id: int, rule_id: int, request: Request, user: User = Depends(current_user),
                        db: Session = Depends(get_db)):
    data = await form_dict(request)
    rule = SharedListService(db).toggle_entry(user, list_id, rule_id, data.get("enabled") == "1")
    return _shared_redirect(list_id, f"„{rule.value}“ {'eingeschaltet' if rule.enabled else 'ausgeschaltet'}.")


@router.post("/cleanup", dependencies=write_guard)
async def cleanup(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    data = await form_dict(request)
    kind, what = data.get("kind", "black"), data.get("what", "")
    try:
        n = RuleService(db).cleanup(user, kind, what)
    except ValidationError as exc:
        return redirect(f"/lists?tab={kind}", exc.message, "err")
    if what == "unused":
        text = _("%(n)s ungenutzte Einträge gelöscht.", n=n) if n else _("Keine ungenutzten Einträge.")
    else:
        text = _("%(n)s abgelaufene Einträge gelöscht.", n=n) if n else _("Keine abgelaufenen Einträge.")
    return redirect(f"/lists?tab={kind}", text)


@router.post("/override", dependencies=write_guard)
async def override(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    data = await form_dict(request)
    disabled = data.get("disabled") == "1"
    try:
        RuleService(db).set_override(user, data.get("target_type", ""), data.get("target_key", ""), disabled)
    except ValidationError as exc:
        return redirect(back(request, "/lists"), exc.message, "err")
    if is_htmx(request) and data.get("target_type") == "heuristic":
        return render(request, "_toggle.html", url="/lists/override", on=not disabled,
                      label=data.get("label", ""), extra={"target_type": "heuristic",
                                                          "target_key": data.get("target_key")}, override=True)
    return redirect(back(request, "/lists"), _("Für dich abgeschaltet.") if disabled else _("Für dich wieder eingeschaltet."))


@router.post("/quick-white", dependencies=write_guard)
async def quick_white(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return await _quick(request, user, db, "white")


@router.post("/quick-black", dependencies=write_guard)
async def quick_black(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return await _quick(request, user, db, "black")


async def _quick(request: Request, user: User, db: Session, kind: str):
    data = await form_dict(request)
    value = (data.get("value") or "").strip()
    type_ = data.get("type") or None
    try:
        RuleService(db).add_rule(user, kind, type_, value)
    except ValidationError as exc:
        return redirect(back(request, "/"), _("%(value)s: %(message)s", value=value, message=exc.message), "warn")
    return redirect(back(request, "/"), _("„%(value)s“ steht jetzt auf der Whitelist.", value=value) if kind == "white"
                    else _("„%(value)s“ steht jetzt auf der Blacklist.", value=value))


@router.post("/import", dependencies=write_guard)
async def do_import(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    form = await request.form()
    upload: UploadFile | None = form.get("file")  # type: ignore[assignment]
    kind = str(form.get("kind") or "black")
    if upload is None or not getattr(upload, "filename", ""):
        return redirect(f"/lists?tab={kind}", _("Bitte eine Datei auswählen."), "warn")
    data = await upload.read(50 * 1024 * 1024 + 1)
    try:
        res = import_file(db, user, data, filename=upload.filename, fmt=str(form.get("format") or "") or None,
                          kind=kind, rule_type=str(form.get("rule_type") or "") or None,
                          global_=bool(form.get("global")) and user.is_admin)
    except ValidationError as exc:
        return redirect(back(request, f"/lists?tab={kind}"), exc.message, "err")
    text = res.message + (" Beispiele: " + "; ".join(res.errors[:3]) if res.errors else "")
    return redirect(back(request, f"/lists?tab={kind}"), text, "ok" if not res.invalid else "warn")


@router.get("/export")
def do_export(fmt: str = "csv", kind: str = "", scope: str = "mine", user: User = Depends(current_user),
              db: Session = Depends(get_db)):
    try:
        content, mime, name = export_lists(db, user, fmt, kind or None, global_=(scope == "global"))
    except ValidationError as exc:
        return redirect("/lists", exc.message, "err")
    return Response(content, media_type=mime, headers={"Content-Disposition": f'attachment; filename="{name}"'})
