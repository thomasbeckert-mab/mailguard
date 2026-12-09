"""REST-API (v1) für Skripte und Hausautomation.

Anmeldung nur per ``Authorization: Bearer mg_…`` (API-Token aus dem Profil) – Cookies zählen hier nicht,
deshalb braucht die API kein CSRF-Token. Jede Anfrage läuft mit den Rechten des Token-Besitzers über
dieselbe Service-Schicht wie die Oberfläche; Tokens mit Berechtigung „read“ dürfen nichts ändern.
"""
from __future__ import annotations

from datetime import date, datetime, timezone
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import AfterValidator, BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.config import Settings
from app.db.models import ApiToken, MailAction, User
from app.db.scoping import NotFound
from app.i18n import _
from app.services import audit, logs, stats, undo
from app.services.api_tokens import ApiTokenService
from app.services.mailboxes import MailboxService
from app.services.rules import RuleFilter, RuleService, expiry_from_days
from app.services.suggestions import SuggestionService
from app.services.users import UserService
from app.web.deps import get_db, settings_dep

bearer = HTTPBearer(auto_error=False, description="API-Token aus dem Profil (beginnt mit `mg_`)")


def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(status_code=401, detail=detail, headers={"WWW-Authenticate": "Bearer"})


def api_token(request: Request, cred: HTTPAuthorizationCredentials | None = Depends(bearer),
              db: Session = Depends(get_db), settings: Settings = Depends(settings_dep)) -> ApiToken:
    if cred is None:
        raise _unauthorized("API-Token fehlt (Header „Authorization: Bearer mg_…“).")
    tok = ApiTokenService(db).resolve(cred.credentials)
    if tok is None:
        raise _unauthorized("API-Token ungültig, abgelaufen oder widerrufen.")
    if UserService(db, settings).totp_setup_needed(tok.user):
        raise HTTPException(status_code=403, detail=_("Zwei-Faktor-Anmeldung ist vorgeschrieben, aber noch nicht eingerichtet."))
    audit.set_actor(db, tok.user)
    request.state.api_token = tok
    return tok


def api_user(tok: ApiToken = Depends(api_token)) -> User:
    return tok.user


def write_user(tok: ApiToken = Depends(api_token)) -> User:
    if tok.scope != "write":
        raise HTTPException(status_code=403, detail=_("Dieses Token darf nur lesen (Berechtigung „read“)."))
    return tok.user


router = APIRouter(prefix="/api/v1", tags=["mailguard"])

# ------------------------------------------------------------------ Schemas


def _utc(value: datetime | None) -> datetime | None:
    return value.replace(tzinfo=timezone.utc) if value is not None and value.tzinfo is None else value


Utc = Annotated[datetime, AfterValidator(_utc)]


class Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class Me(Out):
    id: int
    username: str
    role: str
    token_name: str
    token_scope: Literal["read", "write"]


class MailboxOut(Out):
    id: int
    email: str
    provider: str
    status: str = Field(description="new, ok, reauth (neu anmelden) oder error")
    last_error: str | None
    last_run_at: Utc | None
    enabled: bool
    dry_run: bool
    use_idle: bool
    spam_folder: str | None
    checked_folders: list[str]
    control_folders: bool
    retention_days: int = Field(description="Wirksame Löschfrist in Tagen")
    moved_today: int = Field(0, description="Heute wirklich in den Spam verschoben")
    dry_run_today: int = Field(0, description="Heute im Dry-Run erkannt (nicht verschoben)")


class StatsOut(BaseModel):
    moved_today: int
    moved_yesterday: int
    moved_week: int
    week_by_source: dict[str, int]
    deletions_next_24h: int
    deletion_mode: Literal["trash", "delete"]
    open_suggestions: int
    problems: list[str]
    last_run_at: Utc | None
    mailboxes: list[MailboxOut]


class RuleOut(Out):
    id: int
    kind: Literal["white", "black"]
    type: str
    value: str
    header_name: str | None
    match_mode: str | None
    mailbox_ids: list[int] | None
    comment: str | None
    source: str
    enabled: bool
    is_global: bool = Field(False, description="Vom Admin gepflegt – nur „für mich“ abschaltbar")
    hits: int
    last_hit_at: Utc | None
    expires_at: Utc | None
    created_at: Utc


class RulePage(BaseModel):
    total: int
    items: list[RuleOut]


class RuleIn(BaseModel):
    kind: Literal["white", "black"]
    value: str = Field(min_length=1, max_length=1000)
    type: Literal["address", "domain", "wildcard", "regex", "subject", "header"] | None = Field(
        None, description="Leer = automatisch erkennen (Adresse oder Domain)")
    header_name: str | None = None
    match_mode: Literal["contains", "regex"] | None = None
    comment: str | None = Field(None, max_length=500)
    mailbox_ids: list[int] | None = Field(None, description="Nur für diese eigenen Postfächer; leer = alle")
    retro: bool = Field(False, description="Blacklist: vorhandene Mails der letzten Tage rückwirkend prüfen")
    expires_days: int | None = Field(None, ge=1, le=3650, description="Befristet: greift nur so viele Tage")


class RulePatch(BaseModel):
    enabled: bool | None = None
    value: str | None = Field(None, min_length=1, max_length=1000)
    comment: str | None = Field(None, max_length=500)
    mailbox_ids: list[int] | None = None
    expires_days: int | None = Field(None, ge=0, le=3650, description="Ab jetzt so viele Tage gültig; 0 = unbefristet")


class SuggestionOut(Out):
    id: int
    kind: Literal["white", "black"]
    value: str
    value_type: str
    reason: str
    detail: str | None
    rule_label: str | None
    count: int
    mailbox_id: int | None
    created_at: Utc


class LogOut(Out):
    id: int
    created_at: Utc
    mailbox_id: int | None
    level: str
    action: str
    source: str | None
    sender: str | None
    subject: str | None
    rule_label: str | None
    message: str | None
    dry_run: bool
    action_id: int | None
    undoable: bool = False


class LogPage(BaseModel):
    total: int
    page: int
    per_page: int
    items: list[LogOut]


class RunOut(BaseModel):
    started: list[int] = Field(description="IDs der Postfächer, deren Prüfung gestartet wurde")


class ResultOut(BaseModel):
    ok: bool
    message: str


class UndoIn(BaseModel):
    whitelist: bool = Field(False, description="Absender zusätzlich auf die Whitelist setzen")


class AcceptIn(BaseModel):
    disable_rule: bool = Field(False, description="Die Regel, die gegriffen hat, für mich abschalten")


def _rule(r) -> RuleOut:
    out = RuleOut.model_validate(r, from_attributes=True)
    out.is_global = r.owner_id is None
    return out


# ------------------------------------------------------------------ Konto & Kennzahlen


@router.get("/me", response_model=Me, summary="Eigenes Konto und Token")
def me(tok: ApiToken = Depends(api_token)):
    u = tok.user
    return Me(id=u.id, username=u.username, role=u.role, token_name=tok.name, token_scope=tok.scope)


@router.get("/stats", response_model=StatsOut, summary="Kennzahlen wie auf dem Dashboard")
def get_stats(user: User = Depends(api_user), db: Session = Depends(get_db), settings: Settings = Depends(settings_dep)):
    d = stats.dashboard(db, settings, user)
    return StatsOut(
        moved_today=d.today, moved_yesterday=d.yesterday, moved_week=d.week,
        week_by_source={k or "": v for k, v in d.week_by_source.items()}, deletions_next_24h=d.deletions_24h,
        deletion_mode=d.deletion_mode, open_suggestions=SuggestionService(db).count_open(user),
        problems=d.problems, last_run_at=d.last_run,
        mailboxes=[_mailbox(r.mailbox, r.retention, r.hits_today, r.dry_today) for r in d.mailboxes])


# ------------------------------------------------------------------ Postfächer


def _mailbox(mb, retention: int, moved: int = 0, dry: int = 0) -> MailboxOut:
    data = {k: getattr(mb, k) for k in MailboxOut.model_fields if hasattr(mb, k)}
    data.update(retention_days=retention, moved_today=moved, dry_run_today=dry)
    return MailboxOut(**data)


@router.get("/mailboxes", response_model=list[MailboxOut], summary="Eigene Postfächer")
def list_mailboxes(user: User = Depends(api_user), db: Session = Depends(get_db),
                   settings: Settings = Depends(settings_dep)):
    return [_mailbox(r.mailbox, r.retention, r.hits_today, r.dry_today)
            for r in stats.dashboard(db, settings, user).mailboxes]


@router.get("/mailboxes/{mailbox_id}", response_model=MailboxOut, summary="Ein Postfach")
def get_mailbox(mailbox_id: int, user: User = Depends(api_user), db: Session = Depends(get_db),
                settings: Settings = Depends(settings_dep)):
    svc = MailboxService(db, settings)
    mb = svc.get(user, mailbox_id)
    row = next((r for r in stats.dashboard(db, settings, user).mailboxes if r.mailbox.id == mb.id), None)
    return _mailbox(mb, svc.effective_retention(mb), row.hits_today if row else 0, row.dry_today if row else 0)


@router.post("/mailboxes/{mailbox_id}/run", response_model=RunOut, status_code=202,
             summary="Postfach jetzt prüfen (läuft im Hintergrund)")
async def run_mailbox(mailbox_id: int, request: Request, user: User = Depends(write_user)):
    # async: die Läufe werden als Tasks in der Ereignisschleife gestartet; fremde IDs ergeben 404
    return RunOut(started=request.app.state.runner.run_now(user, mailbox_id))


@router.post("/run", response_model=RunOut, status_code=202, summary="Alle aktiven Postfächer jetzt prüfen")
async def run_all(request: Request, user: User = Depends(write_user)):
    return RunOut(started=request.app.state.runner.run_now(user, None))


# ------------------------------------------------------------------ Listen & Regeln


@router.get("/rules", response_model=RulePage, summary="Eigene und globale Listeneinträge")
def list_rules(kind: Literal["white", "black"] | None = None,
               source: str | None = Query(None, description="manual, sent, control, suggestion, import, global, "
                                                 "unused (ohne Treffer seit 180 Tagen) oder expired"),
               q: str | None = Query(None, description="Suche in Wert und Kommentar"),
               limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
               user: User = Depends(api_user), db: Session = Depends(get_db)):
    svc = RuleService(db)
    rows, total = svc.list_rules(user, RuleFilter(kind=kind, source=source or None, search=q or None,
                                                  limit=limit, offset=offset))
    off = svc.overrides(user, "rule")
    items = []
    for r in rows:
        item = _rule(r)
        if item.is_global and str(r.id) in off:
            item.enabled = False  # für diesen Benutzer abgeschaltet
        items.append(item)
    return RulePage(total=total, items=items)


@router.post("/rules", response_model=RuleOut, status_code=201, summary="Eintrag zur eigenen Liste hinzufügen")
async def add_rule(body: RuleIn, request: Request, user: User = Depends(write_user), db: Session = Depends(get_db)):
    rule = RuleService(db).add_rule(user, body.kind, body.type, body.value, comment=body.comment,
                                    mailbox_ids=body.mailbox_ids or None, header_name=body.header_name,
                                    match_mode=body.match_mode, expires_at=expiry_from_days(body.expires_days))
    if body.kind == "black" and body.retro:
        db.commit()  # der Hintergrundlauf muss den neuen Eintrag sehen
        request.app.state.runner.retro_rule_now(user, rule.id, rule.mailbox_ids or None)
    return _rule(rule)


@router.patch("/rules/{rule_id}", response_model=RuleOut,
              summary="Eintrag ändern oder an-/abschalten (globale nur „für mich“ an/aus)")
def patch_rule(rule_id: int, body: RulePatch, user: User = Depends(write_user), db: Session = Depends(get_db)):
    svc = RuleService(db)
    rule = svc.get_rule(user, rule_id)
    if rule.owner_id is None:
        if body.value is not None or body.comment is not None or body.mailbox_ids is not None \
                or body.expires_days is not None:
            raise HTTPException(status_code=403, detail=_("Globale Einträge pflegt der Admin – hier nur an/aus für dich."))
        if body.enabled is not None:
            svc.set_override(user, "rule", rule.id, not body.enabled)
        out = _rule(rule)
        out.enabled = str(rule.id) not in svc.overrides(user, "rule")
        return out
    if body.value is not None or body.comment is not None or body.mailbox_ids is not None \
            or body.expires_days is not None:
        extra = {} if body.expires_days is None else {"expires_at": expiry_from_days(body.expires_days)}
        rule = svc.update_rule(user, rule_id, value=body.value, comment=body.comment, mailbox_ids=body.mailbox_ids,
                               **extra)
    if body.enabled is not None:
        rule = svc.set_enabled(user, rule_id, body.enabled)
    db.flush()
    return _rule(rule)


@router.delete("/rules/{rule_id}", status_code=204, summary="Eigenen Eintrag löschen")
def delete_rule(rule_id: int, user: User = Depends(write_user), db: Session = Depends(get_db)):
    RuleService(db).delete_rule(user, rule_id)


# ------------------------------------------------------------------ Vorschläge


@router.get("/suggestions", response_model=list[SuggestionOut], summary="Offene Vorschläge")
def list_suggestions(user: User = Depends(api_user), db: Session = Depends(get_db)):
    return SuggestionService(db).list_open(user)


@router.post("/suggestions/{sid}/accept", response_model=SuggestionOut, summary="Vorschlag übernehmen")
def accept_suggestion(sid: int, body: AcceptIn | None = None, user: User = Depends(write_user),
                      db: Session = Depends(get_db)):
    return SuggestionService(db).accept(user, sid, disable_rule=bool(body and body.disable_rule))


@router.post("/suggestions/{sid}/dismiss", response_model=SuggestionOut, summary="Vorschlag verwerfen")
def dismiss_suggestion(sid: int, user: User = Depends(write_user), db: Session = Depends(get_db)):
    return SuggestionService(db).dismiss(user, sid)


# ------------------------------------------------------------------ Protokoll & Rückgängig


@router.get("/log", response_model=LogPage, summary="Protokoll (neueste zuerst, 50 je Seite)")
def get_log(mailbox_id: int | None = None, action: str | None = None, source: str | None = None,
            date_from: date | None = None, date_to: date | None = None, q: str | None = None,
            page: int = Query(1, ge=1), user: User = Depends(api_user), db: Session = Depends(get_db),
            settings: Settings = Depends(settings_dep)):
    f = logs.LogFilter(mailbox_id=mailbox_id, action=action or None, source=source or None, date_from=date_from,
                       date_to=date_to, search=q or None, page=page)
    entries, total = logs.query(db, settings, user, f)
    can = undo.undoable_ids(db, user.id, [e.action_id for e in entries if e.action != "undone"])
    items = []
    for e in entries:
        item = LogOut.model_validate(e, from_attributes=True)
        item.undoable = e.action != "undone" and e.action_id in can
        items.append(item)
    return LogPage(total=total, page=page, per_page=logs.PER_PAGE, items=items)


@router.post("/actions/{action_id}/undo", response_model=ResultOut,
             summary="Verschieben oder Löschen rückgängig machen (bis 7 Tage)")
async def undo_action(action_id: int, request: Request, body: UndoIn | None = None,
                      user: User = Depends(write_user), db: Session = Depends(get_db)):
    act = db.get(MailAction, action_id)
    if act is None or act.owner_id != user.id:
        raise NotFound()  # fremde Aktionen gibt es für diesen Benutzer nicht
    res = await request.app.state.runner.undo(user.id, action_id, whitelist=bool(body and body.whitelist), via="API")
    if not res.ok:
        raise HTTPException(status_code=409, detail=res.message)
    return ResultOut(ok=True, message=res.message)
