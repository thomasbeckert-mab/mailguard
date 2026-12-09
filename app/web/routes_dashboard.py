"""Dashboard: Kennzahlen, Postfächer, Vorschläge, letzte Aktionen."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.db.models import Mailbox, User
from app.i18n import _
from app.services import stats, undo
from app.services.suggestions import SuggestionService
from app.web.deps import current_user, get_db, settings_dep
from app.db.scoping import NotFound
from app.web.helpers import back, form_dict, int_or_none, write_guard
from app.web.templating import redirect, render

router = APIRouter()


@router.get("/")
def dashboard(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
              settings: Settings = Depends(settings_dep)):
    data = stats.dashboard(db, settings, user)
    boxes = [r.mailbox for r in data.mailboxes]
    return render(request, "dashboard.html", active_nav="dashboard", d=data,
                  suggestions=SuggestionService(db).list_open(user, limit=3),
                  all_dry=bool(boxes) and all(b.dry_run for b in boxes), mailbox_count=len(boxes),
                  scheduler=getattr(request.app.state, "scheduler", None),
                  undoable=undo.undoable_ids(db, user.id, [e.action_id for e in data.recent if e.action != "undone"]))


@router.post("/run", dependencies=write_guard)
async def run_now(request: Request, user: User = Depends(current_user)):
    data = await form_dict(request)
    raw = data.get("mailbox_id")
    mailbox_id = int_or_none(raw)
    if raw and mailbox_id is None:
        raise NotFound()  # manipulierte ID
    ids = request.app.state.runner.run_now(user, mailbox_id)
    if not ids:
        return redirect(back(request, "/"), _("Kein aktives Postfach vorhanden."), "warn")
    text = _("Prüfung gestartet. Ergebnisse erscheinen im Protokoll.") if len(ids) == 1 else \
        _("Prüfung für %(n)s Postfächer gestartet. Ergebnisse erscheinen im Protokoll.", n=len(ids))
    return redirect(back(request, "/"), text)


@router.post("/dry-run", dependencies=write_guard)
async def toggle_dry_run(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
                         settings: Settings = Depends(settings_dep)):
    if settings.dry_run:
        return redirect("/", _("Dry-Run ist global über DRY_RUN eingeschaltet und hier nicht änderbar."), "warn")
    data = await form_dict(request, checkboxes=("enabled",))
    boxes = list(db.scalars(select(Mailbox).where(Mailbox.owner_id == user.id)))
    for b in boxes:
        b.dry_run = data["enabled"]
    return redirect("/", _("Dry-Run für alle deine Postfächer eingeschaltet.") if data["enabled"]
                    else _("Dry-Run für alle deine Postfächer ausgeschaltet."))
