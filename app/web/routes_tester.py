"""Regeltester: zeigt, welche Regeln greifen würden und warum. Im Postfach passiert nichts."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.db.models import Mailbox, User
from app.db.scoping import get_owned
from app.i18n import _
from app.rules.message import parse_headers
from app.services.errors import ValidationError
from app.services.tester import PROFILES, run_test
from app.web.deps import current_user, get_db, settings_dep
from app.web.helpers import form_dict, int_or_none, write_guard
from app.web.templating import is_htmx, render

router = APIRouter(prefix="/tester")

SAMPLE = ""


def _choices(db: Session, user: User) -> list[tuple[str, str]]:
    out = [(f"mb:{m.id}", m.email) for m in db.scalars(select(Mailbox).where(Mailbox.owner_id == user.id))]
    from app.providers.base import get_profile

    out += [(f"profile:{p}", _("Profil %(name)s", name=get_profile(p).name)) for p in PROFILES]
    return out


def _page(request, db, user, **ctx):
    ctx.setdefault("headers", "")
    ctx.setdefault("choice", "")
    ctx.setdefault("live", False)
    ctx.setdefault("outcome", None)
    ctx.setdefault("error", None)
    ctx.setdefault("mode", "paste")
    return render(request, "tester.html", active_nav="tester", choices=_choices(db, user),
                  mailboxes=list(db.scalars(select(Mailbox).where(Mailbox.owner_id == user.id))), **ctx)


@router.get("")
def tester(request: Request, mode: str = "paste", user: User = Depends(current_user), db: Session = Depends(get_db)):
    return _page(request, db, user, mode=mode if mode in ("paste", "mailbox") else "paste")


@router.post("", dependencies=write_guard)
async def evaluate(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
                   settings: Settings = Depends(settings_dep)):
    data = await form_dict(request, checkboxes=("live",))
    headers, choice, live = data.get("headers", ""), data.get("choice", ""), data["live"]
    try:
        outcome = await run_test(db, settings, user, headers, choice, live)
    except ValidationError as exc:
        if is_htmx(request):
            return render(request, "_tester_result.html", outcome=None, error=exc.message)
        return _page(request, db, user, headers=headers, choice=choice, live=live, error=exc.message)
    db.commit()  # DNSBL-Zähler
    if is_htmx(request):
        return render(request, "_tester_result.html", outcome=outcome, error=None)
    return _page(request, db, user, headers=headers, choice=choice, live=live, outcome=outcome)


@router.get("/mails")
async def recent_mails(request: Request, mailbox_id: int, user: User = Depends(current_user),
                       db: Session = Depends(get_db)):
    mb = get_owned(db, Mailbox, mailbox_id, user)

    async def task(_db, _mb, imap):
        await imap.select("INBOX", readonly=True)  # nur lesen, nichts ändern
        uids = (await imap.all_uids())[-25:]
        heads = await imap.fetch_headers(uids)
        out = []
        for h in reversed(heads):
            m = parse_headers(h.header)
            out.append({"uid": h.uid, "from": m.from_addr or m.from_name, "subject": m.subject, "date": h.internal_date})
        return out

    mails = await request.app.state.runner.execute(mb.id, task, ignore_backoff=True)
    return render(request, "_tester_mails.html", mb=mb, mails=mails)


@router.post("/mail", dependencies=write_guard)
async def evaluate_mail(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
                        settings: Settings = Depends(settings_dep)):
    data = await form_dict(request, checkboxes=("live",))
    mb = get_owned(db, Mailbox, data.get("mailbox_id"), user)
    uid = int_or_none(data.get("uid"))

    async def task(_db, _mb, imap):
        await imap.select("INBOX", readonly=True)
        heads = await imap.fetch_headers([uid]) if uid else []
        return heads[0].header.decode("utf-8", "replace") if heads else None

    raw = await request.app.state.runner.execute(mb.id, task, ignore_backoff=True)
    if not raw:
        return _page(request, db, user, mode="mailbox", error=_("Die Mail konnte nicht geladen werden."))
    outcome = await run_test(db, settings, user, raw, f"mb:{mb.id}", data["live"])
    db.commit()
    return _page(request, db, user, mode="paste", headers=raw, choice=f"mb:{mb.id}", live=data["live"],
                 outcome=outcome)
