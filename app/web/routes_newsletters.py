"""Newsletter: Übersicht, im Posteingang lassen, als Spam behandeln, Abmelden per Klick (mit Bestätigung)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import Mailbox, User
from app.i18n import _
from app.services.errors import ValidationError
from app.services.newsletter_spam import blacklist_newsletter, move_existing
from app.services.newsletters import NewsletterService, can_unsubscribe
from app.web.deps import current_user, get_db
from app.web.helpers import form_dict, write_guard
from app.web.templating import redirect, render

router = APIRouter(prefix="/newsletters")


@router.get("")
def overview(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    svc = NewsletterService(db)
    items = svc.list(user)
    boxes = list(db.scalars(select(Mailbox).where(Mailbox.owner_id == user.id).order_by(Mailbox.created_at)))
    return render(request, "newsletters.html", active_nav="newsletters", items=items, counts=svc.counts(user),
                  blockers={n.id: can_unsubscribe(n) for n in items},
                  folders={b.id: b.newsletter_folder for b in boxes}, boxes=boxes,
                  any_folder=any(b.newsletter_folder for b in boxes))


@router.post("/{nid}/keep", dependencies=write_guard)
async def keep(nid: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    data = await form_dict(request, checkboxes=("keep",))
    n = NewsletterService(db).set_keep_inbox(user, nid, data["keep"])
    label = n.name or n.sender or n.list_key
    return redirect("/newsletters", _("„%(name)s“ bleibt künftig im Posteingang.", name=label) if n.keep_inbox
                    else _("„%(name)s“ kommt künftig in den Newsletter-Ordner.", name=label))


@router.post("/{nid}/spam", dependencies=write_guard)
async def mark_spam(nid: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    n = NewsletterService(db).get(user, nid)
    label = n.name or n.sender or n.list_key
    try:
        rule, new = blacklist_newsletter(db, user, n)
    except ValidationError as exc:
        return redirect("/newsletters", exc.message, "warn")
    rule_id, sender = rule.id, n.sender
    db.commit()  # Eintrag muss feststehen, bevor die Hintergrundaufgabe ihn liest
    runner = request.app.state.runner
    ids = list(db.scalars(select(Mailbox.id).where(Mailbox.owner_id == user.id, Mailbox.enabled.is_(True))))
    for mid in ids:
        async def task(tdb, mb, imap, _rule_id=rule_id, _sender=sender):
            return await move_existing(tdb, runner.settings, imap, mb, _rule_id, _sender)

        runner._spawn(runner.execute(mid, task, ignore_backoff=True))
    text = f"„{label}“ gilt jetzt als Spam: {sender} steht {'jetzt' if new else 'schon'} auf der Blacklist."
    if ids:
        text += " Vorhandene Mails im Posteingang und im Newsletter-Ordner werden in den Spam verschoben."
    return redirect("/newsletters", text)


@router.get("/{nid}/unsubscribe")
def confirm(nid: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    n = NewsletterService(db).get(user, nid)
    return render(request, "newsletter_unsubscribe.html", active_nav="newsletters", n=n, blocker=can_unsubscribe(n))


@router.post("/{nid}/unsubscribe", dependencies=write_guard)
async def unsubscribe(nid: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    data = await form_dict(request, checkboxes=("blacklist",))
    try:
        res = await NewsletterService(db).unsubscribe(user, nid, blacklist=data["blacklist"])
    except ValidationError as exc:
        return redirect("/newsletters", exc.message, "warn")
    return redirect("/newsletters", res.message if res.ok else _("Abmelden fehlgeschlagen: %(msg)s", msg=res.message),
                    "ok" if res.ok else "err")


@router.post("/{nid}/delete", dependencies=write_guard)
async def forget(nid: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    NewsletterService(db).delete(user, nid)
    return redirect("/newsletters", _("Aus der Übersicht entfernt. Bei der nächsten Mail taucht er wieder auf."))
