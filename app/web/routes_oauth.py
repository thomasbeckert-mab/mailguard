"""OAuth-Rücksprung von Google."""
from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.config import Settings
from app.db.models import User
from app.i18n import _
from app.providers.oauth import OAuthError
from app.services.errors import ValidationError
from app.services.mailboxes import MailboxService
from app.web.deps import current_user, get_db, settings_dep
from app.web.templating import redirect

router = APIRouter()


@router.get("/oauth/google/callback")
async def google_callback(code: str = "", state: str = "", error: str = "", user: User = Depends(current_user),
                          db: Session = Depends(get_db), settings: Settings = Depends(settings_dep)):
    if error or not code:
        return redirect("/mailboxes", _("Google-Anmeldung abgebrochen."), "warn")
    svc = MailboxService(db, settings)
    try:
        mb = await svc.finish_google_auth(user, code, state)
    except (OAuthError, ValidationError) as exc:
        return redirect("/mailboxes", getattr(exc, "message", str(exc)), "err")
    db.commit()
    report = await svc.test_connection(user, mb.id)
    db.commit()
    return redirect("/mailboxes", _("Google-Anmeldung erfolgreich. %(msg)s", msg=report.message), "ok" if report.ok else "warn")
