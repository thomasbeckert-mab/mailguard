"""Gemeinsame Hilfen für die Routen."""
from __future__ import annotations

from typing import Any

from fastapi import Depends, Request
from starlette.datastructures import FormData

from app.web.deps import current_user, verify_csrf

# Für schreibende Routen: angemeldet + CSRF geprüft
write_guard = [Depends(verify_csrf)]


async def form_dict(request: Request, checkboxes: tuple[str, ...] = ()) -> dict[str, Any]:
    form: FormData = await request.form()
    data: dict[str, Any] = {}
    for key in form.keys():
        if key == "csrf_token":
            continue
        values = form.getlist(key)
        data[key] = values if len(values) > 1 or key.endswith("[]") else values[0]
    for key in checkboxes:
        data[key] = key in form and str(form.get(key)) not in ("", "0", "false", "off")
    return data


def as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    return [v.strip() for v in str(value).replace("\n", ",").split(",") if v.strip()]


def int_or_none(value: Any) -> int | None:
    try:
        return int(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


def back(request: Request, fallback: str) -> str:
    """Rücksprung zur aufrufenden Seite (nur relative Pfade derselben App)."""
    ref = request.headers.get("referer") or ""
    host = request.headers.get("host") or ""
    if host and f"//{host}/" in ref:
        path = ref.split(f"//{host}", 1)[1]
        if path.startswith("/") and not path.startswith("//"):
            return path
    return fallback


__all__ = ["write_guard", "form_dict", "as_list", "int_or_none", "back", "current_user"]
