"""Jinja2-Umgebung und zentrale Texte (Deutsch; Englisch nachrüstbar)."""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from fastapi import Request
from fastapi.templating import Jinja2Templates

from app.config import VERSION, get_settings

BASE = Path(__file__).parent
templates = Jinja2Templates(directory=str(BASE / "templates"))


@lru_cache
def _texts(lang: str) -> dict[str, str]:
    path = BASE / "i18n" / f"{lang}.json"
    if not path.exists():
        path = BASE / "i18n" / "de.json"
    return json.loads(path.read_text(encoding="utf-8"))


def t(key: str, lang: str = "de", **kwargs: Any) -> str:
    text = _texts(lang).get(key, key)
    return text.format(**kwargs) if kwargs else text


templates.env.globals.update(t=t, VERSION=VERSION)


def render(request: Request, name: str, status_code: int = 200, **ctx: Any):
    ctx.setdefault("user", getattr(request.state, "user", None))
    ctx.setdefault("csrf_token", getattr(request.state, "csrf_token", ""))
    ctx.setdefault("settings", get_settings())
    return templates.TemplateResponse(request, name, ctx, status_code=status_code)
