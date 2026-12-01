"""Parser für Authentication-Results (RFC 8601) mit Schutz vor eingeschleusten Headern.

Vertrauensregel: Gewertet wird je erlaubter authserv-id nur der OBERSTE Header. Der Anbieter des
Empfängers setzt seinen Header oberhalb aller vom Absender mitgebrachten Header; ein vom Absender
eingeschleuster Header mit derselben authserv-id steht darunter und wird ignoriert, Header mit
fremder authserv-id sowieso. Fehlt die authserv-id (Outlook.com), zählt nur der oberste
Authentication-Results-Header überhaupt – und nur, wenn das Anbieterprofil das erlaubt.
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field

from app.rules.base import AuthSummary
from app.rules.message import ParsedMessage

_RESULT_RE = re.compile(r"^([A-Za-z0-9_-]+)(?:/\d+)?\s*=\s*([A-Za-z0-9_-]+)")
_PROP_RE = re.compile(r"([A-Za-z0-9_-]+\.[A-Za-z0-9_.-]+)\s*=\s*(\"[^\"]*\"|[^\s;]+)")


@dataclass
class AuthResult:
    method: str
    result: str
    props: dict[str, str] = field(default_factory=dict)
    comment: str = ""


@dataclass
class AuthResultsHeader:
    authserv_id: str | None
    results: list[AuthResult]
    raw: str
    position: int  # Index unter den Authentication-Results-Headern (0 = oberster)


def _strip_comments(value: str) -> tuple[str, list[str]]:
    """Entfernt (verschachtelte) Kommentare außerhalb von Anführungszeichen."""
    out, comments, depth, buf, quoted = [], [], 0, [], False
    for ch in value:
        if ch == '"' and depth == 0:
            quoted = not quoted
            out.append(ch)
        elif quoted:
            out.append(ch)
        elif ch == "(":
            if depth == 0:
                buf = []
            else:
                buf.append(ch)
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
            if depth == 0:
                comments.append("".join(buf).strip())
                out.append(" ")
            else:
                buf.append(ch)
        elif depth > 0:
            buf.append(ch)
        else:
            out.append(ch)
    return "".join(out), comments


def parse_auth_results(value: str, position: int = 0) -> AuthResultsHeader:
    raw = value
    value = re.sub(r"\s+", " ", value).strip()
    cleaned, _ = _strip_comments(value)
    segments = [s.strip() for s in cleaned.split(";")]
    authserv: str | None = None
    if segments and segments[0] and "=" not in segments[0].split(" ")[0]:
        authserv = segments[0].split(" ")[0].lower()  # optionale Versionsnummer ignorieren
        segments = segments[1:]
    results = []
    for seg in segments:
        if not seg or seg.lower() == "none":
            continue
        m = _RESULT_RE.match(seg)
        if not m:
            continue
        props = {k.lower(): v.strip('"') for k, v in _PROP_RE.findall(seg[m.end():])}
        results.append(AuthResult(method=m.group(1).lower(), result=m.group(2).lower(), props=props))
    return AuthResultsHeader(authserv_id=authserv, results=results, raw=raw, position=position)


def _matches(authserv: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatchcase(authserv, p.lower()) for p in patterns)


_DKIM_ORDER = {"pass": 0, "policy": 1, "neutral": 2, "temperror": 3, "permerror": 4, "fail": 5, "none": 6}


def evaluate_auth(
    message: ParsedMessage, patterns: tuple[str, ...], allow_missing: bool = False
) -> AuthSummary:
    summary = AuthSummary()
    headers = [parse_auth_results(v, i) for i, v in enumerate(message.get_all("Authentication-Results"))]
    seen_ids: set[str] = set()
    trusted: list[AuthResultsHeader] = []
    for h in headers:
        if h.authserv_id is None:
            if allow_missing and h.position == 0:
                trusted.append(h)
                seen_ids.add("")
            else:
                summary.ignored_headers += 1
            continue
        if _matches(h.authserv_id, patterns) and h.authserv_id not in seen_ids:
            trusted.append(h)
            seen_ids.add(h.authserv_id)
        else:
            summary.ignored_headers += 1
    summary.trusted_headers = len(trusted)
    if not trusted:
        return summary
    summary.authserv_id = next((h.authserv_id for h in trusted if h.authserv_id), None) or "(ohne authserv-id)"

    dkim_results: list[str] = []
    for h in trusted:
        for r in h.results:
            if r.method == "spf" and summary.spf is None:
                summary.spf = r.result
                if "smtp.mailfrom" in r.props:
                    summary.details["spf.mailfrom"] = r.props["smtp.mailfrom"]
            elif r.method == "dmarc" and summary.dmarc is None:
                summary.dmarc = r.result
                if "header.from" in r.props:
                    summary.details["dmarc.from"] = r.props["header.from"]
            elif r.method == "dkim":
                dkim_results.append(r.result)
    if dkim_results:
        summary.dkim = min(dkim_results, key=lambda x: _DKIM_ORDER.get(x, 9))
    return summary


def auth_patterns_for(ctx) -> tuple[tuple[str, ...], bool]:
    return tuple(ctx.authserv_patterns or ()), bool(ctx.allow_missing_authserv)


def summary_for(message: ParsedMessage, ctx) -> AuthSummary:
    patterns, allow_missing = auth_patterns_for(ctx)
    return ctx.cached("auth", lambda: evaluate_auth(message, patterns, allow_missing))
