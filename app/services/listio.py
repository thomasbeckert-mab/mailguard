"""Einmaliger Import aus Dateien und Export der eigenen Listen."""
from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass, field

from sqlalchemy import func, insert, select
from sqlalchemy.orm import Session

from app.config import VERSION
from app.db.base import utcnow
from app.db.models import LIST_BLACK, LIST_WHITE, SOURCE_GLOBAL, SOURCE_IMPORT, Rule, User
from app.events.bus import RULE_CHANGED, bus
from app.i18n import _
from app.lists.parsers import MAILGUARD_FORMAT, ParseError, parse
from app.lists.validation import InvalidValue, normalize_rule
from app.services.errors import Forbidden, ValidationError
from app.services.rules import RuleService

MAX_IMPORT_BYTES = 50 * 1024 * 1024
EXPORT_FORMATS = ("csv", "json", "txt")


@dataclass
class ImportResult:
    added: int = 0
    duplicates: int = 0
    invalid: int = 0
    errors: list[str] = field(default_factory=list)

    @property
    def message(self) -> str:
        parts = [_("%(n)s Einträge übernommen", n=self.added)]
        if self.duplicates:
            parts.append(_("%(n)s schon vorhanden", n=self.duplicates))
        if self.invalid:
            parts.append(_("%(n)s ungültig übersprungen", n=self.invalid))
        return ", ".join(parts) + "."


def import_file(
    db: Session,
    actor: User,
    data: bytes,
    *,
    filename: str | None = None,
    fmt: str | None = None,
    kind: str = LIST_BLACK,
    rule_type: str | None = None,
    global_: bool = False,
) -> ImportResult:
    """Importiert Einträge in die persönliche (oder als Admin die globale) Liste.

    `kind` und `rule_type` gelten für Einträge ohne eigene Angabe; ohne rule_type wird der
    Typ je Eintrag erkannt (Adresse, Domain, Wildcard). Doppelte Einträge werden übersprungen.
    """
    if global_ and not actor.is_admin:
        raise Forbidden()
    if kind not in (LIST_WHITE, LIST_BLACK):
        raise ValidationError(_("Bitte Whitelist oder Blacklist wählen."), "kind")
    if len(data) > MAX_IMPORT_BYTES:
        raise ValidationError(_("Die Datei ist zu groß (max. 50 MB)."), "file")
    try:
        parsed = parse(data, fmt, filename)
    except ParseError as exc:
        raise ValidationError(str(exc), "file") from None

    svc = RuleService(db)
    lists = {k: svc.get_list(None if global_ else actor, k) for k in (LIST_WHITE, LIST_BLACK)}
    existing: dict[str, set[tuple[str, str, str]]] = {}
    for k, lst in lists.items():
        rows = db.execute(
            select(Rule.type, func.lower(Rule.value), func.lower(func.coalesce(Rule.header_name, "")))
            .where(Rule.list_id == lst.id)
        ).all()
        existing[k] = {tuple(r) for r in rows}  # type: ignore[misc]

    res = ImportResult(invalid=parsed.skipped, errors=list(parsed.errors))
    now = utcnow()
    rows: list[dict] = []
    for e in parsed.entries:
        k = e.kind or kind
        try:
            norm = normalize_rule(e.type or rule_type, e.value, e.header_name, e.match_mode)
        except InvalidValue as exc:
            res.invalid += 1
            if len(res.errors) < 20:
                res.errors.append(f"„{e.value[:60]}“: {exc}")
            continue
        key = (norm.type, norm.value.lower(), (norm.header_name or "").lower())
        if key in existing[k]:
            res.duplicates += 1
            continue
        existing[k].add(key)
        lst = lists[k]
        rows.append(
            {
                "list_id": lst.id,
                "owner_id": lst.owner_id,
                "kind": k,
                "type": norm.type,
                "value": norm.value,
                "header_name": norm.header_name,
                "match_mode": norm.match_mode,
                "comment": (e.comment or "")[:500] or None,
                "source": SOURCE_GLOBAL if global_ else SOURCE_IMPORT,
                "enabled": True,
                "hits": 0,
                "created_at": now,
            }
        )
    for start in range(0, len(rows), 5000):
        db.execute(insert(Rule), rows[start : start + 5000])
    res.added = len(rows)
    if rows:
        bus.publish(RULE_CHANGED, owner_id=None if global_ else actor.id, imported=len(rows))
    return res


def _export_rows(db: Session, actor: User, kind: str | None, global_: bool) -> list[Rule]:
    if global_ and not actor.is_admin:
        raise Forbidden()
    q = select(Rule).where(Rule.owner_id.is_(None) if global_ else Rule.owner_id == actor.id)
    if kind:
        q = q.where(Rule.kind == kind)
    return list(db.scalars(q.order_by(Rule.kind.desc(), Rule.type, Rule.value)))


def export_lists(db: Session, actor: User, fmt: str, kind: str | None = None, global_: bool = False) -> tuple[bytes, str, str]:
    """Liefert (Inhalt, MIME-Typ, Dateiname). Abonnierte Einträge werden nicht exportiert."""
    fmt = fmt.lower()
    if fmt not in EXPORT_FORMATS:
        raise ValidationError(_("Unbekanntes Exportformat."))
    if kind is not None and kind not in (LIST_WHITE, LIST_BLACK):
        raise ValidationError(_("Unbekannte Liste."))
    if fmt == "txt" and kind is None:
        raise ValidationError(_("Für TXT bitte Whitelist oder Blacklist wählen."))
    rules = _export_rows(db, actor, kind, global_)
    stamp = utcnow().strftime("%Y%m%d")
    scope = "global" if global_ else "meine"
    suffix = f"-{'whitelist' if kind == LIST_WHITE else 'blacklist'}" if kind else ""
    name = f"mailguard-{scope}{suffix}-{stamp}.{fmt}"

    if fmt == "json":
        doc = {
            "format": MAILGUARD_FORMAT,
            "version": 1,
            "app_version": VERSION,
            "exported_at": utcnow().isoformat(timespec="seconds") + "Z",
            "rules": [
                {k: v for k, v in {
                    "kind": r.kind, "type": r.type, "value": r.value, "header_name": r.header_name,
                    "match_mode": r.match_mode, "comment": r.comment, "source": r.source, "enabled": r.enabled,
                }.items() if v is not None}
                for r in rules
            ],
        }
        return json.dumps(doc, ensure_ascii=False, indent=2).encode(), "application/json", name

    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["kind", "type", "value", "header_name", "match_mode", "comment", "source", "enabled"])
        for r in rules:
            w.writerow([r.kind, r.type, r.value, r.header_name or "", r.match_mode or "", r.comment or "",
                        r.source, "1" if r.enabled else "0"])
        return buf.getvalue().encode("utf-8-sig"), "text/csv; charset=utf-8", name

    lines = [f"# mailguard {VERSION} – {'Whitelist' if kind == LIST_WHITE else 'Blacklist'} – {stamp}"]
    for r in rules:
        if r.type in ("address", "domain", "wildcard"):
            lines.append(r.value + (f"  # {r.comment}" if r.comment else ""))
    return ("\n".join(lines) + "\n").encode(), "text/plain; charset=utf-8", name
