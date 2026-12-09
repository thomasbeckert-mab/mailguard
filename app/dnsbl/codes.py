"""Rückgabecodes von DNSBLs auswerten.

Formate für "match" in return_codes / error_codes:
- "127.0.0.2"        exakte Adresse
- "127.0.1.0/24"     Netz (CIDR)
- "bit:8"            letztes Oktett enthält Bit 8 (SURBL/URIBL-Bitmasken), nur innerhalb 127.0.0.0/24
- "last:1-3"         letztes Oktett im Bereich (z. B. DNSWL-Vertrauensstufen), innerhalb 127.0.0.0/8

Fehlercodes werden zuerst geprüft und zählen NIE als Treffer.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field

from app.i18n import _


class CodeSpecError(ValueError):
    pass


def validate_spec(spec: str) -> str:
    spec = spec.strip()
    if spec.startswith("bit:"):
        try:
            v = int(spec[4:])
        except ValueError:
            raise CodeSpecError(_("Ungültige Bitmaske: %(spec)s", spec=spec)) from None
        if not 1 <= v <= 255:
            raise CodeSpecError(_("Bitmaske außerhalb 1–255: %(spec)s", spec=spec))
        return spec
    if spec.startswith("last:"):
        try:
            lo, hi = (int(x) for x in spec[5:].split("-", 1)) if "-" in spec else (int(spec[5:]),) * 2
        except ValueError:
            raise CodeSpecError(_("Ungültiger Bereich: %(spec)s", spec=spec)) from None
        if not (0 <= lo <= hi <= 255):
            raise CodeSpecError(_("Bereich außerhalb 0–255: %(spec)s", spec=spec))
        return spec
    try:
        if "/" in spec:
            ipaddress.ip_network(spec, strict=False)
        else:
            ipaddress.ip_address(spec)
    except ValueError:
        raise CodeSpecError(_("Ungültiger Rückgabecode: %(spec)s", spec=spec)) from None
    return spec


def matches(spec: str, address: str) -> bool:
    try:
        addr = ipaddress.ip_address(address)
    except ValueError:
        return False
    if addr.version != 4:
        return False
    if spec.startswith("bit:"):
        return addr in ipaddress.ip_network("127.0.0.0/24") and bool(int(str(addr).rsplit(".", 1)[1]) & int(spec[4:]))
    if spec.startswith("last:"):
        rng = spec[5:]
        lo, hi = (int(x) for x in rng.split("-", 1)) if "-" in rng else (int(rng),) * 2
        return addr in ipaddress.ip_network("127.0.0.0/8") and lo <= int(str(addr).rsplit(".", 1)[1]) <= hi
    if "/" in spec:
        return addr in ipaddress.ip_network(spec, strict=False)
    return addr == ipaddress.ip_address(spec)


@dataclass
class Classification:
    listed: bool = False
    codes: list[str] = field(default_factory=list)  # Codes, die als Treffer gelten
    all_codes: list[str] = field(default_factory=list)
    meaning: str | None = None
    error: str | None = None
    weights: list[float | None] = field(default_factory=list)  # Gewicht je getroffenem Rückgabecode


def classify(addresses: list[str], return_codes: list[dict], error_codes: list[str]) -> Classification:
    c = Classification(all_codes=sorted(set(addresses), key=_sort_key))
    if not addresses:
        return c
    for a in c.all_codes:
        for spec in error_codes:
            if matches(spec, a):
                c.error = f"Fehlercode {a}"
                return c  # Fehler: niemals als Treffer werten
    meanings: list[str] = []
    for a in c.all_codes:
        for rc in return_codes:
            if matches(rc.get("match", ""), a):
                if a not in c.codes:
                    c.codes.append(a)
                w = rc.get("weight")
                c.weights.append(float(w) if isinstance(w, (int, float)) and not isinstance(w, bool) else None)
                m = rc.get("meaning")
                if m and m not in meanings:
                    meanings.append(m)
    c.listed = bool(c.codes)
    c.meaning = ", ".join(meanings) or None
    return c


def _sort_key(a: str):
    try:
        return (0, int(ipaddress.ip_address(a)))
    except ValueError:
        return (1, a)
