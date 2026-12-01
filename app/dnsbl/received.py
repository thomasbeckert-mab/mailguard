"""Ermittlung der Absender-IP aus den Received-Headern.

Vorgehen (von oben, also vom zuletzt hinzugefügten Header, nach unten):
- Header ohne "from" (z. B. Gmails interne "Received: by 2002:...") überspringen
- Hops, deren "by" zum eigenen Anbieter gehört und deren Gegenstelle selbst intern ist
  (private IP, Anbieter-Netz oder Anbieter-Hostname), überspringen
- Der erste Hop des Anbieters mit externer Gegenstelle liefert die Absender-IP
Lässt sich keine IP sicher bestimmen, wird None geliefert – es wird nicht geraten.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import re
from dataclasses import dataclass

from app.rules.message import ParsedMessage

# Bewusst explizit statt ipaddress.is_private (das auch Dokumentationsnetze einschließt)
_SKIP_NETS = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
        "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
    )
]

_FROM_RE = re.compile(r"^\s*from\s+(\S+)\s*(\(([^()]*(?:\([^()]*\)[^()]*)*)\))?", re.IGNORECASE)
_BY_RE = re.compile(r"\bby\s+([^\s;()]+)", re.IGNORECASE)
_BRACKET_IP_RE = re.compile(r"\[(?:IPv6:)?([0-9A-Fa-f:.]+)\]")
_BARE_IP_RE = re.compile(r"(?<![\w:.])((?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?![\w:.])")


@dataclass
class ReceivedHop:
    raw: str
    from_host: str | None
    from_ip: str | None
    by_host: str | None


@dataclass
class SenderIP:
    ip: str | None
    by_host: str | None = None
    reason: str = ""

    @property
    def source_text(self) -> str:
        return f"aus Received von {self.by_host}" if self.ip and self.by_host else self.reason


def _valid_ip(text: str) -> str | None:
    try:
        return str(ipaddress.ip_address(text.strip()))
    except ValueError:
        return None


def parse_received(value: str) -> ReceivedHop:
    from_host = from_ip = by_host = None
    m = _FROM_RE.match(value)
    if m:
        from_host = m.group(1).strip("[]").rstrip(".").lower()
        comment = m.group(3) or ""
        ip_m = _BRACKET_IP_RE.search(comment)
        if ip_m:
            from_ip = _valid_ip(ip_m.group(1))
        if from_ip is None:
            for cand in _BARE_IP_RE.findall(comment):
                from_ip = _valid_ip(cand)
                if from_ip:
                    break
        if from_ip is None:
            from_ip = _valid_ip(m.group(1).strip("[]").removeprefix("IPv6:"))
            if from_ip:
                from_host = None
    b = _BY_RE.search(value)
    if b:
        by_host = b.group(1).rstrip(".").lower()
    return ReceivedHop(raw=value, from_host=from_host, from_ip=from_ip, by_host=by_host)


def _matches(host: str | None, patterns: tuple[str, ...]) -> bool:
    if not host:
        return False
    return any(fnmatch.fnmatchcase(host, p.lower()) for p in patterns)


def is_skippable_ip(ip: str, own_networks: tuple[str, ...] = ()) -> bool:
    addr = ipaddress.ip_address(ip)
    if any(addr in n for n in _SKIP_NETS):
        return True
    for net in own_networks:
        try:
            if addr in ipaddress.ip_network(net, strict=False):
                return True
        except ValueError:
            continue
    return False


def find_sender_ip(message: ParsedMessage, patterns: tuple[str, ...], own_networks: tuple[str, ...] = ()) -> SenderIP:
    if not patterns:
        return SenderIP(None, reason="keine Received-Muster für den Anbieter hinterlegt")
    hops = [parse_received(v) for v in message.get_all("Received")]
    if not hops:
        return SenderIP(None, reason="keine Received-Header")
    seen_provider = False
    for hop in hops:
        if hop.from_host is None and hop.from_ip is None:
            continue  # interner Header ohne "from"
        by_provider = _matches(hop.by_host, patterns)
        if not by_provider:
            if seen_provider:
                break  # Kette des Anbieters verlassen, ohne externe Gegenstelle zu finden
            continue
        seen_provider = True
        if _matches(hop.from_host, patterns):
            continue  # Anbieter-intern (z. B. mx2.mail.icloud.com -> mailgateway)
        if hop.from_ip is None:
            return SenderIP(None, hop.by_host, f"keine IP im Received von {hop.by_host}")
        if is_skippable_ip(hop.from_ip, own_networks):
            continue
        return SenderIP(hop.from_ip, hop.by_host)
    if not seen_provider:
        return SenderIP(None, reason="kein Received-Header des eigenen Anbieters gefunden")
    return SenderIP(None, reason="keine externe Absender-IP gefunden")
