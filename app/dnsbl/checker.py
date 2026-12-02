"""DNSBL-Prüfung einer Mail über alle aktiven Listen (parallel, mit Gesamtbudget).

Eine Prüfung darf die Verarbeitung nicht blockieren: Läuft das Zeitbudget ab, werden offene
Abfragen als Zeitüberschreitung gemeldet und die Verarbeitung macht ohne DNSBL-Ergebnis weiter.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
from dataclasses import dataclass, field
from typing import Awaitable, Callable

from app.dnsbl.codes import classify
from app.dnsbl.received import SenderIP, find_sender_ip
from app.dnsbl.resolver import DnsAnswer, DnsResolverBase
from app.dnsbl.uri import extract_link_domains
from app.rules.base import DnsblOutcome
from app.rules.confusables import registrable_domain
from app.rules.engine import DEFAULT_DNSBL_WEIGHT
from app.rules.message import ParsedMessage

log = logging.getLogger(__name__)

TOTAL_BUDGET = 4.0  # Sekunden für alle Abfragen einer Mail


@dataclass
class DnsblList:
    """Eine einsatzbereite Liste (Zone mit eingesetztem Schlüssel)."""

    id: int
    name: str
    type: str  # ip | rhsbl | uribl | dnswl
    zone: str
    return_codes: list[dict] = field(default_factory=list)
    error_codes: list[str] = field(default_factory=list)
    query_txt: bool = False
    uri_check: bool = False  # RHSBL zusätzlich auf Link-Domains (z. B. Spamhaus DBL)
    weight: float | None = None
    owner_id: int | None = None

    @property
    def checks_ip(self) -> bool:
        return self.type in ("ip", "dnswl")

    @property
    def checks_sender_domains(self) -> bool:
        return self.type == "rhsbl"

    @property
    def checks_links(self) -> bool:
        return self.type == "uribl" or (self.type == "rhsbl" and self.uri_check)


@dataclass
class ListStats:
    queries: int = 0
    hits: int = 0
    errors: int = 0
    error_codes: int = 0  # bekannte Fehlercodes / SERVFAIL – zählt für die automatische Pause
    successes: int = 0
    last_ms: int | None = None

    def merge(self, other: "ListStats") -> None:
        self.queries += other.queries
        self.hits += other.hits
        self.errors += other.errors
        self.error_codes += other.error_codes
        self.successes += other.successes
        if other.last_ms is not None:
            self.last_ms = other.last_ms


def merge_stats(into: dict[int, ListStats], more: dict[int, ListStats]) -> None:
    """Zähler mehrerer Prüfungen zusammenfassen (in place)."""
    for list_id, s in more.items():
        into.setdefault(list_id, ListStats()).merge(s)


@dataclass
class CheckResult:
    outcomes: list[DnsblOutcome]
    sender: SenderIP
    link_domains: list[str]
    stats: dict[int, ListStats]


def ip_query_name(ip: str, zone: str) -> str:
    addr = ipaddress.ip_address(ip)
    if addr.version == 4:
        rev = ".".join(reversed(str(addr).split(".")))
    else:
        rev = ".".join(reversed(addr.exploded.replace(":", "")))
    return f"{rev}.{zone}"


def domain_query_name(domain: str, zone: str) -> str:
    return f"{domain.strip('.').lower()}.{zone}"


class DnsblChecker:
    def __init__(self, resolver: DnsResolverBase, budget: float = TOTAL_BUDGET):
        self.resolver = resolver
        self.budget = budget

    async def query_one(self, lst: DnsblList, value: str, is_ip: bool) -> tuple[DnsblOutcome, ListStats]:
        name = ip_query_name(value, lst.zone) if is_ip else domain_query_name(value, lst.zone)
        stats = ListStats(queries=1)
        ans: DnsAnswer = await self.resolver.query(name, "A")
        stats.last_ms = ans.elapsed_ms if not ans.cached else None
        out = DnsblOutcome(list_id=lst.id, name=lst.name, type=lst.type, query=value, weight=lst.weight,
                           owner_id=lst.owner_id, response_ms=ans.elapsed_ms)
        if ans.timeout:
            out.timeout = True
            stats.errors += 1
            return out, stats
        if ans.error:
            out.error = ans.error
            stats.errors += 1
            stats.error_codes += 1
            return out, stats
        c = classify(ans.values, lst.return_codes, lst.error_codes)
        out.codes = c.codes if c.listed else c.all_codes
        if c.error:
            out.error = c.error
            stats.errors += 1
            stats.error_codes += 1
            return out, stats
        stats.successes += 1
        if c.listed:
            out.listed = True
            out.meaning = c.meaning
            if any(w is not None for w in c.weights):  # z. B. Spamhaus PBL zählt weniger als SBL/XBL
                base = lst.weight if lst.weight is not None else DEFAULT_DNSBL_WEIGHT
                out.weight = max(w if w is not None else base for w in c.weights)
            stats.hits += 1
            if lst.query_txt:
                txt = await self.resolver.query(name, "TXT")
                if txt.ok and txt.values:
                    out.txt = txt.values[0][:300]
        return out, stats

    async def check(
        self,
        message: ParsedMessage,
        lists: list[DnsblList],
        *,
        received_patterns: tuple[str, ...] = (),
        own_networks: tuple[str, ...] = (),
        body_loader: Callable[[], Awaitable[str]] | None = None,
        sender: SenderIP | None = None,
    ) -> CheckResult:
        sender = sender or find_sender_ip(message, received_patterns, own_networks)
        stats: dict[int, ListStats] = {lst.id: ListStats() for lst in lists}
        jobs: list[tuple[DnsblList, str, bool]] = []

        sender_domains = []
        for d in message.sender_domains:
            reg = registrable_domain(d)
            for cand in (d, reg):
                if cand and cand not in sender_domains:
                    sender_domains.append(cand)

        link_domains: list[str] = []
        if any(lst.checks_links for lst in lists) and body_loader is not None:
            try:
                body = await asyncio.wait_for(body_loader(), timeout=self.budget)
                link_domains = extract_link_domains(body or "")
            except Exception as exc:  # noqa: BLE001
                log.info("Mailtext für URIBL nicht geladen: %s", type(exc).__name__)

        for lst in lists:
            if lst.checks_ip and sender.ip:
                jobs.append((lst, sender.ip, True))
            if lst.checks_sender_domains:
                jobs.extend((lst, d, False) for d in sender_domains)
            if lst.checks_links:
                jobs.extend((lst, d, False) for d in link_domains if d not in (sender_domains if lst.checks_sender_domains else []))

        if not jobs:
            return CheckResult([], sender, link_domains, stats)
        if not sender.ip and any(lst.checks_ip for lst in lists):
            log.debug("Keine Absender-IP: %s", sender.reason)

        tasks = [asyncio.create_task(self.query_one(lst, value, is_ip)) for lst, value, is_ip in jobs]
        done, pending = await asyncio.wait(tasks, timeout=self.budget)
        outcomes: list[DnsblOutcome] = []
        for (lst, value, _), task in zip(jobs, tasks):
            st = stats[lst.id]
            if task in done and not task.cancelled() and task.exception() is None:
                out, s = task.result()
                outcomes.append(out)
                st.queries += s.queries
                st.hits += s.hits
                st.errors += s.errors
                st.error_codes += s.error_codes
                st.successes += s.successes
                if s.last_ms is not None:
                    st.last_ms = s.last_ms
            else:
                task.cancel()
                st.queries += 1
                st.errors += 1
                outcomes.append(DnsblOutcome(list_id=lst.id, name=lst.name, type=lst.type, query=value,
                                             timeout=True, weight=lst.weight, owner_id=lst.owner_id))
        for t in pending:
            t.cancel()
        return CheckResult(outcomes, sender, link_domains, stats)
