"""Asynchroner DNS-Resolver für DNSBL-Abfragen mit Cache, Timeout und Begrenzung.

- Eigener Resolver über DNSBL_RESOLVER ("192.168.1.10" oder "192.168.1.10:5335")
- Cache nach TTL der Antwort, mindestens 5 Minuten, höchstens 1 Stunde
- Timeout 2 s je Abfrage, höchstens N gleichzeitige Abfragen
"""
from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field

import dns.asyncresolver
import dns.exception
import dns.rdatatype
import dns.resolver

CACHE_MIN = 300
CACHE_MAX = 3600
DEFAULT_TIMEOUT = 2.0
DEFAULT_CONCURRENCY = 20


@dataclass
class DnsAnswer:
    values: list[str] = field(default_factory=list)  # A-Adressen bzw. TXT-Texte
    nxdomain: bool = False
    timeout: bool = False
    error: str | None = None  # SERVFAIL, REFUSED, ...
    ttl: int = CACHE_MIN
    elapsed_ms: int = 0
    cached: bool = False

    @property
    def ok(self) -> bool:
        return not self.timeout and self.error is None


class DnsResolverBase:
    async def query(self, name: str, rtype: str = "A") -> DnsAnswer:  # pragma: no cover - Schnittstelle
        raise NotImplementedError


def parse_resolver_setting(value: str | None) -> tuple[list[str], int] | None:
    if not value:
        return None
    servers, port = [], 53
    for part in value.replace(";", ",").split(","):
        part = part.strip()
        if not part:
            continue
        if part.startswith("[") and "]:" in part:  # [IPv6]:port
            host, p = part[1:].split("]:", 1)
            servers.append(host)
            port = int(p)
        elif part.count(":") == 1:
            host, p = part.split(":", 1)
            servers.append(host)
            port = int(p)
        else:
            servers.append(part.strip("[]"))
    return (servers, port) if servers else None


class DnsResolver(DnsResolverBase):
    def __init__(self, nameservers: str | None = None, timeout: float = DEFAULT_TIMEOUT,
                 concurrency: int = DEFAULT_CONCURRENCY):
        self.timeout = timeout
        self._sem = asyncio.Semaphore(concurrency)
        self._cache: dict[tuple[str, str], tuple[float, DnsAnswer]] = {}
        parsed = parse_resolver_setting(nameservers)
        self.custom = parsed is not None
        if parsed:
            self._resolver = dns.asyncresolver.Resolver(configure=False)
            self._resolver.nameservers = parsed[0]
            self._resolver.port = parsed[1]
        else:
            self._resolver = dns.asyncresolver.Resolver()
        self._resolver.timeout = timeout
        self._resolver.lifetime = timeout
        self._resolver.cache = None  # eigener Cache mit TTL-Grenzen

    @property
    def nameservers(self) -> list[str]:
        return [str(n) for n in self._resolver.nameservers]

    def clear_cache(self) -> None:
        self._cache.clear()

    async def query(self, name: str, rtype: str = "A") -> DnsAnswer:
        key = (name.lower().rstrip("."), rtype)
        now = time.monotonic()
        hit = self._cache.get(key)
        if hit and hit[0] > now:
            a = hit[1]
            return DnsAnswer(a.values, a.nxdomain, a.timeout, a.error, a.ttl, 0, True)
        async with self._sem:
            start = time.monotonic()
            ans = await self._query(key[0], rtype)
            ans.elapsed_ms = int((time.monotonic() - start) * 1000)
        if ans.ok:  # Timeouts und Fehler nicht cachen
            ttl = max(CACHE_MIN, min(CACHE_MAX, ans.ttl))
            self._cache[key] = (now + ttl, ans)
            if len(self._cache) > 50000:
                self._evict(now)
        return ans

    def _evict(self, now: float) -> None:
        for k in [k for k, (exp, _) in self._cache.items() if exp <= now]:
            del self._cache[k]
        if len(self._cache) > 50000:
            for k in list(self._cache)[: len(self._cache) // 2]:
                del self._cache[k]

    async def _query(self, name: str, rtype: str) -> DnsAnswer:
        try:
            ans = await self._resolver.resolve(name + ".", rtype, raise_on_no_answer=False)
        except dns.resolver.NXDOMAIN as exc:
            ttl = CACHE_MIN
            try:
                resp = exc.response(exc.qnames()[0])  # type: ignore[attr-defined]
                if resp is not None and resp.authority:
                    ttl = resp.authority[0].ttl
            except Exception:  # noqa: BLE001
                pass
            return DnsAnswer(nxdomain=True, ttl=ttl)
        except (dns.exception.Timeout, dns.resolver.LifetimeTimeout):
            return DnsAnswer(timeout=True)
        except dns.resolver.NoNameservers:
            return DnsAnswer(error="SERVFAIL/REFUSED")
        except dns.exception.DNSException as exc:
            return DnsAnswer(error=type(exc).__name__)
        if ans.rrset is None:
            return DnsAnswer(nxdomain=True, ttl=CACHE_MIN)
        if rtype == "TXT":
            values = [b"".join(r.strings).decode("utf-8", "replace") for r in ans.rrset]
        else:
            values = [r.to_text() for r in ans.rrset if r.rdtype == dns.rdatatype.A]
        return DnsAnswer(values=values, ttl=ans.rrset.ttl)
