"""Mitgelieferte DNSBL-Vorlagen (nicht aktiv).

Geprüft am 01.12.2026 mit den offiziellen Testeinträgen:
- Spamhaus ZEN/DBL: über öffentliche Resolver nur Fehlercode 127.255.255.254, direkt von einer
  eigenen IP korrekte Antworten (127.0.0.2/.4/.10, dbltest.com -> 127.0.1.2)
- Spamhaus ZRD: unter zrd.spamhaus.org NICHT öffentlich (127.255.255.252) – nur per DQS-Schlüssel
- SpamCop, Mailspike, Barracuda, SURBL: Testeinträge liefern die dokumentierten Codes
- URIBL: über öffentliche Resolver 127.0.0.1 ("Query Refused"), mit eigenem Resolver 127.0.0.14
- DNSWL.org: über öffentliche Resolver 127.0.0.255, mit eigenem Resolver 127.0.10.0
- SORBS: seit Juni 2024 abgeschaltet – nicht aufgenommen
"""
from __future__ import annotations

from dataclasses import dataclass, field

from app.i18n import N_

SPAMHAUS_ERRORS = ["127.255.255.0/24"]


@dataclass(frozen=True)
class DnsblTemplate:
    key: str
    name: str
    type: str  # ip | rhsbl | uribl | dnswl
    zone: str
    return_codes: list[dict] = field(default_factory=list)
    error_codes: list[str] = field(default_factory=list)
    test_entry: str | None = None
    terms_url: str | None = None
    description: str = ""
    uri_check: bool = False
    dqs_zone: str | None = None  # wird verwendet, wenn SPAMHAUS_DQS_KEY gesetzt ist
    requires_key: bool = False
    blocks_public_resolvers: bool = False
    query_txt: bool = False
    weight: float = 5.0  # Punkte im Punktesystem (einzelne Rückgabecodes können eigene haben)


_T = [
    DnsblTemplate(
        key="spamhaus_zen",
        name="Spamhaus ZEN",
        type="ip",
        zone="zen.spamhaus.org",
        dqs_zone="{key}.zen.dq.spamhaus.net",
        return_codes=[
            {"match": "127.0.0.2", "meaning": "SBL"},
            {"match": "127.0.0.3", "meaning": "SBL CSS"},
            {"match": "127.0.0.4", "meaning": "XBL"},
            {"match": "127.0.0.5", "meaning": "XBL"},
            {"match": "127.0.0.6", "meaning": "XBL"},
            {"match": "127.0.0.7", "meaning": "XBL"},
            {"match": "127.0.0.9", "meaning": "DROP"},
            {"match": "127.0.0.10", "meaning": "PBL (ISP)", "weight": 2.0},
            {"match": "127.0.0.11", "meaning": "PBL (Spamhaus)", "weight": 2.0},
        ],
        error_codes=SPAMHAUS_ERRORS,
        test_entry="127.0.0.2",
        terms_url="https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy/",
        description=N_("Kostenlos mit Fair-Use-Regel. 127.255.255.x gilt als Fehler, nie als Treffer."),
        blocks_public_resolvers=True,
    ),
    DnsblTemplate(
        key="spamhaus_dbl",
        name="Spamhaus DBL",
        type="rhsbl",
        zone="dbl.spamhaus.org",
        dqs_zone="{key}.dbl.dq.spamhaus.net",
        uri_check=True,
        return_codes=[
            {"match": "127.0.1.2", "meaning": "Spam-Domain"},
            {"match": "127.0.1.4", "meaning": "Phishing-Domain"},
            {"match": "127.0.1.5", "meaning": "Malware-Domain"},
            {"match": "127.0.1.6", "meaning": "Botnet-C&C-Domain"},
            {"match": "127.0.1.102", "meaning": "missbrauchte Domain (Spam)"},
            {"match": "127.0.1.103", "meaning": "missbrauchte Domain (Redirector)"},
            {"match": "127.0.1.104", "meaning": "missbrauchte Domain (Phishing)"},
            {"match": "127.0.1.105", "meaning": "missbrauchte Domain (Malware)"},
            {"match": "127.0.1.106", "meaning": "missbrauchte Domain (Botnet)"},
        ],
        error_codes=SPAMHAUS_ERRORS,
        test_entry="dbltest.com",
        terms_url="https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy/",
        description=N_("Prüft Absenderdomain und Link-Domains (max. 20 je Mail)."),
        blocks_public_resolvers=True,
    ),
    DnsblTemplate(
        key="spamhaus_zrd",
        weight=2.0,
        name="Spamhaus ZRD",
        type="rhsbl",
        zone="{key}.zrd.dq.spamhaus.net",
        uri_check=True,
        requires_key=True,
        return_codes=[{"match": "127.0.2.0/24", "meaning": "sehr neu registrierte Domain"}],
        error_codes=SPAMHAUS_ERRORS,
        terms_url="https://www.spamhaus.com/data-access/free-data-query-service/",
        description=N_("Sehr neu registrierte Domains (bis 24 h). Nur mit kostenlosem DQS-Schlüssel (SPAMHAUS_DQS_KEY)."),
        blocks_public_resolvers=True,
    ),
    DnsblTemplate(
        key="spamcop",
        weight=3.0,
        name="SpamCop",
        type="ip",
        zone="bl.spamcop.net",
        return_codes=[{"match": "127.0.0.2", "meaning": "gelistet"}],
        test_entry="127.0.0.2",
        terms_url="https://www.spamcop.net/bl.shtml",
        description=N_("Kurzlebige Liste aus Spam-Meldungen."),
        query_txt=True,
    ),
    DnsblTemplate(
        key="mailspike",
        weight=3.0,
        name="Mailspike",
        type="ip",
        zone="bl.mailspike.net",
        return_codes=[
            {"match": "127.0.0.2", "meaning": "gelistet"},
            {"match": "127.0.0.10", "meaning": "schlechteste Reputation (L5)"},
            {"match": "127.0.0.11", "meaning": "sehr schlechte Reputation (L4)"},
            {"match": "127.0.0.12", "meaning": "schlechte Reputation (L3)"},
        ],
        test_entry="127.0.0.2",
        terms_url="https://mailspike.io/",
        description=N_("Reputationsliste; 127.0.0.13/.14 (geringes Risiko) gelten nicht als Treffer."),
    ),
    DnsblTemplate(
        key="barracuda",
        weight=4.0,
        name="Barracuda BRBL",
        type="ip",
        zone="b.barracudacentral.org",
        return_codes=[{"match": "127.0.0.2", "meaning": "gelistet"}],
        test_entry="127.0.0.2",
        terms_url="https://www.barracudacentral.org/rbl",
        description=N_("Kostenlose Registrierung des Resolvers nötig."),
    ),
    DnsblTemplate(
        key="surbl",
        weight=4.0,
        name="SURBL",
        type="uribl",
        zone="multi.surbl.org",
        return_codes=[
            {"match": "bit:8", "meaning": "Phishing", "weight": 5.0},
            {"match": "bit:16", "meaning": "Malware", "weight": 5.0},
            {"match": "bit:64", "meaning": "Missbrauch/Spam"},
            {"match": "bit:128", "meaning": "gehackte Website"},
        ],
        error_codes=["127.0.0.1"],
        test_entry="test.surbl.org",
        terms_url="https://www.surbl.org/usage-policy",
        description=N_("Domains aus Links im Mailtext. Kostenlos für kleine Installationen."),
    ),
    DnsblTemplate(
        key="uribl",
        weight=4.0,
        name="URIBL",
        type="uribl",
        zone="multi.uribl.com",
        return_codes=[
            {"match": "bit:2", "meaning": "black", "weight": 5.0},  # bei Live-Daten eindeutig Spam
            {"match": "bit:8", "meaning": "red"},
        ],
        error_codes=["127.0.0.1"],
        test_entry="test.uribl.com",
        terms_url="https://uribl.com/about.shtml",
        description=N_("Domains aus Links im Mailtext; „grey“ (Bit 4) gilt nicht als Treffer."),
        blocks_public_resolvers=True,
    ),
    DnsblTemplate(
        key="dnswl",
        name="DNSWL.org",
        type="dnswl",
        zone="list.dnswl.org",
        return_codes=[
            {"match": "last:1", "meaning": "Vertrauen niedrig"},
            {"match": "last:2", "meaning": "Vertrauen mittel"},
            {"match": "last:3", "meaning": "Vertrauen hoch"},
        ],
        error_codes=["127.0.0.255"],
        test_entry="127.0.0.2",
        terms_url="https://www.dnswl.org/?page_id=9",
        description=N_("Treffer wirkt als Whitelist, zwischen globaler Whitelist und persönlicher Blacklist. "
                    "Vertrauensstufe 0 gilt nicht als Treffer."),
        blocks_public_resolvers=True,
    ),
]

TEMPLATES: dict[str, DnsblTemplate] = {t.key: t for t in _T}
