"""Geschützte Marken und ihre Domains (vorbelegt, vom Admin pflegbar)."""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field

from app.rules.confusables import skeleton
from app.rules.message import normalize_domain

DEFAULT_BRANDS: dict[str, list[str]] = {
    "PayPal": ["paypal.com", "paypal.de", "paypal.me", "paypal-communication.com", "paypal.co.uk"],
    "Amazon": ["amazon.de", "amazon.com", "amazon.co.uk", "amazon.at", "amazon.fr", "amazon.it", "amazon.es",
               "amazon.nl", "amazonses.com", "amazon.jobs", "primevideo.com", "audible.de"],
    "Sparkasse": ["sparkasse.de", "*.sparkasse.de", "sparkasse-*.de", "sparkassen-*.de", "dsgv.de",
                  "s-payment.com", "sparkasse.at"],
    "Volksbank": ["vr.de", "volksbank-*.de", "*volksbank.de", "vrbank-*.de", "vr-*.de", "bvr.de", "volksbank.at",
                  "atruvia.de", "fiduciagad.de"],
    "DHL": ["dhl.de", "dhl.com", "deutschepost.de", "dpdhl.com", "dhl-news.com", "dhl.at"],
    "DPD": ["dpd.de", "dpd.com", "dpd.at", "dpdgroup.com"],
    "Telekom": ["telekom.de", "telekom.com", "t-online.de", "telekom-dienste.de", "t-mobile.at", "magenta.at"],
    "Apple": ["apple.com", "icloud.com", "me.com", "mac.com", "email.apple.com", "insideapple.apple.com"],
    "Microsoft": ["microsoft.com", "outlook.com", "live.com", "hotmail.com", "office.com", "microsoftonline.com",
                  "microsoft365.com", "xbox.com", "skype.com", "onmicrosoft.com", "msn.com", "bing.com"],
}


@dataclass(frozen=True)
class BrandDef:
    name: str
    domains: tuple[str, ...]
    skeleton: str = field(default="")
    pattern: re.Pattern[str] | None = field(default=None, compare=False)

    @classmethod
    def make(cls, name: str, domains: list[str] | tuple[str, ...]) -> "BrandDef":
        skel = skeleton(name)
        norm = tuple(d.strip().lower() for d in domains if d and d.strip())
        rx = re.compile(rf"(?<![a-z0-9]){re.escape(skel)}(?![a-z0-9])") if skel else None
        return cls(name=name, domains=norm, skeleton=skel, pattern=rx)

    @property
    def plain_domains(self) -> tuple[str, ...]:
        return tuple(d for d in self.domains if "*" not in d and "?" not in d)

    def owns(self, domain: str) -> bool:
        """Gehört die Domain (oder eine übergeordnete) zur Marke?"""
        d = normalize_domain(domain)
        if not d:
            return False
        for allowed in self.domains:
            if "*" in allowed or "?" in allowed:
                if fnmatch.fnmatchcase(d, allowed) or any(
                    fnmatch.fnmatchcase(".".join(d.split(".")[i:]), allowed) for i in range(1, d.count(".") + 1)
                ):
                    return True
            elif d == allowed or d.endswith("." + allowed):
                return True
        return False


def default_brand_defs() -> list[BrandDef]:
    return [BrandDef.make(n, d) for n, d in DEFAULT_BRANDS.items()]
