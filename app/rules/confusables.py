"""Homoglyphen, Ziffern-/Buchstabentausch, Punycode und registrierbare Domain."""
from __future__ import annotations

import unicodedata

# Kyrillisch/Griechisch u. a. -> lateinisch (Auswahl der häufig missbrauchten Zeichen)
_HOMOGLYPHS = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "к": "k", "м": "m", "т": "t",
    "н": "h", "в": "b", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ӏ": "l", "ɡ": "g", "ԛ": "q", "ԝ": "w",
    "ο": "o", "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ρ": "p", "τ": "t", "υ": "u", "χ": "x",
    "ı": "i", "ɩ": "i", "ʟ": "l", "ꞁ": "l", "ǀ": "l", "ℓ": "l", "ø": "o", "ð": "d", "ß": "ss",
    "à": "a", "á": "a", "â": "a", "ä": "a", "ã": "a", "å": "a", "è": "e", "é": "e", "ê": "e", "ë": "e",
    "ì": "i", "í": "i", "î": "i", "ï": "i", "ò": "o", "ó": "o", "ô": "o", "ö": "o", "õ": "o",
    "ù": "u", "ú": "u", "û": "u", "ü": "u", "ý": "y", "ÿ": "y", "ñ": "n", "ç": "c",
}
# Ziffern- und Buchstabentausch (nach casefold): 0/o, 1/l/i, 3/e, 5/s, 4/a, 7/t, 8/b
_SWAPS = {"0": "o", "1": "l", "i": "l", "|": "l", "!": "l", "3": "e", "5": "s", "4": "a", "7": "t", "8": "b", "$": "s", "@": "a"}
_MULTI = (("rn", "m"), ("vv", "w"), ("cl", "d"))

SWAP_NAMES = {"0": "Ziffer 0 statt o", "1": "Ziffer 1 statt l", "3": "Ziffer 3 statt e", "5": "Ziffer 5 statt s",
              "4": "Ziffer 4 statt a", "7": "Ziffer 7 statt t", "8": "Ziffer 8 statt b", "rn": "rn statt m",
              "vv": "vv statt w", "i": "i statt l"}

# Zweistufige öffentliche Endungen (Auszug; ohne vollständige Public Suffix List)
_MULTI_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.au", "net.au", "org.au", "co.at", "or.at",
    "co.jp", "ne.jp", "co.nz", "com.br", "com.tr", "co.za", "com.cn", "com.mx", "co.in", "com.pl",
    "com.es", "co.il", "com.ar", "com.sg", "com.hk", "co.kr",
}


def to_unicode(domain: str) -> str:
    labels = []
    for label in domain.lower().split("."):
        if label.startswith("xn--"):
            try:
                label = label.encode("ascii").decode("idna")
            except UnicodeError:
                pass
        labels.append(label)
    return ".".join(labels)


def is_idn(domain: str) -> bool:
    return any(lbl.startswith("xn--") for lbl in domain.lower().split(".")) or any(ord(c) > 127 for c in domain)


def skeleton(text: str) -> str:
    """Vergleichsform: Unicode normalisiert, Homoglyphen und Ziffern auf lateinische Buchstaben."""
    t = unicodedata.normalize("NFKC", text).casefold()
    t = "".join(_HOMOGLYPHS.get(c, c) for c in t)
    t = "".join(c for c in unicodedata.normalize("NFKD", t) if not unicodedata.combining(c))
    t = "".join(_SWAPS.get(c, c) for c in t)
    for a, b in _MULTI:
        t = t.replace(a, b)
    return t


def describe_swap(fake: str, real: str) -> str:
    """Kurze Erklärung, z. B. 'Ziffer 1 statt l'."""
    f = unicodedata.normalize("NFKC", fake).casefold()
    for key in ("rn", "vv"):
        if key in f and key not in real:
            return SWAP_NAMES[key]
    for c in f:
        if c in SWAP_NAMES and c not in real:
            return SWAP_NAMES[c]
        if c in _HOMOGLYPHS and ord(c) > 127:
            return f"Sonderzeichen „{c}“ statt {_HOMOGLYPHS[c]}"
    return "ähnliche Schreibweise"


def registrable_domain(domain: str) -> str:
    parts = domain.lower().strip(".").split(".")
    if len(parts) <= 2:
        return ".".join(parts)
    if ".".join(parts[-2:]) in _MULTI_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def name_label(domain: str) -> str:
    """Namensteil der registrierbaren Domain ohne Endung: paypal.co.uk -> paypal."""
    reg = registrable_domain(domain)
    return reg.split(".", 1)[0]


def levenshtein(a: str, b: str, limit: int = 3) -> int:
    if a == b:
        return 0
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    # Optimal String Alignment: Einfügen, Löschen, Ersetzen, Vertauschen benachbarter Zeichen
    prevprev: list[int] = []
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            val = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                val = min(val, prevprev[j - 2] + 1)
            cur.append(val)
        if min(cur) > limit:
            return limit + 1
        prevprev, prev = prev, cur
    return prev[-1]
