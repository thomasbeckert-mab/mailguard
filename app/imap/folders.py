"""Erkennung der Sonderordner (Spam, Papierkorb, Gesendet) über SPECIAL-USE, sonst über Namen."""
from __future__ import annotations

from dataclasses import dataclass, field

SPECIAL_FLAGS = {"junk": "\\Junk", "trash": "\\Trash", "sent": "\\Sent", "all": "\\All", "drafts": "\\Drafts",
                 "archive": "\\Archive"}

# Fallback-Namen (Vergleich ohne Groß-/Kleinschreibung, auch mit "INBOX."/"INBOX/"-Präfix)
FALLBACK_NAMES = {
    "junk": ["Spam", "Junk", "Junk-E-Mail", "Junk E-Mail", "Junk Email", "Junk E-mail", "Junk-Mail", "Bulk Mail",
             "Unerwünscht", "[Gmail]/Spam", "[Google Mail]/Spam"],
    "trash": ["Trash", "Papierkorb", "Deleted Items", "Deleted Messages", "Gelöschte Elemente", "Gelöschte Objekte",
              "Gelöscht", "Bin", "[Gmail]/Trash", "[Gmail]/Papierkorb", "[Google Mail]/Papierkorb"],
    "sent": ["Sent", "Gesendet", "Sent Items", "Sent Messages", "Sent Mail", "Gesendete Elemente",
             "Gesendete Objekte", "Gesendete Nachrichten", "[Gmail]/Sent Mail", "[Gmail]/Gesendet",
             "[Google Mail]/Gesendet"],
}


@dataclass
class FolderInfo:
    name: str
    flags: tuple[str, ...] = ()
    delimiter: str | None = None

    @property
    def selectable(self) -> bool:
        return not any(f.lower() == "\\noselect" for f in self.flags) and not any(
            f.lower() == "\\nonexistent" for f in self.flags
        )

    def has(self, flag: str) -> bool:
        return any(f.lower() == flag.lower() for f in self.flags)


@dataclass
class SpecialFolders:
    junk: str | None = None
    trash: str | None = None
    sent: str | None = None
    detected_by: dict[str, str] = field(default_factory=dict)  # "special-use" | "name"


def normalize_folders(raw: list) -> list[FolderInfo]:
    """imapclient.list_folders() -> FolderInfo (Flags als str)."""
    out = []
    for flags, delim, name in raw:
        fl = tuple(f.decode() if isinstance(f, bytes) else str(f) for f in (flags or ()))
        d = delim.decode() if isinstance(delim, bytes) else delim
        n = name.decode() if isinstance(name, bytes) else str(name)
        out.append(FolderInfo(name=n, flags=fl, delimiter=d))
    return out


def _strip_inbox(name: str) -> str:
    low = name.lower()
    for p in ("inbox.", "inbox/"):
        if low.startswith(p):
            return name[len(p):]
    return name


def detect_special(folders: list[FolderInfo]) -> SpecialFolders:
    res = SpecialFolders()
    selectable = [f for f in folders if f.selectable]
    for key in ("junk", "trash", "sent"):
        flag = SPECIAL_FLAGS[key]
        hit = next((f.name for f in selectable if f.has(flag)), None)
        if hit:
            setattr(res, key, hit)
            res.detected_by[key] = "special-use"
            continue
        wanted = [n.lower() for n in FALLBACK_NAMES[key]]
        for cand in wanted:
            hit = next((f.name for f in selectable if f.name.lower() == cand
                        or _strip_inbox(f.name).lower() == cand), None)
            if hit:
                setattr(res, key, hit)
                res.detected_by[key] = "name"
                break
    return res


def control_folder_names(prefix: str, delimiter: str | None) -> tuple[str, str]:
    """Namen der Steuerordner, z. B. ("mailguard/Blacklist", "mailguard/Whitelist")."""
    sep = delimiter or "/"
    prefix = (prefix or "mailguard").strip().strip(sep) or "mailguard"
    return f"{prefix}{sep}Blacklist", f"{prefix}{sep}Whitelist"
