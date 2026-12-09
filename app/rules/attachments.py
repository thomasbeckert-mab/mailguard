"""Heuristik: gefährliche Anhänge – nur aus der BODYSTRUCTURE (Dateiname, Typ), nicht aus dem Inhalt.

Ausführbare Dateien und Skripte, Datenträger-Abbilder, HTML/SVG-Anhänge (beliebt für gefälschte
Anmeldeseiten), Office-Dateien mit Makros und verschlüsselte ZIP-Archive (Virenscanner können nicht
hineinsehen; dafür werden nur die ersten Bytes des Anhangs gelesen).
"""
from __future__ import annotations

from app.i18n import N_
from app.rules.base import EvalContext, Heuristic, Hit, register_heuristic
from app.rules.message import ParsedMessage

EXECUTABLE = {"exe", "scr", "com", "pif", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "msi",
              "msix", "jar", "lnk", "ps1", "cpl", "reg", "dll", "appx", "application", "gadget", "sct", "url"}
EXECUTABLE_TYPES = {"application/x-msdownload", "application/x-msdos-program", "application/x-dosexec",
                    "application/vnd.microsoft.portable-executable", "application/hta", "application/x-ms-shortcut"}
DISK_IMAGE = {"iso", "img", "vhd", "vhdx"}
HTML = {"html", "htm", "shtml", "xhtml", "svg"}
MACRO = {"docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam", "ppsm", "sldm"}
SIGNAL_LABELS = {"executable": N_("Programm oder Skript"), "disk_image": N_("Datenträger-Abbild"), "html": N_("HTML-/SVG-Datei"),
                 "macro": N_("Office-Datei mit Makros"), "encrypted_archive": N_("verschlüsseltes ZIP")}


def classify(att) -> str | None:
    ext = att.extension
    if ext in EXECUTABLE or att.ctype in EXECUTABLE_TYPES:
        return "executable"
    if ext in DISK_IMAGE:
        return "disk_image"
    if ext in MACRO:
        return "macro"
    if ext in HTML:
        return "html"
    if att.encrypted:
        return "encrypted_archive"
    return None


@register_heuristic
class AttachmentHeuristic(Heuristic):
    key = "attachments"
    title = N_("Gefährlicher Anhang")
    description = (
        N_("Programme und Skripte (.exe, .js, .lnk …), Datenträger-Abbilder (.iso, .img), HTML-/SVG-Dateien, "
        "Office-Dateien mit Makros (.docm, .xlsm …) und verschlüsselte ZIP-Archive. Geprüft werden nur "
        "Dateiname und Typ aus der Mailstruktur, der Inhalt wird nicht geladen.")
    )
    example = N_("Rechnung.pdf.exe · Lieferschein.iso · Zahlung.html · Angebot.xlsm · Passwort-ZIP")
    default_weights = {"executable": 5.0, "disk_image": 5.0, "macro": 4.0, "encrypted_archive": 4.0, "html": 3.0}
    weight_labels = SIGNAL_LABELS

    def evaluate(self, message: ParsedMessage, ctx: EvalContext) -> list[Hit]:
        found: list[tuple[str, str]] = []
        for att in message.attachments or []:
            if not att.filename:
                continue
            signal = classify(att)
            if signal:
                found.append((signal, att.filename))
        if not found:
            return []
        signals = tuple(dict.fromkeys(s for s, _ in found))
        strongest = max(signals, key=lambda s: self.weights.get(s, 0.0))
        names = ", ".join(n for _, n in found[:3]) + (" …" if len(found) > 3 else "")
        return [self.hit(f"Anhang: {SIGNAL_LABELS[strongest]}", names, signals=signals,
                         files=[n for _, n in found][:10])]
