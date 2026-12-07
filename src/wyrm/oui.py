"""OUI → vendor classification.

A small curated built-in table covers common AP and attack-platform vendors;
operators who want the full IEEE database can point ``detection.oui_file`` at
an ``oui.txt`` (the IEEE MAC-address-block file, lines like
``00-00-0C   (hex)\t\tCisco Systems, Inc``). The file wins over the built-in
table when both know a prefix.
"""
from __future__ import annotations

from pathlib import Path

# Curated prefixes (uppercase, 6 hex chars). Attack-platform hardware
# (Espressif/Hak5/Pine) is included deliberately: OUI rules can whitelist the
# vendors that are allowed to carry your SSIDs and flag everything else.
_BUILTIN: dict[str, str] = {
    # Access points / routers
    "F4F26D": "TP-Link",
    "C06C0F": "TP-Link",
    "50C7BF": "TP-Link",
    "A0F3C1": "TP-Link",
    "F07959": "ASUS",
    "04D4C4": "ASUS",
    "2C56DC": "ASUS",
    "204E7F": "Netgear",
    "9C3DCF": "Netgear",
    "A040A0": "Netgear",
    "000B86": "Aruba",
    "04BD88": "Aruba",
    "24DEC6": "Aruba",
    "703A0E": "Aruba",
    "F48C50": "Aruba",
    "24A43C": "Ubiquiti",
    "DC9FDB": "Ubiquiti",
    "0418D6": "Ubiquiti",
    "788A20": "Ubiquiti",
    "F09FC2": "Ubiquiti",
    "44D9E7": "Ubiquiti",
    "7483C2": "Ubiquiti",
    "E063DA": "Ubiquiti",
    "000C42": "MikroTik",
    "4C5E0C": "MikroTik",
    "488F5A": "MikroTik",
    "6C3B6B": "MikroTik",
    "744D28": "MikroTik",
    "DC2C6E": "MikroTik",
    "E48D8C": "MikroTik",
    "B869F4": "MikroTik",
    "00180A": "Meraki",
    "0C8DDB": "Meraki",
    "E0553D": "Meraki",
    "F02929": "Meraki",
    "881544": "Meraki",
    "90E2BA": "Meraki",
    "1C7EE5": "D-Link",
    "C8D3A3": "D-Link",
    "78542E": "D-Link",
    "F81A67": "D-Link",
    "00090F": "Fortinet",
    "085B0E": "Fortinet",
    "906CAC": "Fortinet",
    "B827EB": "Raspberry Pi",
    "DCA632": "Raspberry Pi",
    "E45F01": "Raspberry Pi",
    "28CDC1": "Raspberry Pi",
    "D83ADD": "Raspberry Pi",
    "F4F5D8": "Google",
    "703ACB": "Google",
    "3C5AB4": "Google",
    "20DFB9": "Google",
    "F01898": "Apple",
    "F81EDF": "Apple",
    "E8802E": "Apple",
    "A45E60": "Apple",
    "00040E": "AVM",
    "9CC7A6": "AVM",
    # Attack platforms / embedded radios
    "001337": "Hak5",
    "002536": "Pine Networks",
    "240AC4": "Espressif",
    "5CCF7F": "Espressif",
    "84F3EB": "Espressif",
    "30AEA4": "Espressif",
    "A020A6": "Espressif",
    "600194": "Espressif",
    "2C3AE8": "Espressif",
    "246F28": "Espressif",
    "24B2DE": "Espressif",
    "807D3A": "Espressif",
    "C44F33": "Espressif",
    "E868E7": "Espressif",
    "ECFABC": "Espressif",
    "18FE34": "Espressif",
    "2462AB": "Espressif",
    "8CAAB5": "Espressif",
    "A4CF12": "Espressif",
    "CC50E3": "Espressif",
    "40F520": "Espressif",
    "349454": "Espressif",
    "308398": "Espressif",
}


def mac_oui(mac: str) -> str | None:
    """Uppercase 6-hex-char OUI prefix of a MAC address, or None."""
    try:
        cleaned = "".join(ch for ch in str(mac).upper() if ch in "0123456789ABCDEF")
        if len(cleaned) < 6:
            return None
        return cleaned[:6]
    except TypeError:
        return None


def _load_file(path: str | None) -> dict[str, str]:
    table: dict[str, str] = {}
    if not path:
        return table
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return table
    for line in text.splitlines():
        if not line or line.lstrip().startswith("#") or "\t" not in line:
            continue
        prefix, _, rest = line.partition("\t")
        prefix = prefix.strip().upper()
        prefix = prefix.replace("(HEX)", "").replace("(hex)", "").strip()
        prefix = prefix.replace("-", "").replace(" ", "")
        if len(prefix) != 6 or any(ch not in "0123456789ABCDEF" for ch in prefix):
            continue
        company = rest.strip().strip("\t").strip()
        if company and prefix not in table:
            table[prefix] = company
    return table


DEFAULT_OUI_PATHS = (
    "/usr/share/ieee-data/oui.txt",
    "/var/lib/ieee-data/oui.txt",
    "/usr/share/misc/oui.txt",
)


class OuiResolver:
    """Cached OUI lookup: optional IEEE file first, built-in table second."""

    def __init__(self, oui_file: str | None = None) -> None:
        if oui_file:
            paths = (oui_file,)
        else:
            paths = DEFAULT_OUI_PATHS
        self._file_table: dict[str, str] = {}
        for candidate in paths:
            if Path(candidate).is_file():
                table = _load_file(candidate)
                if table:
                    self._file_table = table
                    break

    def vendor_of(self, mac: str | None) -> str | None:
        if not mac:
            return None
        oui = mac_oui(mac)
        if oui is None:
            return None
        if oui in self._file_table:
            return self._file_table[oui]
        return _BUILTIN.get(oui)
