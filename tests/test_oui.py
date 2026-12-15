from __future__ import annotations

from wyrm_ids.oui import OuiResolver, mac_oui


def test_mac_oui_extraction():
    assert mac_oui("00:13:37:00:00:01") == "001337"
    assert mac_oui("001337000001") == "001337"
    assert mac_oui("00-13-37-00-00-01") == "001337"
    assert mac_oui("not-a-mac") is None


def test_builtin_vendor_lookup(monkeypatch):
    from wyrm_ids import oui as oui_module
    monkeypatch.setattr(oui_module, "DEFAULT_OUI_PATHS", ())
    resolver = OuiResolver()
    assert resolver.vendor_of("00:13:37:00:00:01") == "Hak5"
    assert resolver.vendor_of("f4:f2:6d:00:00:01") == "TP-Link"
    assert resolver.vendor_of("24:a4:3c:00:00:01") == "Ubiquiti"
    assert resolver.vendor_of("02:00:00:00:00:01") is None  # locally administered


def test_file_overrides_builtin(tmp_path):
    oui_file = tmp_path / "oui.txt"
    oui_file.write_text(
        "00-13-37   (hex)\t\tTotallyLegit Corp\n"
        "F4-F2-6D   (hex)\t\tAlso Legit\n"
        "\n"
        "00-00-0C   (hex)\t\tCisco Systems, Inc\n"
    )
    resolver = OuiResolver(str(oui_file))
    assert resolver.vendor_of("00:13:37:00:00:01") == "TotallyLegit Corp"
    assert resolver.vendor_of("f4:f2:6d:00:00:01") == "Also Legit"
    assert resolver.vendor_of("24:a4:3c:00:00:01") == "Ubiquiti"  # builtin fallback


def test_default_oui_path_discovery(tmp_path, monkeypatch):
    from wyrm_ids import oui as oui_module
    path = tmp_path / "oui.txt"
    path.write_text("00-0C-E7   (hex)\t\tMediaTek Inc\n")
    monkeypatch.setattr(oui_module, "DEFAULT_OUI_PATHS", (str(path),))
    resolver = oui_module.OuiResolver()
    assert resolver.vendor_of("00:0c:e7:72:17:e5") == "MediaTek Inc"
