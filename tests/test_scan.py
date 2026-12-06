from __future__ import annotations

from wyrm.config import Config
from wyrm.platform import ScanObservation
from wyrm.scan import evaluate


def _config(*, rogue: bool = True, twin: bool = True) -> Config:
    config = Config()
    config.detection.rogue_ap_allowlist = ["00:11:22:33:44:55"]
    config.detection.rogue_ssid_allowlist = ["Corp"]
    config.detection.detect_rogue_ap = rogue
    config.detection.detect_evil_twin = twin
    return config


def _obs(bssid: str, ssid: str | None, channel: int = 6) -> ScanObservation:
    return ScanObservation(bssid=bssid, ssid=ssid, channel=channel, rssi=-50)


def test_scan_evil_twin_with_authorized_baseline():
    observations = [
        _obs("00:11:22:33:44:55", "Corp"),
        _obs("66:77:88:99:aa:bb", "Corp"),
        _obs("aa:bb:cc:dd:ee:ff", "Cafe"),
    ]
    alerts = evaluate(observations, _config())
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert.type == "EVIL_TWIN"
    assert alert.bssid == "66:77:88:99:aa:bb"
    assert alert.ssid == "Corp"
    assert alert.source == "wyrm-ids"


def test_scan_rogue_without_authorized_baseline():
    observations = [
        _obs("66:77:88:99:aa:bb", "Corp"),
        _obs("aa:bb:cc:dd:ee:ff", "Cafe"),
    ]
    alerts = evaluate(observations, _config())
    assert [a.type for a in alerts] == ["ROGUE_AP"]


def test_scan_empty_allowlists_is_inventory_only():
    config = Config()
    observations = [_obs("66:77:88:99:aa:bb", "Corp")]
    assert evaluate(observations, config) == []


def test_scan_disabled_detections():
    config = _config(rogue=False, twin=False)
    observations = [
        _obs("00:11:22:33:44:55", "Corp"),
        _obs("66:77:88:99:aa:bb", "Corp"),
    ]
    assert evaluate(observations, config) == []


def test_scan_hidden_ssid_is_not_classified():
    assert evaluate([_obs("66:77:88:99:aa:bb", None)], _config()) == []


def test_cli_imports_on_all_platforms():
    import wyrm.cli

    assert wyrm.cli is not None
