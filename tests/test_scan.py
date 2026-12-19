from __future__ import annotations

from wyrm.config import Config
from wyrm.platform import ScanObservation
from wyrm_ids.scan import evaluate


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
    import wyrm_ids.cli

    assert wyrm_ids.cli is not None


def test_scan_text_strips_terminal_controls_from_ssid():
    from wyrm.platform import Capability
    from wyrm_ids.scan import ScanResult, format_text

    capability = Capability(
        os_name="macos",
        adapter="en0",
        adapter_type="builtin",
        monitor_mode=False,
        scan_mode=True,
        capture_backend="airport",
        service_manager="launchd",
        tier="base",
    )
    result = ScanResult(
        capability=capability,
        observations=[_obs("66:77:88:99:aa:bb", "Evil\x1b[31mNet")],
        alerts=[],
    )
    text = format_text(result)
    assert "\x1b" not in text
    assert "Evil" in text and "Net" in text


def test_scan_heartbeat_reports_failure_not_silence():
    from wyrm_ids.scan import scan_health_event

    config = Config()
    config.outputs.oculi_host = "sensor"
    event = scan_health_event(
        None,
        config,
        error="location permission denied",
        consecutive_failures=3,
        heartbeat_interval_s=60,
    )
    assert event["source"] == "wyrm-health"
    assert event["data"]["status"] == "degraded"
    assert "scan.error" in event["data"]["reason_codes"]
    scan = event["data"]["health"]["scan"]
    assert scan["consecutive_failures"] == 3
    assert "permission denied" in scan["last_error"]
    assert event["data"]["health"]["stale_after_seconds"] >= 300


def test_scan_heartbeat_marks_empty_scan_degraded():
    from wyrm.platform import Capability
    from wyrm_ids.scan import ScanResult, scan_health_event

    config = Config()
    capability = Capability(
        os_name="windows",
        adapter="wlan0",
        adapter_type="builtin",
        monitor_mode=False,
        scan_mode=True,
        capture_backend="netsh",
        service_manager="winsw",
        tier="base",
    )
    result = ScanResult(capability=capability, observations=[], alerts=[])
    event = scan_health_event(result, config, heartbeat_interval_s=60)
    assert event["data"]["status"] == "degraded"
    assert "scan.no_access_points" in event["data"]["reason_codes"]
    assert event["data"]["health"]["scan"]["access_points"] == 0


def test_scan_normalizes_case_and_invisible_characters():
    observations = [
        _obs("00:11:22:33:44:55", "Corp"),
        _obs("66:77:88:99:aa:bb", "corp"),
        _obs("aa:bb:cc:dd:ee:ff", "Corp\u200b"),
    ]
    alerts = evaluate(observations, _config())
    twins = [a for a in alerts if a.type == "EVIL_TWIN"]
    assert {a.bssid for a in twins} == {"66:77:88:99:aa:bb", "aa:bb:cc:dd:ee:ff"}


def test_cloned_bssid_with_a_lookalike_ssid_is_an_evil_twin():
    observations = [
        _obs("00:11:22:33:44:55", "Corp"),
        _obs("00:11:22:33:44:55", "corp"),
    ]
    alerts = evaluate(observations, _config())
    assert [a.type for a in alerts] == ["EVIL_TWIN"]


def test_unknown_bssid_without_visible_authorized_ap_needs_rogue_policy():
    observations = [_obs("66:77:88:99:aa:bb", "Corp")]
    assert evaluate(observations, _config(rogue=False)) == []
    assert [a.type for a in evaluate(observations, _config(rogue=True))] == ["ROGUE_AP"]
