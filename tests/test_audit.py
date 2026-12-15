from __future__ import annotations

import json
from types import SimpleNamespace

from wyrm_ids import audit
from wyrm_ids.detector import Alert


def _alert(**overrides) -> Alert:
    values = dict(
        timestamp="2026-12-14T00:00:00Z",
        type="DEAUTH_FLOOD",
        severity="high",
        src_mac="02:00:00:00:00:01",
        dst_mac="02:00:00:00:00:02",
        bssid="02:00:00:00:00:03",
        ssid="FixtureNet",
        channel=6,
        count=12,
        window_seconds=10,
        first_seen="2026-12-14T00:00:00Z",
        last_seen="2026-12-14T00:00:10Z",
        evidence=None,
    )
    values.update(overrides)
    return Alert(**values)


def test_finding_matches_the_suite_envelope_contract():
    row = audit.finding(_alert(), interface="wlan1")
    assert row["severity"] == "HIGH"
    assert row["category"] == "network-threat"
    assert row["id"].startswith("WW-DEAUTHFLOOD-")
    assert row["location"].startswith("wlan1/02:00:00:00:00:03/DEAUTH_FLOOD@")
    assert "12 frame(s) in 10s" in row["evidence"]
    assert "non_scored" not in row


def test_finding_ids_are_deterministic_and_distinct():
    first = audit.finding(_alert())["id"]
    assert audit.finding(_alert())["id"] == first
    other = audit.finding(_alert(bssid="02:00:00:00:00:04"))["id"]
    assert other != first


def test_severity_and_category_mapping():
    assert audit.finding(_alert(severity="critical"))["severity"] == "CRITICAL"
    assert audit.finding(_alert(severity="warning"))["severity"] == "MEDIUM"
    assert audit.finding(_alert(severity="nonsense"))["severity"] == "INFO"
    assert (
        audit.finding(_alert(type="MAC_ROTATION"))["category"] == "network-scan"
    )


def test_envelope_summary_counts_non_scored():
    report = audit.envelope(
        [audit.finding(_alert()), audit.coverage_gap("no APs", interface="wlan1")]
    )
    assert report["tool"] == "wyrmwood"
    assert report["schema_version"] == "1.0"
    assert report["summary"]["total"] == 2
    assert report["summary"]["HIGH"] == 1
    assert report["summary"]["non_scored_count"] == 1
    assert audit.gate_passed(report) is False


def test_gate_passes_for_low_severity_scored_findings():
    report = audit.envelope([audit.finding(_alert(severity="low"))])
    assert audit.gate_passed(report) is True


def test_stored_alert_rows_are_supported():
    row = {
        "type": "EVIL_TWIN",
        "severity": "medium",
        "bssid": "02:00:00:00:00:03",
        "ssid": "Corp",
        "src_mac": None,
        "timestamp": "2026-12-14T00:00:00Z",
        "first_seen": "2026-12-14T00:00:00Z",
        "count": 3,
        "window_seconds": 10,
    }
    finding = audit.finding(row, interface="wlan1")
    assert finding["severity"] == "MEDIUM"
    assert finding["id"].startswith("WW-EVILTWIN-")


def test_envelope_carries_no_secret_fields():
    report = audit.envelope([audit.finding(_alert())])
    raw = json.dumps(report).lower()
    for forbidden in ("psk", "secret", "token", "password"):
        assert forbidden not in raw


def test_collect_scan_mode_adds_coverage_gap(monkeypatch, tmp_path):
    from wyrm.config import Config
    from wyrm.platform import Capability
    from wyrm_ids.scan import ScanResult

    cfg = Config(state_dir=str(tmp_path / "state"))
    capability = Capability(
        os_name="windows",
        adapter="wlan0",
        adapter_type="builtin",
        monitor_mode=False,
        scan_mode=True,
        capture_backend="netsh",
        service_manager="winsw",
        tier="scan",
    )
    monkeypatch.setattr(
        "wyrm_ids.scan.scan_once",
        lambda config, interface=None: ScanResult(
            capability=capability, observations=[], alerts=[]
        ),
    )
    findings, warnings = audit.collect(cfg)
    assert any(row.get("non_scored") for row in findings)
    assert warnings


def test_cli_audit_json_and_exit_code(monkeypatch, capsys, tmp_path):
    from wyrm_ids.cli import build_parser, cmd_audit
    from wyrm.config import Config

    config_path = tmp_path / "config.json"
    Config(state_dir=str(tmp_path / "state")).save(config_path)

    monkeypatch.setattr(
        audit,
        "collect",
        lambda config, **kwargs: ([audit.finding(_alert())], []),
    )
    args = build_parser().parse_args(
        ["audit", "--json", "--config", str(config_path)]
    )
    assert cmd_audit(args) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["summary"]["HIGH"] == 1

    monkeypatch.setattr(
        audit, "collect", lambda config, **kwargs: ([], [])
    )
    args = build_parser().parse_args(
        ["audit", "--json", "--config", str(config_path)]
    )
    assert cmd_audit(args) == 0


def test_collect_scan_failure_is_a_coverage_gap(monkeypatch, tmp_path):
    from wyrm.config import Config
    from wyrm.platform import ScanError

    cfg = Config(state_dir=str(tmp_path / "state"))

    def fail(config, interface=None):
        raise ScanError("command failed: Operation not permitted")

    monkeypatch.setattr("wyrm_ids.scan.scan_once", fail)
    findings, warnings = audit.collect(cfg)
    assert findings[0]["non_scored"] is True
    assert "Operation not permitted" in findings[0]["description"]
    assert warnings and "Operation not permitted" in warnings[0]


def test_audit_description_carries_attack_context():
    from wyrm_ids import audit
    from wyrm_ids.detector import Alert

    alert = Alert(
        timestamp="2026-12-14T00:00:00Z", type="EVIL_TWIN", severity="high",
        src_mac="02:00:00:00:00:01", dst_mac=None, bssid="02:00:00:00:00:03",
        ssid="Corp", channel=6, count=1, window_seconds=10,
        first_seen="2026-12-14T00:00:00Z", last_seen="2026-12-14T00:00:00Z",
    )
    finding = audit.finding(alert, interface="wlan1")
    assert "T1557 Adversary-in-the-Middle" in finding["description"]
