from __future__ import annotations

import json
import os
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest

from wyrm_ids import audit
from wyrm_ids.detector import Alert

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _pcap(*records: bytes, linktype: int = 127) -> bytes:
    """A minimal classic pcap: global header plus raw records."""
    data = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
    for payload in records:
        data += struct.pack("<IIII", 1, 0, len(payload), len(payload)) + payload
    return data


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
    assert report["tool"] == "wyrm"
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


def test_collect_pcap_keeps_real_findings_without_a_coverage_gap(tmp_path):
    from wyrm.config import Config

    cfg = Config(state_dir=str(tmp_path / "state"))
    findings, warnings = audit.collect(
        cfg, pcap=str(FIXTURES / "deauth-flood.pcap")
    )
    assert any(row["category"] == "network-threat" for row in findings)
    assert not any(row.get("non_scored") for row in findings)
    assert not any("no frames parsed" in warning for warning in warnings)


def test_collect_header_only_pcap_is_a_coverage_gap(tmp_path):
    from wyrm.config import Config

    path = tmp_path / "header-only.pcap"
    path.write_bytes(_pcap())
    cfg = Config(state_dir=str(tmp_path / "state"))
    findings, warnings = audit.collect(cfg, pcap=str(path))
    assert len(findings) == 1
    assert findings[0]["category"] == "coverage-gap"
    assert findings[0]["non_scored"] is True
    assert "no frames parsed" in findings[0]["description"]
    assert warnings


def test_collect_unsupported_linktype_pcap_is_a_coverage_gap(tmp_path):
    from wyrm.config import Config

    path = tmp_path / "ethernet.pcap"
    path.write_bytes(_pcap(b"\x00" * 20, linktype=1))
    cfg = Config(state_dir=str(tmp_path / "state"))
    findings, _warnings = audit.collect(cfg, pcap=str(path))
    assert findings[0]["non_scored"] is True
    assert "unsupported linktype" in findings[0]["description"]


def test_collect_truncated_pcap_is_a_coverage_gap(tmp_path):
    from wyrm.config import Config

    path = tmp_path / "truncated.pcap"
    path.write_bytes(
        _pcap()
        + struct.pack("<IIII", 1, 0, 100, 100)
        + b"\x00" * 20  # record header promises 100 bytes, only 20 exist
    )
    cfg = Config(state_dir=str(tmp_path / "state"))
    findings, warnings = audit.collect(cfg, pcap=str(path))
    assert findings[0]["non_scored"] is True
    assert "truncated" in findings[0]["description"]
    assert warnings


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs POSIX FIFOs")
def test_collect_fifo_capture_is_rejected_instead_of_hanging(tmp_path):
    from wyrm.config import Config

    path = tmp_path / "capture.fifo"
    os.mkfifo(path)
    cfg = Config(state_dir=str(tmp_path / "state"))
    findings, _warnings = audit.collect(cfg, pcap=str(path))
    assert findings[0]["non_scored"] is True
    assert "not a regular capture file" in findings[0]["description"]


def test_cli_audit_json_pcap_without_frames_exits_nonzero(tmp_path, capsys):
    from wyrm.config import Config
    from wyrm_ids.cli import build_parser, cmd_audit

    pcap = tmp_path / "header-only.pcap"
    pcap.write_bytes(_pcap())
    config_path = tmp_path / "config.json"
    Config(state_dir=str(tmp_path / "state")).save(config_path)
    args = build_parser().parse_args(
        ["audit", "--json", "--pcap", str(pcap), "--config", str(config_path)]
    )
    assert cmd_audit(args) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["summary"]["non_scored_count"] == 1


def test_cli_audit_json_emits_a_coverage_gap_for_an_unreadable_config(
    monkeypatch, capsys, tmp_path
):
    from wyrm.config import Config
    from wyrm_ids.cli import build_parser, cmd_audit

    def deny(cls, path):
        raise PermissionError(f"cannot read config: {path}")

    monkeypatch.setattr(Config, "load", classmethod(deny))
    args = build_parser().parse_args(
        ["audit", "--json", "--config", str(tmp_path / "config.json")]
    )
    assert cmd_audit(args) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["summary"]["non_scored_count"] == 1
    assert report["findings"][0]["category"] == "coverage-gap"
    assert "config unreadable" in report["warnings"][0]


def test_cli_audit_json_emits_a_coverage_gap_for_an_invalid_config(
    capsys, tmp_path
):
    from wyrm_ids.cli import build_parser, cmd_audit

    config_path = tmp_path / "config.json"
    config_path.write_text("{not json", encoding="utf-8")
    args = build_parser().parse_args(
        ["audit", "--json", "--config", str(config_path)]
    )
    assert cmd_audit(args) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["summary"]["non_scored_count"] == 1


def test_cli_audit_text_mode_reports_an_unreadable_config(
    monkeypatch, capsys, tmp_path
):
    from wyrm.config import Config
    from wyrm_ids.cli import build_parser, cmd_audit

    def deny(cls, path):
        raise PermissionError(f"cannot read config: {path}")

    monkeypatch.setattr(Config, "load", classmethod(deny))
    args = build_parser().parse_args(
        ["audit", "--config", str(tmp_path / "config.json")]
    )
    assert cmd_audit(args) == 2
    captured = capsys.readouterr()
    assert "config unreadable" in captured.err
    assert captured.out == ""


def test_collect_since_with_unreadable_alert_log_is_a_coverage_gap(
    monkeypatch, tmp_path
):
    from wyrm.config import Config
    import wyrm.alerts

    cfg = Config(state_dir=str(tmp_path / "state"))

    def deny(*args, **kwargs):
        raise PermissionError("permission denied")

    monkeypatch.setattr(wyrm.alerts, "load_alerts", deny)
    findings, warnings = audit.collect(cfg, since="24h")
    assert findings[0]["non_scored"] is True
    assert "cannot read alert log" in findings[0]["description"]
    assert warnings


def test_collect_pcap_skipped_records_are_a_coverage_gap(monkeypatch, tmp_path):
    from wyrm.config import Config

    monkeypatch.setattr(
        "wyrm_ids.detector.process_pcap_full",
        lambda *args, **kwargs: {
            "alerts": [],
            "frames": 1,
            "truncated": None,
            "skipped": 2,
        },
    )
    cfg = Config(state_dir=str(tmp_path / "state"))
    findings, warnings = audit.collect(cfg, pcap="mixed.pcapng")
    assert findings[0]["non_scored"] is True
    assert "2 record(s)" in findings[0]["description"]
    assert warnings
