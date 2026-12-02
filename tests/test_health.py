from __future__ import annotations

from datetime import datetime, timezone

from wyrm import health
from wyrm.config import Config


def test_build_health_event_shape(monkeypatch, tmp_path):
    cfg = Config(state_dir=str(tmp_path / "state"), spool_dir=str(tmp_path / "spool"))
    (tmp_path / "spool").mkdir()
    monkeypatch.setattr(
        health,
        "collect_health",
        lambda config: {
            "status": "degraded",
            "severity": "warning",
            "health": {"capture": {"running": True}, "vpn": None, "honeypot": None},
        },
    )
    event = health.build_health_event(
        cfg,
        now=datetime(2026, 12, 2, 15, 0, 30, tzinfo=timezone.utc),
    )
    assert event["source"] == "wyrm-health"
    assert event["event_type"] == "health"
    assert event["severity"] == "warning"
    assert event["data"]["status"] == "degraded"
    assert event["data"]["health"]["capture"]["running"] is True
    assert event["data"]["health"]["vpn"] is None
    assert event["data"]["health"]["heartbeat_interval_s"] == 60
    assert event["data"]["health"]["stale_after_seconds"] == 900
    assert event["id"].startswith("wyrm-health:")


def test_collect_health_critical_when_capture_inactive(monkeypatch, tmp_path):
    spool = tmp_path / "spool"
    spool.mkdir()
    cfg = Config(state_dir=str(tmp_path / "state"), spool_dir=str(spool))

    def service(unit: str) -> str:
        return "inactive" if "capture" in unit else "active"

    monkeypatch.setattr(health, "_service_state", service)
    monkeypatch.setattr(health, "_monitor_state", lambda config: (True, 6))
    result = health.collect_health(cfg)
    assert result["status"] == "critical"
    assert result["severity"] == "critical"
    assert "capture/detector inactive" in result["health"]["reasons"]
    assert result["health"]["vpn"]["provider"] == "wireguard"
    assert result["health"]["vpn"]["state"] == "disabled"
    assert result["health"]["honeypot"] is None


def test_collect_health_vpn_down_degrades(monkeypatch, tmp_path):
    spool = tmp_path / "spool"
    spool.mkdir()
    cfg = Config(state_dir=str(tmp_path / "state"), spool_dir=str(spool))
    cfg.vpn.enabled = True

    monkeypatch.setattr(health, "_service_state", lambda unit: "active")
    monkeypatch.setattr(health, "_monitor_state", lambda config: (True, 6))
    monkeypatch.setattr(
        health,
        "_spool_state",
        lambda config: {
            "pcap_age_s": 0,
            "backlog_pcaps": 0,
            "last_processed_age_s": 0,
            "spool_bytes": 0,
        },
    )
    monkeypatch.setattr(
        health,
        "collect_vpn_health",
        lambda config: {"state": "down", "enabled": True},
    )

    result = health.collect_health(cfg)
    assert result["status"] == "degraded"
    assert result["severity"] == "warning"
    assert result["health"]["vpn"]["state"] == "down"
    assert "vpn down" in result["health"]["reasons"]


def test_collect_health_honeypot_down_degrades(monkeypatch, tmp_path):
    spool = tmp_path / "spool"
    spool.mkdir()
    cfg = Config(state_dir=str(tmp_path / "state"), spool_dir=str(spool))
    cfg.honeypot.enabled = True

    monkeypatch.setattr(health, "_service_state", lambda unit: "active")
    monkeypatch.setattr(health, "_monitor_state", lambda config: (True, 6))
    monkeypatch.setattr(
        health,
        "_spool_state",
        lambda config: {
            "pcap_age_s": 0,
            "backlog_pcaps": 0,
            "last_processed_age_s": 0,
            "spool_bytes": 0,
        },
    )
    monkeypatch.setattr(
        health,
        "collect_honeypot_health",
        lambda config: {"state": "down", "enabled": True},
    )

    result = health.collect_health(cfg)
    assert result["status"] == "degraded"
    assert result["severity"] == "warning"
    assert result["health"]["honeypot"]["state"] == "down"
    assert "honeypot down" in result["health"]["reasons"]


def test_emit_health_queues_with_ocelli(monkeypatch, tmp_path):
    cfg = Config(
        state_dir=str(tmp_path / "state"),
        spool_dir=str(tmp_path / "spool"),
    )
    (tmp_path / "spool").mkdir()
    cfg.outputs.ocelli_url = "https://127.0.0.1:8443"
    monkeypatch.setattr(
        health,
        "collect_health",
        lambda config: {
            "status": "ok",
            "severity": "info",
            "health": {"capture": {"running": True}},
        },
    )
    result = health.emit_health(cfg)
    assert result["status"] == "queued"
    assert result["queued"] == 1
