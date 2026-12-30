from __future__ import annotations

import json
import os
from datetime import datetime, timezone

from wyrm_ids import health
from wyrm.config import Config


def _daemon_status(tmp_path, components: dict) -> None:
    state = tmp_path / "state"
    state.mkdir(parents=True, exist_ok=True)
    (state / "wyrmd.json").write_text(
        json.dumps(
            {
                "schema_version": 1,
                "pid": os.getpid(),
                "updated_at": datetime.now(timezone.utc)
                .isoformat()
                .replace("+00:00", "Z"),
                "components": {
                    name: {"state": state_name}
                    for name, state_name in components.items()
                },
            }
        ),
        encoding="utf-8",
    )


def _mock_healthy_disk(monkeypatch):
    """Pin the disk check to a healthy value so host disk headroom cannot
    flip a health assertion to 'degraded' (DISK_WARN_PCT is 15%)."""
    usage = type("_Usage", (), {"free": 500_000_000_000,
                                "total": 1_000_000_000_000})()
    monkeypatch.setattr(health.shutil, "disk_usage", lambda path: usage)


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


def test_emit_health_queues_with_oculi(monkeypatch, tmp_path):
    cfg = Config(
        state_dir=str(tmp_path / "state"),
        spool_dir=str(tmp_path / "spool"),
    )
    (tmp_path / "spool").mkdir()
    cfg.outputs.oculi_url = "https://127.0.0.1:8443"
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


def test_collect_health_prefers_fresh_daemon_status(monkeypatch, tmp_path):
    spool = tmp_path / "spool"
    spool.mkdir()
    cfg = Config(state_dir=str(tmp_path / "state"), spool_dir=str(spool))
    _daemon_status(tmp_path, {"capture": "running", "detector": "running"})

    monkeypatch.setattr(health, "_service_state", lambda unit: "inactive")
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
    _mock_healthy_disk(monkeypatch)
    result = health.collect_health(cfg)
    assert result["status"] == "ok"
    assert "capture/detector inactive" not in result["health"]["reasons"]


def test_collect_health_degrades_when_daemon_component_restarts(
    monkeypatch, tmp_path
):
    spool = tmp_path / "spool"
    spool.mkdir()
    cfg = Config(state_dir=str(tmp_path / "state"), spool_dir=str(spool))
    _daemon_status(tmp_path, {"capture": "restarting", "detector": "running"})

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
    result = health.collect_health(cfg)
    assert result["status"] == "degraded"
    assert "daemon component restarting" in result["health"]["reasons"]


def test_vpn_suricata_state_unconfigured():
    from wyrm_ids.health import _vpn_suricata_state

    assert _vpn_suricata_state(Config()) == {"configured": False}


def _full_health():
    return {
        "capture": {"state": "active", "monitor": True, "fresh": True},
        "detector": {"state": "active", "backlog_pcaps": 0},
        "disk": {"free_pct": 50},
        "sink": {"blocked": 0, "dead": 0, "oldest_pending_age_s": 10},
        "mirror": {
            "enabled": True,
            "interface": "eth1",
            "present": True,
            "promisc": True,
            "newest_age_s": 30,
        },
        "vpn": {"state": "up"},
        "vpn_suricata": {"configured": True, "present": True, "suricata_active": True},
        "honeypot": None,
    }


def test_build_health_events_wifi_only_by_default(monkeypatch, tmp_path):
    import wyrm_ids.health as health

    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.outputs.oculi_host = "sensor-1"
    monkeypatch.setattr(
        health,
        "collect_health",
        lambda config: {"status": "ok", "severity": "info", "health": _full_health()},
    )
    events = health.build_health_events(cfg)
    assert len(events) == 1
    event = events[0]
    assert event["data"]["capture_role"] == "wifi"
    assert event["sensor_id"] == "sensor-1-wifi"
    assert event["data"]["status"] == "ok"
    assert event["data"]["health"]["sink"]["blocked"] == 0


def test_build_health_events_per_role_with_suffixes(monkeypatch, tmp_path):
    import wyrm_ids.health as health

    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.outputs.oculi_host = "sensor-1"
    cfg.mirror.enabled = True
    cfg.mirror.interface = "eth1"
    cfg.vpn.enabled = True
    monkeypatch.setattr(
        health,
        "collect_health",
        lambda config: {"status": "ok", "severity": "info", "health": _full_health()},
    )
    events = health.build_health_events(cfg)
    assert [e["data"]["capture_role"] for e in events] == ["wifi", "mirror", "vpn"]
    assert [e["sensor_id"] for e in events] == [
        "sensor-1-wifi",
        "sensor-1-mirror",
        "sensor-1-vpn",
    ]
    assert len({e["id"] for e in events}) == 3


def test_mirror_role_stale_status(monkeypatch, tmp_path):
    import wyrm_ids.health as health

    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.outputs.oculi_host = "sensor-1"
    cfg.mirror.enabled = True
    cfg.mirror.interface = "eth1"
    snapshot = _full_health()
    snapshot["mirror"]["promisc"] = False
    monkeypatch.setattr(
        health,
        "collect_health",
        lambda config: {"status": "degraded", "severity": "warning", "health": snapshot},
    )
    events = health.build_health_events(cfg)
    by_role = {e["data"]["capture_role"]: e for e in events}
    assert by_role["wifi"]["data"]["status"] == "ok"
    assert by_role["mirror"]["data"]["status"] == "degraded"
    assert "not promiscuous" in by_role["mirror"]["data"]["health"]["reasons"][0]


def test_capture_loss_and_coverage_metrics(tmp_path):
    from wyrm_ids import health

    cfg = Config(state_dir=str(tmp_path / "state"), spool_dir=str(tmp_path / "spool"))
    cfg.interface = "wlan1"
    cfg.channel = 6
    cfg.capture.interfaces = ["wlan1", "wlan2"]
    cfg.capture.hop_channels = [1, 6, 11]
    cfg.capture.hop_seconds = 5
    cfg.capture.channel_plans = {"wlan2": [36]}

    loss = health._capture_loss(
        {
            "received_total": 90,
            "drops_kernel_total": 8,
            "drops_interface_total": 2,
        }
    )
    assert loss == {"drops_total": 10, "seen_total": 100, "drop_pct": 10.0}

    coverage = health._capture_coverage(cfg)
    assert coverage["radio_count"] == 2
    by_iface = {r["interface"]: r for r in coverage["radios"]}
    assert by_iface["wlan1"]["channels"] == [1, 6, 11]
    assert by_iface["wlan1"]["sweep_seconds"] == 15
    assert by_iface["wlan1"]["per_channel_duty_pct"] == 33.33
    assert by_iface["wlan2"]["channels"] == [36]
    assert by_iface["wlan2"]["per_channel_duty_pct"] == 100.0


def test_capture_coverage_uses_followed_uplink_channel(tmp_path):
    from wyrm_ids import health

    cfg = Config(state_dir=str(tmp_path / "state"), spool_dir=str(tmp_path / "spool"))
    cfg.interface = "wlan1"
    cfg.channel = 6
    cfg.capture.follow_uplink = True
    cfg.capture.channel_plans = {"wlan1": []}

    coverage = health._capture_coverage(cfg, 1)
    by_iface = {r["interface"]: r for r in coverage["radios"]}
    assert by_iface["wlan1"]["channels"] == [1]


def test_capture_stats_expose_per_radio_sla(tmp_path):
    from wyrm_ids import health

    state = tmp_path / "state"
    state.mkdir()
    (state / "capture-stats.json").write_text(
        json.dumps(
            {
                "wlan1": {
                    "received_total": 100,
                    "drops_kernel_total": 2,
                    "drops_interface_total": 1,
                    "restarts": 3,
                    "last_channel": 6,
                    "hops_total": 12,
                    "last_exit_code": 0,
                    "last_exit_at": "2026-12-07T12:00:00Z",
                },
                "wlan2": {
                    "received_total": 50,
                    "drops_kernel_total": 0,
                    "drops_interface_total": 4,
                    "restarts": 1,
                    "last_channel": 36,
                    "hops_total": 0,
                },
            }
        ),
        encoding="utf-8",
    )
    cfg = Config(state_dir=str(state), spool_dir=str(tmp_path / "spool"))
    cfg.capture.interfaces = ["wlan1", "wlan2"]

    stats = health._capture_stats(cfg)

    # Aggregate fields keep their previous meaning.
    assert stats["received_total"] == 150
    assert stats["drops_kernel_total"] == 2
    assert stats["drops_interface_total"] == 5
    assert stats["restarts"] == 4
    assert stats["last_exit_code"] == 0

    radios = {radio["interface"]: radio for radio in stats["radios"]}
    assert radios["wlan1"] == {
        "interface": "wlan1",
        "last_channel": 6,
        "hops_total": 12,
        "drops_kernel_total": 2,
        "drops_interface_total": 1,
        "received_total": 100,
        "restarts": 3,
    }
    assert radios["wlan2"]["last_channel"] == 36
    assert radios["wlan2"]["drops_interface_total"] == 4
    assert radios["wlan2"]["received_total"] == 50
    assert radios["wlan2"]["restarts"] == 1
    json.dumps(stats)


def test_collect_health_capture_payload_includes_radios(monkeypatch, tmp_path):
    spool = tmp_path / "spool"
    spool.mkdir()
    state = tmp_path / "state"
    state.mkdir()
    (state / "capture-stats.json").write_text(
        json.dumps(
            {
                "wlan1": {
                    "received_total": 10,
                    "drops_kernel_total": 1,
                    "drops_interface_total": 0,
                    "restarts": 0,
                    "last_channel": 1,
                    "hops_total": 5,
                },
                "wlan2": {
                    "received_total": 20,
                    "drops_kernel_total": 0,
                    "drops_interface_total": 2,
                    "restarts": 1,
                    "last_channel": 11,
                    "hops_total": 7,
                },
            }
        ),
        encoding="utf-8",
    )
    cfg = Config(state_dir=str(state), spool_dir=str(spool))
    cfg.capture.interfaces = ["wlan1", "wlan2"]
    cfg.channel = 6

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

    result = health.collect_health(cfg)
    capture = result["health"]["capture"]
    assert capture["received_total"] == 30
    assert capture["drops_total"] == 3
    radios = {radio["interface"]: radio for radio in capture["radios"]}
    assert radios["wlan1"]["hops_total"] == 5
    assert radios["wlan1"]["last_channel"] == 1
    assert radios["wlan2"]["restarts"] == 1
    assert radios["wlan2"]["drops_interface_total"] == 2
    json.dumps(result)


def _fresh_health(monkeypatch, tmp_path, cfg=None):
    spool = tmp_path / "spool"
    spool.mkdir(exist_ok=True)
    cfg = cfg or Config(state_dir=str(tmp_path / "state"), spool_dir=str(spool))
    monkeypatch.setattr(health, "_service_state", lambda unit: "active")
    monkeypatch.setattr(health, "_monitor_state", lambda config: (True, 6))
    monkeypatch.setattr(health, "_clock_health", lambda: {"synced": True, "source": "test"})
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
    _mock_healthy_disk(monkeypatch)
    return cfg


def test_health_exposes_reason_codes_subsystems_and_thresholds(monkeypatch, tmp_path):
    cfg = _fresh_health(monkeypatch, tmp_path)
    result = health.collect_health(cfg)
    payload = result["health"]
    assert result["status"] == "ok"
    assert isinstance(result["reason_codes"], list)
    assert payload["reason_codes"] == result["reason_codes"]
    assert payload["thresholds"]["drop_budget_pct"] == 2.0
    assert payload["thresholds"]["outbox_oldest_warn_s"] == 300
    assert payload["thresholds"]["vpn_handshake_warn_s"] == 180
    assert payload["thresholds"]["outbox_replay_max_days"] == 90
    assert payload["capture"]["drop_state"] == "ok"
    assert payload["capture"]["drop_budget_pct"] == 2.0
    assert payload["detector"]["fresh"] is True
    assert payload["detector"]["silent"] is False
    assert "manager_url" not in payload["fleet"]
    assert "peers" not in payload["vpn"]
    assert payload["subsystems"]["capture"]["state"] == "ok"
    assert set(payload["subsystems"]) >= {
        "capture", "detector", "sink", "disk", "network",
        "vpn", "fleet", "honeypot", "mirror", "clock",
    }


def test_strongswan_configured_is_not_up(monkeypatch, tmp_path):
    cfg = _fresh_health(monkeypatch, tmp_path)
    cfg.vpn.enabled = True
    cfg.vpn.provider = "strongswan"
    monkeypatch.setattr(
        health,
        "collect_vpn_health",
        lambda config: {
            "enabled": True,
            "provider": "strongswan",
            "state": "configured",
            "applied": True,
        },
    )
    result = health.collect_health(cfg)
    assert result["health"]["vpn"]["live_state"] == "unverified"
    assert result["health"]["subsystems"]["vpn"]["state"] == "degraded"
    assert "vpn.unverified" in result["reason_codes"]
    assert result["status"] == "degraded"


def test_fleet_stale_is_not_green(monkeypatch, tmp_path):
    cfg = _fresh_health(monkeypatch, tmp_path)
    cfg.fleet.enabled = True
    monkeypatch.setattr(
        health,
        "fleet_status",
        lambda config: {
            "enabled": True,
            "cache_present": True,
            "stale": True,
            "revision": "abc",
            "last_error": None,
            "expires_at": None,
        },
    )
    result = health.collect_health(cfg)
    assert result["health"]["fleet"]["state"] == "stale"
    assert result["health"]["subsystems"]["fleet"]["state"] == "degraded"
    assert "fleet.stale" in result["reason_codes"]
    assert result["status"] == "degraded"


def test_health_event_carries_reason_codes(monkeypatch, tmp_path):
    cfg = Config(state_dir=str(tmp_path / "state"), spool_dir=str(tmp_path / "spool"))
    (tmp_path / "spool").mkdir()
    monkeypatch.setattr(
        health,
        "collect_health",
        lambda config: {
            "status": "degraded",
            "severity": "warning",
            "reason_codes": ["capture.stale"],
            "health": {"capture": {}},
        },
    )
    event = health.build_health_event(cfg)
    assert event["data"]["reason_codes"] == ["capture.stale"]


def test_health_redacts_url_userinfo(monkeypatch, tmp_path):
    cfg = _fresh_health(monkeypatch, tmp_path)
    cfg.fleet.enabled = True
    monkeypatch.setattr(
        health,
        "fleet_status",
        lambda config: {
            "enabled": True,
            "cache_present": True,
            "stale": False,
            "manager_url": "https://user:pass@fleet.local/",
            "last_error": "connect https://user:pass@fleet.local/ failed",
            "expires_at": None,
        },
    )
    result = health.collect_health(cfg)
    assert result["health"]["fleet"]["last_error"] == (
        "connect https://***@fleet.local/ failed"
    )


def test_health_marks_a_rejected_ingest_token():
    from wyrm_ids.health import _derive_subsystems

    subsystems, codes = _derive_subsystems(
        {"sink": {"last_http_status": 401, "last_error": "HTTP 401", "pending": 1}}
    )
    assert "outbox.auth" in codes
    assert subsystems["sink"]["state"] == "critical"


def test_builtin_mdns_without_host_resolver_is_not_degraded():
    from wyrm_ids.health import _derive_subsystems

    _, codes = _derive_subsystems(
        {
            "vpn": {"enabled": True},
            "network": {
                "endpoint_state": "advertised",
                "mdns": {
                    "builtin_active": True,
                    "resolves_on_host": False,
                },
            },
        }
    )
    assert "network.mdns_unresolved" not in codes


def test_explicit_unresolvable_name_is_still_flagged():
    from wyrm_ids.health import _derive_subsystems

    _, codes = _derive_subsystems(
        {
            "vpn": {"enabled": True},
            "network": {
                "endpoint_name": "fixed.local",
                "endpoint_state": "explicit_unverified",
                "mdns": {"builtin_active": True, "resolves_on_host": False},
            },
        }
    )
    assert "network.mdns_unresolved" in codes


def test_firewall_matches_lan_accepts_any_private_uplink():
    from wyrm_ids import health

    state = {
        "lan_cidr": "192.168.1.0/24",
        "firewall": "inet filter input: udp 500/4500 from RFC1918 LANs (IPv6 closed)",
    }
    # A DHCP change or a second LAN interface is still covered by the rule.
    assert health._firewall_covers_lan(state, "192.168.50.0/24") is True
    assert health._firewall_covers_lan(state, "10.0.0.5/8") is True


def test_firewall_matches_lan_flags_a_public_uplink():
    from wyrm_ids import health

    state = {
        "lan_cidr": "192.168.1.0/24",
        "firewall": "inet filter input: udp 500/4500 from RFC1918 LANs (IPv6 closed)",
    }
    assert health._firewall_covers_lan(state, "203.0.113.10/24") is False


def test_firewall_matches_lan_honours_an_open_endpoint():
    from wyrm_ids import health

    state = {
        "lan_cidr": "192.168.1.0/24",
        "firewall": "open (vpn.public_endpoint configured)",
    }
    assert health._firewall_covers_lan(state, "203.0.113.10/24") is True


def test_firewall_matches_lan_without_state_is_unknown():
    from wyrm_ids import health

    assert health._firewall_covers_lan(None, "192.168.1.0/24") is None
    assert health._firewall_covers_lan({"lan_cidr": None}, "192.168.1.0/24") is False


def test_vpn_suricata_state_checks_provider_unit(monkeypatch):
    seen = []

    class Proc:
        stdout = "active\n"

    def fake_run(cmd, *a, **k):
        seen.append(cmd)
        return Proc()

    monkeypatch.setattr(health, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(health, "run", fake_run)
    cfg = Config()
    cfg.vpn.provider = "wireguard"
    cfg.vpn.suricata_interface = "wg0"
    state = health._vpn_suricata_state(cfg)
    assert state["suricata_active"] is True
    cfg.vpn.provider = "strongswan"
    cfg.vpn.suricata_interface = "xfrmi42"
    health._vpn_suricata_state(cfg)
    assert seen[0][-1] == "suricata-wg0.service"
    assert seen[1][-1] == "suricata-xfrmi.service"


def test_uplink_health_enabled_down_is_degraded(monkeypatch, tmp_path):
    from wyrm_vpn.vpn import collect_uplink_health

    health_module = health
    cfg = _fresh_health(monkeypatch, tmp_path)
    cfg.uplink.enabled = True
    cfg.uplink.kill_switch = True
    monkeypatch.setattr(health_module, "collect_uplink_health", lambda config: collect_uplink_health(config))
    result = health_module.collect_health(cfg)
    assert result["health"]["uplink"]["enabled"] is True
    assert result["health"]["uplink"]["state"] == "unknown"
    assert result["health"]["subsystems"]["uplink"]["state"] == "degraded"
    assert "uplink.down" in result["reason_codes"]
    assert "uplink down" in result["health"]["reasons"]


def test_uplink_status_snapshot_drives_health(monkeypatch, tmp_path):
    import json as _json
    import subprocess as _subprocess
    from wyrm_vpn.vpn import collect_uplink_health, status_path

    cfg = _fresh_health(monkeypatch, tmp_path)
    cfg.uplink.enabled = True
    status_path(cfg).write_text(_json.dumps({"kind": "wireguard", "name": "warp", "interface": "wyrmup0", "state": "applied", "handshake_age_s": 5}))
    # Fake an existing/up interface by patching /sys check via health module.
    import wyrm_vpn.vpn as uh
    monkeypatch.setattr(uh, "interface_state", lambda name: (True, True))
    state = collect_uplink_health(cfg)
    assert state["state"] == "up"
    assert state["handshake_age_s"] == 5
    assert state["kill_switch"] is False
