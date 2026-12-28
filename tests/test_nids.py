from __future__ import annotations

import json
import sqlite3
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from wyrm_ids.cli import cmd_nids
from wyrm.config import Config, NidsConfig
from wyrm.contracts import nids_event, nsm_event
from wyrm_ids.nids import nids_enabled_paths, nids_status, run_nids


def _write_jsonl(path: Path, rows: list[dict | str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [row if isinstance(row, str) else json.dumps(row) for row in rows]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _eve_alert(**overrides) -> dict:
    row = {
        "timestamp": "2026-12-07T09:00:00.123456+0000",
        "event_type": "alert",
        "flow_id": 1234,
        "community_id": "1:abcDEF123456",
        "src_ip": "203.0.113.10",
        "src_port": 51515,
        "dest_ip": "198.51.100.20",
        "dest_port": 443,
        "proto": "TCP",
        "app_proto": "tls",
        "alert": {
            "signature": "ET MALWARE Example",
            "signature_id": 2024001,
            "category": "A Network Trojan was detected",
            "severity": 2,
        },
        "tls": {"ja4": "t13d1516h2_8daaf6152771", "ja4s": "t120300"},
    }
    row.update(overrides)
    return row


def _cfg(tmp_path: Path, *eve_paths: Path, enabled: bool = True) -> Config:
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.outputs.oculi_url = "https://127.0.0.1:8443"
    cfg.nids.enabled = enabled
    cfg.nids.suricata_eve_paths = [str(path) for path in eve_paths]
    return cfg


def _payloads(cfg: Config) -> list[dict]:
    path = Path(cfg.state_dir) / "outbox.db"
    conn = sqlite3.connect(str(path))
    try:
        return [
            json.loads(row[0])
            for row in conn.execute("SELECT payload FROM outbox ORDER BY created_at, id")
        ]
    finally:
        conn.close()


def _offsets(cfg: Config) -> dict:
    return json.loads(
        (Path(cfg.state_dir) / "nids-offsets.json").read_text(encoding="utf-8")
    )


def _reset_offset(cfg: Config, path: Path) -> None:
    state_path = Path(cfg.state_dir) / "nids-offsets.json"
    data = json.loads(state_path.read_text(encoding="utf-8"))
    data[str(path)]["offset"] = 0
    state_path.write_text(json.dumps(data), encoding="utf-8")


def test_nids_disabled_does_not_read_logs(tmp_path):
    eve = tmp_path / "eve.json"
    _write_jsonl(eve, [_eve_alert()])
    cfg = _cfg(tmp_path, eve, enabled=False)

    assert nids_enabled_paths(cfg) == []
    assert run_nids(cfg, once=True) == 0
    assert not (Path(cfg.state_dir) / "nids-offsets.json").exists()
    assert not (Path(cfg.state_dir) / "outbox.db").exists()
    status = nids_status(cfg)
    assert status["enabled"] is False
    assert status["source_counts"] == {"suricata": 0, "zeek": 0}


def test_suricata_alert_normalization_stable_id_and_reread_dedupe(tmp_path):
    eve = tmp_path / "eve.json"
    _write_jsonl(eve, [_eve_alert()])
    cfg = _cfg(tmp_path, eve)

    assert run_nids(cfg, once=True) == 1
    rows = _payloads(cfg)
    assert len(rows) == 1
    event = rows[0]
    assert event["source"] == "wyrm-nids"
    assert event["event_type"] == "alert"
    assert event["id"].startswith("wyrm-nids:")
    assert event["severity"] == "high"
    assert event["entities"] == {
        "src_ip": "203.0.113.10",
        "dst_ip": "198.51.100.20",
        "src_port": 51515,
        "dst_port": 443,
    }
    assert event["data"]["alert"] == {
        "signature": "ET MALWARE Example",
        "signature_id": 2024001,
        "category": "A Network Trojan was detected",
        "severity": 2,
    }
    assert event["data"]["nids"] == {
        "engine": "suricata",
        "eve_event_type": "alert",
        "community_id": "1:abcDEF123456",
        "flow_id": 1234,
        "app_proto": "tls",
        "proto": "TCP",
    }
    assert event["data"]["fingerprint"] == {
        "ja4": "t13d1516h2_8daaf6152771",
        "ja4s": "t120300",
    }

    # Re-reading the same bytes must not create a second outbox row.
    _reset_offset(cfg, eve)
    assert run_nids(cfg, once=True) == 0
    assert [row["id"] for row in _payloads(cfg)] == [event["id"]]


def test_zeek_notice_json_is_parsed(tmp_path):
    log_dir = tmp_path / "zeek"
    notice = {
        "ts": 1765000000.125,
        "uid": "CzeekNotice1",
        "note": "Scan::Port_Scan",
        "msg": "203.0.113.9 scanned at least 15 unique ports",
        "id": {
            "orig_h": "203.0.113.9",
            "orig_p": 40404,
            "resp_h": "198.51.100.5",
            "resp_p": 22,
        },
        "proto": "tcp",
        "priority": 2,
    }
    _write_jsonl(log_dir / "notice.log", [notice])
    cfg = _cfg(tmp_path, enabled=True)
    cfg.nids.suricata_eve_paths = []
    cfg.nids.zeek_log_dir = str(log_dir)

    assert nids_enabled_paths(cfg) == [str(log_dir / "notice.log")]
    assert run_nids(cfg, once=True) == 1
    event = _payloads(cfg)[0]
    assert event["source"] == "wyrm-nsm"
    assert event["id"].startswith("wyrm-nsm:")
    assert event["event_type"] == "alert"
    assert event["severity"] == "high"
    assert event["data"]["alert"] == {
        "signature": "Scan::Port_Scan",
        "signature_id": event["data"]["alert"]["signature_id"],
        "category": "zeek-notice",
        "severity": 2,
    }
    assert isinstance(event["data"]["alert"]["signature_id"], int)
    assert event["data"]["nids"]["engine"] == "zeek"
    assert event["data"]["nids"]["eve_event_type"] == "notice"
    assert event["entities"] == {
        "src_ip": "203.0.113.9",
        "dst_ip": "198.51.100.5",
        "src_port": 40404,
        "dst_port": 22,
    }
    assert event["timestamp"].startswith("2025-12-06T")


def test_offsets_persist_and_rotation_resets(tmp_path):
    eve = tmp_path / "eve.json"
    _write_jsonl(eve, [_eve_alert()])
    cfg = _cfg(tmp_path, eve)

    assert run_nids(cfg, once=True) == 1
    state_path = Path(cfg.state_dir) / "nids-offsets.json"
    assert stat.S_IMODE(state_path.stat().st_mode) == 0o600
    saved = _offsets(cfg)[str(eve)]
    assert saved["inode"] == eve.stat().st_ino
    assert saved["offset"] == eve.stat().st_size
    assert saved["size"] == eve.stat().st_size

    with eve.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(_eve_alert(flow_id=9999, community_id="1:new")) + "\n")
    assert run_nids(cfg, once=True) == 1
    saved = _offsets(cfg)[str(eve)]
    assert saved["offset"] == eve.stat().st_size

    # Atomic replacement changes the inode: restart at byte zero.
    rotated = tmp_path / ".eve.rotated"
    _write_jsonl(rotated, [_eve_alert(flow_id=7777, community_id="1:rotated")])
    rotated.replace(eve)
    assert run_nids(cfg, once=True) == 1
    saved = _offsets(cfg)[str(eve)]
    assert saved["inode"] == eve.stat().st_ino
    assert saved["offset"] == eve.stat().st_size

    # Same inode but shorter than the saved offset: also restart at zero.
    eve.write_text("", encoding="utf-8")
    assert run_nids(cfg, once=True) == 0
    saved = _offsets(cfg)[str(eve)]
    assert saved["offset"] == 0
    assert saved["size"] == 0
    assert nids_status(cfg)["offsets_lag_bytes"] == 0


def test_include_flows_toggle_suricata_and_zeek(tmp_path):
    eve = tmp_path / "eve.json"
    _write_jsonl(
        eve,
        [
            _eve_alert(),
            {
                "timestamp": "2026-12-07T09:00:01+0000",
                "event_type": "flow",
                "flow_id": 1,
                "community_id": "1:flow",
                "src_ip": "10.0.0.1",
                "src_port": 1234,
                "dest_ip": "10.0.0.2",
                "dest_port": 80,
                "proto": "TCP",
                "app_proto": "http",
                "flow": {"bytes_toserver": 100, "bytes_toclient": 200},
            },
            {
                "timestamp": "2026-12-07T09:00:02+0000",
                "event_type": "dns",
                "flow_id": 2,
                "src_ip": "10.0.0.1",
                "dest_ip": "10.0.0.53",
                "proto": "UDP",
                "app_proto": "dns",
            },
            {
                "timestamp": "2026-12-07T09:00:03+0000",
                "event_type": "tls",
                "flow_id": 3,
                "src_ip": "10.0.0.1",
                "dest_ip": "10.0.0.2",
                "proto": "TCP",
                "app_proto": "tls",
            },
            {
                "timestamp": "2026-12-07T09:00:04+0000",
                "event_type": "http",
                "flow_id": 4,
                "src_ip": "10.0.0.1",
                "dest_ip": "10.0.0.2",
                "proto": "TCP",
                "app_proto": "http",
            },
        ],
    )
    off_cfg = _cfg(tmp_path / "off", eve)
    assert run_nids(off_cfg, once=True) == 1

    on_cfg = _cfg(tmp_path / "on", eve)
    on_cfg.nids.include_flows = True
    assert run_nids(on_cfg, once=True) == 5
    kinds = sorted(event["event_type"] for event in _payloads(on_cfg))
    assert kinds == ["alert", "dns", "flow", "http", "tls"]
    flow = next(event for event in _payloads(on_cfg) if event["event_type"] == "flow")
    assert flow["data"]["flow"]["bytes_toserver"] == 100
    assert flow["data"]["flow"]["bytes_toclient"] == 200


def test_include_flows_toggle_zeek(tmp_path):
    log_dir = tmp_path / "zeek"
    _write_jsonl(log_dir / "notice.log", [
        {"ts": 1765000000.0, "uid": "N1", "note": "Notice::Test", "priority": 3}
    ])
    _write_jsonl(log_dir / "conn.log", [{
        "ts": 1765000001.0,
        "uid": "C1",
        "id": {"orig_h": "10.0.0.1", "orig_p": 1000, "resp_h": "10.0.0.2", "resp_p": 443},
        "proto": "tcp",
        "service": "ssl",
        "orig_bytes": 10,
        "resp_bytes": 20,
    }])

    off_cfg = _cfg(tmp_path / "off")
    off_cfg.nids.suricata_eve_paths = []
    off_cfg.nids.zeek_log_dir = str(log_dir)
    assert nids_enabled_paths(off_cfg) == [str(log_dir / "notice.log")]
    assert run_nids(off_cfg, once=True) == 1
    assert _payloads(off_cfg)[0]["event_type"] == "alert"

    on_cfg = _cfg(tmp_path / "on")
    on_cfg.nids.suricata_eve_paths = []
    on_cfg.nids.zeek_log_dir = str(log_dir)
    on_cfg.nids.include_flows = True
    assert len(nids_enabled_paths(on_cfg)) == 5
    assert run_nids(on_cfg, once=True) == 2
    conn = next(event for event in _payloads(on_cfg) if event["event_type"] == "flow")
    assert conn["source"] == "wyrm-nsm"
    assert conn["data"]["flow"]["bytes_toserver"] == 10
    assert conn["data"]["flow"]["bytes_toclient"] == 20


def test_malformed_lines_are_counted_not_fatal(tmp_path):
    eve = tmp_path / "eve.json"
    _write_jsonl(eve, ["this is not json", {}, {"event_type": "stats"}, _eve_alert()])
    cfg = _cfg(tmp_path, eve)
    assert run_nids(cfg, once=True) == 1

    log_dir = tmp_path / "zeek"
    _write_jsonl(log_dir / "notice.log", [
        "not json at all",
        {"ts": 1765000000.0, "uid": "N1", "note": "Notice::Test"},
    ])
    zeek_cfg = _cfg(tmp_path / "zeek-state")
    zeek_cfg.nids.suricata_eve_paths = []
    zeek_cfg.nids.zeek_log_dir = str(log_dir)
    assert run_nids(zeek_cfg, once=True) == 1

    assert nids_status(cfg)["malformed_lines"] == 2
    assert nids_status(zeek_cfg)["malformed_lines"] == 1
    # Another pass at EOF does not process or recount the bad lines.
    assert run_nids(cfg, once=True) == 0
    assert nids_status(cfg)["malformed_lines"] == 2


def test_payloads_and_credentials_never_reach_events(tmp_path):
    secret = "SECRET-DO-NOT-EMIT"
    eve = tmp_path / "eve.json"
    _write_jsonl(eve, [
        _eve_alert(
            payload=secret,
            http={"http_request_body_printable": secret, "password": secret},
            alert={
                "signature": "ET POLICY Suspicious",
                "signature_id": 1,
                "category": "policy",
                "severity": 3,
                "payload": secret,
            },
        )
    ])
    log_dir = tmp_path / "zeek"
    _write_jsonl(log_dir / "notice.log", [
        {
            "ts": 1765000000.0,
            "uid": "N1",
            "note": "Notice::Secret",
            "password": secret,
            "msg": secret,
            "id": {"orig_h": "10.0.0.1", "orig_p": 1, "resp_h": "10.0.0.2", "resp_p": 2},
        }
    ])
    cfg = _cfg(tmp_path, eve)
    cfg.nids.zeek_log_dir = str(log_dir)
    assert run_nids(cfg, once=True) == 2
    blob = json.dumps(_payloads(cfg))
    assert secret not in blob
    assert "password" not in blob.lower()


def test_nids_contract_builders():
    alert = nids_event(
        host="sensor-1",
        timestamp="2026-12-07T09:00:00Z",
        event_type="alert",
        src_ip="203.0.113.10",
        dst_ip="198.51.100.20",
        src_port=4444,
        dst_port=443,
        proto="TCP",
        app_proto="tls",
        community_id="1:abc",
        flow_id=7,
        signature="ET TEST",
        signature_id=10,
        category="test",
        severity=1,
        ja4="t13d",
        stable_key="1:abc|2026-12-07T09:00:00Z",
    )
    assert alert["source"] == "wyrm-nids"
    assert alert["id"].startswith("wyrm-nids:")
    assert alert["severity"] == "critical"
    assert alert["data"]["alert"]["severity"] == 1
    assert alert["data"]["fingerprint"] == {"ja4": "t13d"}
    assert nids_event(
        host="sensor-1",
        timestamp="2026-12-07T09:00:00Z",
        event_type="alert",
        signature="ET TEST",
        signature_id=10,
        category="test",
        severity=1,
        stable_key="1:abc|2026-12-07T09:00:00Z",
    )["id"] == alert["id"]

    notice = nsm_event(
        host="sensor-1",
        timestamp="2026-12-07T09:00:00Z",
        event_type="alert",
        signature="Scan::Port_Scan",
        signature_id=914001,
        category="zeek-notice",
        severity=4,
        stable_key="C1|alert|2026-12-07T09:00:00Z",
    )
    assert notice["source"] == "wyrm-nsm"
    assert notice["id"].startswith("wyrm-nsm:")
    assert notice["data"]["nids"]["engine"] == "zeek"

    with pytest.raises(ValueError, match="severity"):
        nids_event(
            host="h",
            timestamp="t",
            event_type="alert",
            signature="s",
            signature_id=1,
            category="c",
            severity=9,
        )
    with pytest.raises(ValueError, match="unknown NIDS event_type"):
        nids_event(host="h", timestamp="t", event_type="inventory")


def test_nids_config_defaults_and_validation():
    assert NidsConfig().enabled is False
    assert Config().nids.enabled is False

    cfg = Config.from_dict({"nids": {
        "enabled": True,
        "suricata_eve_paths": ["/var/log/suricata/eve.json"],
        "include_flows": True,
        "max_events_per_pass": 50,
    }})
    assert cfg.nids.suricata_eve_paths == ["/var/log/suricata/eve.json"]
    assert cfg.nids.include_flows is True
    cfg.validate()

    with pytest.raises(ValueError, match="unknown config key"):
        Config.from_dict({"nids": {"typo": 1}})
    with pytest.raises(ValueError, match="at least one"):
        Config.from_dict({"nids": {"enabled": True}}).validate()
    with pytest.raises(ValueError, match="max_events_per_pass"):
        Config.from_dict({"nids": {"max_events_per_pass": -1}}).validate()
    with pytest.raises(ValueError, match="must not contain"):
        Config.from_dict({"nids": {"suricata_eve_paths": ["../eve.json"]}}).validate()


def test_nids_cli_status_enable_run_and_disable(tmp_path, capsys):
    path = tmp_path / "config.json"
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.outputs.oculi_url = "https://127.0.0.1:8443"
    cfg.save(path)

    rc = cmd_nids(SimpleNamespace(
        action="enable",
        config=str(path),
        suricata_eve=None,
        zeek_log_dir=None,
        include_flows=False,
        max_events_per_pass=None,
    ))
    assert rc == 2
    assert Config.load(path).nids.enabled is False
    assert "requires a source" in capsys.readouterr().err

    eve = tmp_path / "eve.json"
    _write_jsonl(eve, [_eve_alert()])
    rc = cmd_nids(SimpleNamespace(
        action="enable",
        config=str(path),
        suricata_eve=[str(eve)],
        zeek_log_dir=None,
        include_flows=False,
        max_events_per_pass=None,
    ))
    assert rc == 0
    loaded = Config.load(path)
    assert loaded.nids.enabled is True
    assert loaded.nids.suricata_eve_paths == [str(eve)]
    capsys.readouterr()

    rc = cmd_nids(SimpleNamespace(action="status", config=str(path), json=True))
    assert rc == 0
    status = json.loads(capsys.readouterr().out)
    assert status["enabled"] is True
    assert status["source_counts"] == {"suricata": 1, "zeek": 0}

    rc = cmd_nids(SimpleNamespace(
        action="run", config=str(path), once=True, interval=2.0
    ))
    assert rc == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["queued"] == 1
    assert summary["sources"] == {"suricata": 1, "zeek": 0}

    rc = cmd_nids(SimpleNamespace(action="disable", config=str(path)))
    assert rc == 0
    assert Config.load(path).nids.enabled is False


def _enable_source_args(path: Path, source: str, **overrides):
    values = dict(
        action="enable",
        config=str(path),
        suricata_eve=None,
        zeek_log_dir=None,
        include_flows=False,
        max_events_per_pass=None,
        source=source,
    )
    values.update(overrides)
    return SimpleNamespace(**values)


def test_nids_enable_source_vpn_wireguard_wires_eve_and_flows(tmp_path, capsys):
    path = tmp_path / "config.json"
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.outputs.oculi_url = "https://127.0.0.1:8443"
    cfg.vpn.enabled = True
    cfg.save(path)

    rc = cmd_nids(_enable_source_args(path, "vpn"))
    assert rc == 0
    loaded = Config.load(path)
    assert loaded.nids.enabled is True
    assert loaded.nids.suricata_eve_paths == ["/var/log/suricata/wg0-eve.json"]
    assert loaded.nids.include_flows is True
    assert loaded.vpn.suricata_interface == "wg0"
    assert "source vpn" in capsys.readouterr().out


def test_nids_enable_source_vpn_strongswan_uses_xfrmi_eve(tmp_path, capsys):
    path = tmp_path / "config.json"
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.outputs.oculi_url = "https://127.0.0.1:8443"
    cfg.vpn.provider = "strongswan"
    cfg.vpn.enabled = True
    cfg.vpn.strongswan.remote_gateway = "192.168.1.240"
    cfg.vpn.strongswan.local_ts = ["0.0.0.0/0"]
    cfg.vpn.strongswan.remote_ts = ["10.10.0.0/24"]
    psk = tmp_path / "wyrm.psk"
    psk.write_text("secret")
    psk.chmod(0o600)
    cfg.vpn.strongswan.psk_file = str(psk)
    cfg.save(path)

    rc = cmd_nids(_enable_source_args(path, "vpn"))
    assert rc == 0
    loaded = Config.load(path)
    assert loaded.nids.suricata_eve_paths == ["/var/log/suricata/xfrmi-eve.json"]
    assert loaded.vpn.suricata_interface == "xfrmi42"
    capsys.readouterr()


def test_nids_enable_source_vpn_requires_enabled_vpn(tmp_path, capsys):
    path = tmp_path / "config.json"
    Config(state_dir=str(tmp_path / "state")).save(path)

    rc = cmd_nids(_enable_source_args(path, "vpn"))
    assert rc == 2
    assert "VPN" in capsys.readouterr().err
    loaded = Config.load(path)
    assert loaded.nids.enabled is False
    assert loaded.nids.suricata_eve_paths == []


def test_nids_enable_source_mirror_requires_mirror(tmp_path, capsys):
    path = tmp_path / "config.json"
    Config(state_dir=str(tmp_path / "state")).save(path)

    rc = cmd_nids(_enable_source_args(path, "mirror"))
    assert rc == 2
    assert "mirror" in capsys.readouterr().err.lower()
    assert Config.load(path).nids.enabled is False


def test_nids_enable_source_mirror_resolves_standard_eve(tmp_path, capsys):
    path = tmp_path / "config.json"
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.outputs.oculi_url = "https://127.0.0.1:8443"
    cfg.mirror.enabled = True
    cfg.mirror.interface = "eth1"
    cfg.save(path)

    rc = cmd_nids(_enable_source_args(path, "mirror"))
    assert rc == 0
    loaded = Config.load(path)
    assert loaded.nids.enabled is True
    assert loaded.nids.suricata_eve_paths == ["/var/log/suricata/eve.json"]
    assert loaded.nids.include_flows is True
    assert "source mirror" in capsys.readouterr().out


def test_nids_enable_source_explicit_eve_overrides_preset(tmp_path, capsys):
    path = tmp_path / "config.json"
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.outputs.oculi_url = "https://127.0.0.1:8443"
    cfg.vpn.enabled = True
    cfg.save(path)
    custom = str(tmp_path / "custom-eve.json")

    rc = cmd_nids(
        _enable_source_args(path, "vpn", suricata_eve=[custom])
    )
    assert rc == 0
    loaded = Config.load(path)
    assert loaded.nids.suricata_eve_paths == [custom]
    capsys.readouterr()
