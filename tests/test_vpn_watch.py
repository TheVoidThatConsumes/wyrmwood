from __future__ import annotations

import json
import sqlite3
import stat
import subprocess
import time

import pytest

import wyrm_vpn.vpn as vpn_mod
import wyrm_vpn.vpn_watch as watch_mod
from wyrm.cli import main
from wyrm.config import Config
from wyrm_vpn.vpn import VPN_CONNECTED_WITHIN_SECONDS, WireGuardProvider, read_wg_peers
from wyrm_vpn.vpn_watch import AUTH_FAILURE_LIMITATION, HandshakeWatcher, run_strongswan_watch, run_watch


def make_config(tmp_path) -> Config:
    cfg = Config(
        state_dir=str(tmp_path / "state"),
        spool_dir=str(tmp_path / "spool"),
        alert_file=str(tmp_path / "alerts.jsonl"),
    )
    cfg.vpn.enabled = True
    cfg.vpn.interface = "wg0"
    cfg.vpn.address = "10.8.0.1/24"
    cfg.vpn.peer_dir = str(tmp_path / "peers")
    cfg.vpn.private_key_file = str(tmp_path / "server.key")
    return cfg


def make_peer(cfg: Config):
    return WireGuardProvider(cfg).add_peer("laptop")[0]


def peer_dump(public_key: str, handshake: int, allowed: str = "10.8.0.2/32") -> dict:
    return {
        public_key: {
            "endpoint": "203.0.113.9:5555",
            "allowed_ips": [allowed],
            "latest_handshake": handshake,
        }
    }


def event_types(events: list[dict]) -> list[str]:
    return [event["data"]["vpn"]["event"] for event in events]


def test_watcher_does_nothing_when_disabled(tmp_path, monkeypatch):
    cfg = make_config(tmp_path)
    cfg.vpn.enabled = False

    def forbidden(*args, **kwargs):
        raise AssertionError("disabled watcher must not poll wg")

    monkeypatch.setattr(watch_mod, "read_wg_peers", forbidden)
    result = run_watch(cfg, once=True)
    assert result["status"] == "disabled"
    assert not (tmp_path / "state" / "vpn-watch.json").exists()

    watcher = HandshakeWatcher(cfg, state_path=tmp_path / "state" / "watch.json")
    assert watcher.poll() == []


def test_handshake_transitions_and_dedupe(tmp_path):
    cfg = make_config(tmp_path)
    peer = make_peer(cfg)
    watcher = HandshakeWatcher(cfg, state_path=tmp_path / "state" / "watch.json")
    dump = peer_dump(peer.public_key, 1000)

    first = watcher.poll(dump=dump, now=1000)
    assert event_types(first) == ["auth_success", "peer_connected"]
    auth = first[0]
    assert auth["data"]["vpn"]["auth_scope"] == "wireguard_handshake"
    assert auth["data"]["vpn"]["reason"] == "WireGuard handshake completed"
    assert auth["entities"]["user"] is None
    assert first[1]["data"]["vpn"]["reason"] == "recent WireGuard handshake"

    repeat = watcher.poll(dump=dump, now=1000)
    assert [event["id"] for event in repeat] == [event["id"] for event in first]
    watcher.commit()

    assert watcher.poll(dump=dump, now=1010) == []

    new_handshake = watcher.poll(dump=peer_dump(peer.public_key, 1100), now=1100)
    assert event_types(new_handshake) == ["auth_success"]
    watcher.commit()
    assert watcher.poll(dump=peer_dump(peer.public_key, 1100), now=1110) == []

    state_path = tmp_path / "state" / "watch.json"
    assert stat.S_IMODE(state_path.stat().st_mode) == 0o600
    assert str(peer.public_key) in state_path.read_text(encoding="utf-8")


def test_disconnect_on_expiry_is_stable_and_deduped(tmp_path):
    cfg = make_config(tmp_path)
    peer = make_peer(cfg)
    watcher = HandshakeWatcher(cfg, state_path=tmp_path / "state" / "watch.json")
    dump = peer_dump(peer.public_key, 2000)

    watcher.poll(dump=dump, now=2000)
    watcher.commit()

    expiry_now = 2000 + VPN_CONNECTED_WITHIN_SECONDS + 1
    first = watcher.poll(dump=dump, now=expiry_now)
    assert event_types(first) == ["peer_disconnected"]
    assert first[0]["timestamp"] == "1970-01-01T00:36:20Z"

    repeat = watcher.poll(dump=dump, now=expiry_now)
    assert [event["id"] for event in repeat] == [event["id"] for event in first]
    watcher.commit()

    assert watcher.poll(dump=dump, now=expiry_now + 10) == []


def test_peer_removal_emits_disconnected_once(tmp_path):
    cfg = make_config(tmp_path)
    peer = make_peer(cfg)
    watcher = HandshakeWatcher(cfg, state_path=tmp_path / "state" / "watch.json")
    dump = peer_dump(peer.public_key, 3000)

    watcher.poll(dump=dump, now=3000)
    watcher.commit()

    events = watcher.poll(dump={}, now=3010)
    assert event_types(events) == ["peer_disconnected"]
    assert events[0]["data"]["vpn"]["reason"] == "peer absent from wg"
    watcher.commit()

    assert watcher.poll(dump={}, now=3020) == []


def test_no_auth_failure_is_fabricated(tmp_path):
    cfg = make_config(tmp_path)
    peer = make_peer(cfg)
    watcher = HandshakeWatcher(cfg, state_path=tmp_path / "state" / "watch.json")

    events = []
    events += watcher.poll(dump=peer_dump(peer.public_key, 4000), now=4000)
    watcher.commit()
    events += watcher.poll(
        dump=peer_dump(peer.public_key, 4000),
        now=4000 + VPN_CONNECTED_WITHIN_SECONDS + 1,
    )
    watcher.commit()
    assert event_types(events) == ["auth_success", "peer_connected", "peer_disconnected"]
    assert all(event["data"]["vpn"]["event"] != "auth_failure" for event in events)
    assert "auth_failure" in AUTH_FAILURE_LIMITATION


def test_read_wg_peers_discards_private_key(monkeypatch, tmp_path):
    cfg = make_config(tmp_path)
    peer = make_peer(cfg)
    private_marker = "PRIVATE-SERVER-KEY-MUST-NOT-ESCAPE"
    dump = (
        f"{private_marker}\tserver-public\t51820\toff\n"
        f"{peer.public_key}\t(none)\t203.0.113.9:5555\t{peer.allowed_ips[0]}\t5000\t0\t0\toff\n"
    )

    monkeypatch.setattr(vpn_mod.shutil, "which", lambda name: "/usr/bin/wg")
    monkeypatch.setattr(
        vpn_mod,
        "_run",
        lambda cmd, input_text=None: subprocess.CompletedProcess(cmd, 0, dump, ""),
    )
    peers = read_wg_peers("wg0")
    assert private_marker not in json.dumps(peers)
    assert peer.public_key in peers


def test_watch_once_queues_contract_events_in_outbox(tmp_path, monkeypatch):
    cfg = make_config(tmp_path)
    cfg.outputs.oculi_url = "https://127.0.0.1:8443"
    cfg.outputs.oculi_host = "sensor-1"
    peer = make_peer(cfg)
    dump = peer_dump(peer.public_key, int(time.time()))
    monkeypatch.setattr(watch_mod, "read_wg_peers", lambda interface: dump)

    result = run_watch(cfg, once=True)
    assert result["status"] == "ok"
    assert result["events"] == 2
    assert result["queued"] == 2

    conn = sqlite3.connect(str(tmp_path / "state" / "outbox.db"))
    try:
        payloads = [json.loads(row[0]) for row in conn.execute("SELECT payload FROM outbox")]
    finally:
        conn.close()

    assert len(payloads) == 2
    by_type = {payload["data"]["vpn"]["event"]: payload for payload in payloads}
    assert set(by_type) == {"auth_success", "peer_connected"}
    for payload in payloads:
        assert payload["source"] == "wyrm-vpn"
        assert payload["event_type"] == "alert"
        assert payload["data"]["alert"]["category"] == "vpn"
        assert isinstance(payload["data"]["alert"]["severity"], int)
        assert payload["data"]["vpn"]["peer"] == "laptop"
        assert payload["entities"]["user"] is None
        assert "private" not in json.dumps(payload).lower()

    state_text = (tmp_path / "state" / "vpn-watch.json").read_text(encoding="utf-8")
    assert peer.public_key in state_text
    assert "private" not in state_text.lower()


def test_cli_watch_disabled(tmp_path, capsys):
    cfg = make_config(tmp_path)
    cfg.vpn.enabled = False
    path = cfg.save(tmp_path / "config.json")

    assert main(["--config", str(path), "vpn", "watch", "--once", "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "disabled"
    assert "auth_failure" in result


def test_watch_stops_when_disabled_mid_run(tmp_path, monkeypatch):
    cfg = make_config(tmp_path)
    path = cfg.save(tmp_path / "config.json")
    monkeypatch.setattr(watch_mod, "read_wg_peers", lambda interface: {})
    sleeps = []

    def fake_sleep(seconds):
        sleeps.append(seconds)
        cfg.vpn.enabled = False
        cfg.save(path)

    monkeypatch.setattr(watch_mod.time, "sleep", fake_sleep)

    result = run_watch(cfg, interval=1, config_path=str(path))
    assert result["status"] == "stopped"
    assert sleeps == [1]


def test_strongswan_watch_once_tails_charon_log(tmp_path, monkeypatch):
    cfg = make_config(tmp_path)
    cfg.vpn.provider = "strongswan"
    cfg.outputs.oculi_host = "sensor-1"
    log = tmp_path / "charon.log"
    cfg.vpn.strongswan.log_file = str(log)
    log.write_text(
        "2026-12-02 22:00:01 [IKE] IKE_SA wyrm[1] established between "
        "10.0.0.1[10.0.0.1]...192.0.2.10[192.0.2.10]\n",
        encoding="utf-8",
    )
    captured = []
    monkeypatch.setattr(
        watch_mod,
        "_enqueue",
        lambda config, events: captured.extend(events) or len(events),
    )

    result = run_strongswan_watch(cfg, once=True)
    assert result["status"] == "ok"
    assert result["events"] == 1
    assert result["queued"] == 1
    assert captured[0]["data"]["vpn"]["provider"] == "strongswan"
    assert captured[0]["data"]["vpn"]["event"] == "auth_success"
    assert captured[0]["data"]["vpn"]["remote_gateway"] == "-"


def test_strongswan_watch_missing_log_is_best_effort(tmp_path):
    cfg = make_config(tmp_path)
    cfg.vpn.provider = "strongswan"
    cfg.vpn.strongswan.log_file = str(tmp_path / "does-not-exist.log")

    result = run_strongswan_watch(cfg, once=True)
    assert result["status"] == "ok"
    assert result["events"] == 0
    assert result["queued"] == 0


def test_vpn_watch_reconciles_enabled_uplink(tmp_path, monkeypatch):
    from wyrm_vpn import engine as engine_mod

    cfg = make_config(tmp_path)
    cfg.uplink.enabled = True
    path = cfg.save(tmp_path / "config.json")
    monkeypatch.setattr(watch_mod, "read_wg_peers", lambda interface: {})
    calls = []

    class FakeEngine:
        def __init__(self, config):
            self.config = config

        def reconcile(self):
            calls.append(self.config.uplink.enabled)
            return {"status": "ok"}

    monkeypatch.setattr(engine_mod, "UplinkEngine", FakeEngine)
    sleeps = []

    def fake_sleep(seconds):
        sleeps.append(seconds)
        cfg.vpn.enabled = False
        cfg.save(path)

    monkeypatch.setattr(watch_mod.time, "sleep", fake_sleep)
    result = run_watch(cfg, interval=1, config_path=str(path))
    assert result["status"] == "stopped"
    assert sleeps == [1]
    assert calls == [True]


def test_vpn_watch_reconcile_error_does_not_stop_watcher(tmp_path, monkeypatch):
    from wyrm_vpn import engine as engine_mod

    cfg = make_config(tmp_path)
    cfg.uplink.enabled = True
    path = cfg.save(tmp_path / "config.json")
    monkeypatch.setattr(watch_mod, "read_wg_peers", lambda interface: {})
    calls = []

    class FailingEngine:
        def __init__(self, config):
            pass

        def reconcile(self):
            calls.append("called")
            raise RuntimeError("uplink engine exploded")

    monkeypatch.setattr(engine_mod, "UplinkEngine", FailingEngine)
    sleeps = []

    def fake_sleep(seconds):
        sleeps.append(seconds)
        cfg.vpn.enabled = False
        cfg.save(path)

    monkeypatch.setattr(watch_mod.time, "sleep", fake_sleep)
    result = run_watch(cfg, interval=1, config_path=str(path))
    assert result["status"] == "stopped"
    assert sleeps == [1]
    assert calls == ["called"]


def test_vpn_watch_once_does_not_reconcile_uplink(tmp_path, monkeypatch):
    from wyrm_vpn import engine as engine_mod

    cfg = make_config(tmp_path)
    cfg.uplink.enabled = True
    monkeypatch.setattr(watch_mod, "read_wg_peers", lambda interface: {})

    class ForbiddenEngine:
        def __init__(self, config):
            pass

        def reconcile(self):
            raise AssertionError("--once watcher must be side-effect free")

    monkeypatch.setattr(engine_mod, "UplinkEngine", ForbiddenEngine)
    result = run_watch(cfg, once=True)
    assert result["status"] == "ok"
