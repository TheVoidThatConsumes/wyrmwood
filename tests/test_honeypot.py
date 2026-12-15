from __future__ import annotations

import json
import socket
import stat
import time

import pytest

from wyrm.config import Config, HoneypotListenerConfig
from wyrm.contracts import honeypot_event
from wyrm_pot.honeypot import HoneypotError, HoneypotServer, RateLimiter, collect_honeypot_health, emit_honeypot_event, run_honeypot


def free_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])
    finally:
        sock.close()


def make_config(tmp_path, *, enabled=True) -> Config:
    cfg = Config(
        state_dir=str(tmp_path / "state"),
        spool_dir=str(tmp_path / "spool"),
    )
    cfg.honeypot.enabled = enabled
    if enabled:
        port = free_port()
        cfg.honeypot.deployment_profile = "host"
        cfg.honeypot.host_deployment_confirmed = True
        cfg.honeypot.allowed_bind_addresses = ["127.0.0.1"]
        cfg.honeypot.allowed_ports = [port]
        cfg.honeypot.listeners = [
            HoneypotListenerConfig(
                name="ssh-test",
                service="ssh",
                bind="127.0.0.1",
                port=port,
                protocol="tcp",
                read_timeout_s=1,
                max_connections=4,
            )
        ]
    return cfg


def test_rate_limiter_per_source_and_summary():
    limiter = RateLimiter(window_seconds=60)
    now = 120.0
    for _ in range(10):
        assert limiter.allow("ssh", "203.0.113.1", 50000, now)
    assert not limiter.allow("ssh", "203.0.113.1", 50000, now)
    assert limiter.flush(180.0) == [
        {
            "listener": "ssh",
            "peer_ip": "203.0.113.1",
            "peer_port": 50000,
            "throttled_count": 1,
            "window_start": 120,
        }
    ]
    assert limiter.flush(181.0) == []


def test_rate_limiter_per_listener_cap():
    limiter = RateLimiter(window_seconds=60)
    now = 240.0
    for index in range(120):
        assert limiter.allow("generic", f"198.51.100.{index % 250}", 50000 + index, now)
    assert not limiter.allow("generic", "192.0.2.1", 50001, now)
    summaries = limiter.flush(300.0)
    assert len(summaries) == 1
    assert summaries[0]["throttled_count"] == 1


def test_server_accepts_and_discards_payload(tmp_path):
    cfg = make_config(tmp_path)
    events: list[dict] = []
    state_path = tmp_path / "state" / "honeypot-state.json"
    server = HoneypotServer(cfg, event_sink=events.append, state_path=state_path)
    port = cfg.honeypot.listeners[0].port
    server.start()
    try:
        client = socket.create_connection(("127.0.0.1", port), timeout=2)
        client.sendall(b"secret payload that must be discarded")
        client.shutdown(socket.SHUT_WR)
        client.close()
        deadline = time.time() + 3
        while time.time() < deadline and len(events) < 2:
            time.sleep(0.05)
    finally:
        server.stop()

    assert [event["data"]["honeypot"]["outcome"] for event in events[:2]] == [
        "connected",
        "closed",
    ]
    assert events[1]["data"]["honeypot"]["bytes_in"] == len(
        b"secret payload that must be discarded"
    )
    dumped = json.dumps(events)
    assert "secret payload" not in dumped
    assert "password" not in dumped.lower()
    assert stat.S_IMODE(state_path.stat().st_mode) == 0o600
    assert json.loads(state_path.read_text(encoding="utf-8"))["status"] == "stopped"


def test_disabled_honeypot_makes_no_socket(tmp_path, monkeypatch, capsys):
    cfg = make_config(tmp_path, enabled=False)

    def forbidden(*args, **kwargs):
        raise AssertionError("disabled honeypot must not bind sockets")

    monkeypatch.setattr(socket, "socket", forbidden)
    assert run_honeypot(cfg) == 0
    assert "disabled" in capsys.readouterr().out
    assert not (tmp_path / "state" / "honeypot-state.json").exists()


def test_honeypot_outbox_delivery(tmp_path):
    cfg = make_config(tmp_path)
    cfg.outputs.ocelli_url = "https://127.0.0.1:8443"
    cfg.outputs.ocelli_host = "sensor-1"
    event = honeypot_event(
        host="sensor-1",
        timestamp="2026-12-02T20:00:00Z",
        listener="ssh-test",
        service="ssh",
        port=2222,
        protocol="tcp",
        outcome="connected",
        peer_ip="203.0.113.10",
        peer_port=50000,
        connection_id="connection-1",
    )
    from wyrm.events import register_publisher
    from wyrm_ids.outbox import publish_events

    register_publisher(publish_events)
    try:
        assert emit_honeypot_event(cfg, event) == 1
    finally:
        register_publisher(None)

    import sqlite3

    conn = sqlite3.connect(str(tmp_path / "state" / "outbox.db"))
    try:
        payload = json.loads(conn.execute("SELECT payload FROM outbox").fetchone()[0])
    finally:
        conn.close()
    assert payload["source"] == "wyrm-honeypot"
    assert payload["data"]["honeypot"]["listener"] == "ssh-test"
    assert "private" not in json.dumps(payload).lower()


def test_collect_honeypot_health(tmp_path):
    cfg = make_config(tmp_path)
    cfg.state_dir = str(tmp_path / "state")
    assert collect_honeypot_health(Config()) is None

    state_path = tmp_path / "state" / "honeypot-state.json"
    state_path.parent.mkdir()
    state_path.write_text(
        json.dumps(
            {
                "status": "listening",
                "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "listeners": [{"name": "ssh-test", "status": "listening"}],
                "connections": 3,
                "events": 4,
                "throttled": 1,
            }
        ),
        encoding="utf-8",
    )
    health = collect_honeypot_health(cfg)
    assert health is not None
    assert health["state"] == "listening"
    assert health["connections"] == 3
    assert health["events"] == 4
    assert health["throttled"] == 1


def _configured_honeypot(tmp_path, *, profile="host", confirmed=False):
    cfg = Config(
        state_dir=str(tmp_path / "state"),
        spool_dir=str(tmp_path / "spool"),
    )
    port = free_port()
    cfg.honeypot.deployment_profile = profile
    cfg.honeypot.host_deployment_confirmed = confirmed
    cfg.honeypot.allowed_bind_addresses = ["127.0.0.1"]
    cfg.honeypot.allowed_ports = [port]
    cfg.honeypot.listeners = [
        HoneypotListenerConfig(
            name="ssh",
            service="ssh",
            bind="127.0.0.1",
            port=port,
            protocol="tcp",
        )
    ]
    return cfg


def test_honeypot_enable_requires_flag_and_typed_confirmation(tmp_path, monkeypatch, capsys):
    from wyrm_ids.cli import main

    cfg = _configured_honeypot(tmp_path)
    path = tmp_path / "config.json"
    cfg.save(path)

    assert main(["--config", str(path), "honeypot", "enable"]) == 2
    assert "confirm-host" in capsys.readouterr().err
    assert Config.load(path).honeypot.enabled is False

    monkeypatch.setattr("builtins.input", lambda prompt: "no")
    assert (
        main(["--config", str(path), "honeypot", "enable", "--confirm-host"]) == 1
    )
    assert Config.load(path).honeypot.enabled is False

    monkeypatch.setattr("builtins.input", lambda prompt: "enable honeypot")
    assert (
        main(
            [
                "--config",
                str(path),
                "honeypot",
                "enable",
                "--confirm-host",
                "--no-start",
            ]
        )
        == 0
    )
    loaded = Config.load(path)
    assert loaded.honeypot.enabled is True
    assert loaded.honeypot.host_deployment_confirmed is True
    assert loaded.honeypot.deployment_profile == "host"


def test_honeypot_enable_yes_fills_loopback_defaults(tmp_path):
    from wyrm_ids.cli import main

    path = tmp_path / "config.json"
    Config().save(path)
    assert (
        main(
            [
                "--config",
                str(path),
                "honeypot",
                "enable",
                "--confirm-host",
                "--yes",
                "--no-start",
            ]
        )
        == 0
    )
    loaded = Config.load(path)
    assert loaded.honeypot.enabled is True
    assert loaded.honeypot.host_deployment_confirmed is True
    assert {listener.port for listener in loaded.honeypot.listeners} == {2222, 2323}
    assert loaded.honeypot.allowed_bind_addresses == ["127.0.0.1"]
    assert loaded.honeypot.allowed_ports == [2222, 2323]


def test_honeypot_disable_rolls_back_confirmation(tmp_path):
    from wyrm_ids.cli import main

    cfg = _configured_honeypot(tmp_path, confirmed=True)
    cfg.honeypot.enabled = True
    path = tmp_path / "config.json"
    cfg.save(path)

    assert main(["--config", str(path), "honeypot", "disable", "--no-stop"]) == 0
    loaded = Config.load(path)
    assert loaded.honeypot.enabled is False
    assert loaded.honeypot.host_deployment_confirmed is False


def test_honeypot_server_refuses_unconfirmed_host_start(tmp_path):
    cfg = _configured_honeypot(tmp_path, profile="host", confirmed=False)
    cfg.honeypot.enabled = True
    server = HoneypotServer(
        cfg,
        event_sink=lambda event: None,
        state_path=tmp_path / "state" / "honeypot-state.json",
    )
    with pytest.raises(HoneypotError, match="not confirmed"):
        server.start()


def test_honeypot_has_no_firewall_nat_or_redirect_commands():
    from pathlib import Path

    source = (
        Path(__file__).resolve().parents[1] / "packages" / "wyrm-pot" / "src" / "wyrm_pot" / "honeypot.py"
    ).read_text(encoding="utf-8").lower()
    for token in (
        "iptables",
        "nft",
        "sysctl",
        "ip route",
        "dnat",
        "masquerade",
        "redirect",
    ):
        assert token not in source


def test_honeypot_server_refuses_disabled_start(tmp_path):
    cfg = make_config(tmp_path, enabled=False)
    server = HoneypotServer(
        cfg,
        event_sink=lambda event: None,
        state_path=tmp_path / "state" / "honeypot-state.json",
    )
    with pytest.raises(HoneypotError, match="disabled"):
        server.start()


def test_netns_profile_refuses_on_host_netns(tmp_path, monkeypatch):
    """Audit W-3: netns profile must not silently bind on the host."""
    import wyrm_pot.honeypot as honeypot_module

    cfg = make_config(tmp_path)
    cfg.honeypot.deployment_profile = "netns"
    cfg.honeypot.host_deployment_confirmed = False
    monkeypatch.setattr(honeypot_module, "in_host_netns", lambda: True)
    server = HoneypotServer(
        cfg,
        event_sink=lambda event: None,
        state_path=tmp_path / "state" / "honeypot-state.json",
    )
    with pytest.raises(HoneypotError, match="network namespace"):
        server.start()


def test_netns_profile_binds_when_already_inside_netns(tmp_path, monkeypatch):
    import wyrm_pot.honeypot as honeypot_module

    cfg = make_config(tmp_path)
    cfg.honeypot.deployment_profile = "netns"
    cfg.honeypot.host_deployment_confirmed = False
    monkeypatch.setattr(honeypot_module, "in_host_netns", lambda: False)
    server = HoneypotServer(
        cfg,
        event_sink=lambda event: None,
        state_path=tmp_path / "state" / "honeypot-state.json",
    )
    server.start()
    try:
        client = socket.create_connection(
            ("127.0.0.1", cfg.honeypot.listeners[0].port), timeout=2
        )
        client.close()
    finally:
        server.stop()


def test_per_source_connection_cap(tmp_path):
    from wyrm.config import Config
    from wyrm_pot.honeypot import HoneypotServer, MAX_ACTIVE_PER_SOURCE

    hp = HoneypotServer(Config(state_dir=str(tmp_path / "state")))
    assert all(
        hp._acquire_source("192.0.2.10") for _ in range(MAX_ACTIVE_PER_SOURCE)
    )
    assert hp._acquire_source("192.0.2.10") is False
    for _ in range(MAX_ACTIVE_PER_SOURCE):
        hp._release_source("192.0.2.10")
    assert hp._acquire_source("192.0.2.10") is True
    hp._release_source("192.0.2.10")
