from __future__ import annotations

import json
import stat
import struct
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from wyrm.config import Config
from wyrm.contracts import canary_event
from wyrm_canary import canary


def _config(tmp_path, **overrides) -> Config:
    cfg = Config(
        state_dir=str(tmp_path / "state"),
        spool_dir=str(tmp_path / "spool"),
        alert_file=str(tmp_path / "alerts.jsonl"),
    )
    cfg.outputs.oculi_host = "sensor"
    cfg.canary.enabled = True
    for key, value in overrides.items():
        setattr(cfg.canary, key, value)
    return cfg


def _dns_query(name: str, qtype: int = 1) -> bytes:
    question = b"".join(
        bytes([len(label)]) + label.encode() for label in name.split(".")
    ) + b"\x00"
    return (
        struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
        + question
        + struct.pack(">HH", qtype, 1)
    )


def test_token_store_lifecycle_and_limit(tmp_path):
    cfg = _config(tmp_path, max_tokens=2)
    store = canary.TokenStore(cfg)
    first = store.create("url", "plant in wiki")
    second = store.create("dns")
    assert [row["id"] for row in store.list()] == sorted([first.id, second.id])
    assert store.get(first.id).note == "plant in wiki"
    with pytest.raises(canary.CanaryError, match="limit"):
        store.create("file")
    assert store.remove(first.id) is True
    assert store.remove(first.id) is False
    assert store.get(first.id) is None
    raw = (Path(cfg.state_dir) / canary.TOKEN_FILE).read_text()
    assert first.id not in raw


def test_artifacts_use_the_configured_listener(tmp_path):
    cfg = _config(tmp_path, http_port=2345, zone="bait.lan")
    store = canary.TokenStore(cfg)
    url = store.create("url")
    dns = store.create("dns")
    assert canary.artifact(url, cfg) == f"http://127.0.0.1:2345/c/{url.id}"
    assert canary.artifact(dns, cfg) == f"{dns.id}.bait.lan"


def test_wildcard_bind_cannot_make_a_dialable_url(tmp_path):
    cfg = _config(tmp_path, bind="0.0.0.0", allow_lan=True)
    token = canary.TokenStore(cfg).create("url")
    with pytest.raises(canary.CanaryError, match="wildcard"):
        canary.artifact(token, cfg)


def test_bait_file_is_private_and_contains_the_url(tmp_path):
    cfg = _config(tmp_path)
    token = canary.TokenStore(cfg).create("file")
    output = tmp_path / "bait.txt"
    canary.write_bait_file(token, cfg, output)
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    text = output.read_text()
    assert f"/c/{token.id}" in text
    assert "AWS_ACCESS_KEY_ID" in text


def test_record_hit_is_metadata_only_and_rate_limited(tmp_path, monkeypatch):
    cfg = _config(tmp_path, rate_limit_per_minute=1)
    store = canary.TokenStore(cfg)
    token = store.create("url")
    published = []
    monkeypatch.setattr(canary, "publish", lambda events, config: published.extend(events) or len(events))
    limiter = canary.HitLimiter(cfg.canary.rate_limit_per_minute)
    event = canary.record_hit(
        cfg, store, token.id,
        peer_ip="192.0.2.10", peer_port=5555, protocol="tcp", port=8099,
        http_method="GET", http_path=f"/c/{token.id}?token=SHOULD-NOT-STORE",
        limiter=limiter,
    )
    assert event["source"] == "wyrm-canary"
    assert event["data"]["canary"]["http_path"] == f"/c/{token.id}"
    assert "SHOULD-NOT-STORE" not in json.dumps(event)
    assert published == [event]
    assert canary.record_hit(
        cfg, store, token.id, peer_ip="192.0.2.10", peer_port=5556,
        protocol="tcp", limiter=limiter,
    ) is None
    log = Path(cfg.state_dir) / canary.ALERT_FILE
    assert stat.S_IMODE(log.stat().st_mode) == 0o640
    assert json.loads(log.read_text().splitlines()[0])["id"] == event["id"]


def test_unknown_token_is_ignored(tmp_path, monkeypatch):
    cfg = _config(tmp_path)
    monkeypatch.setattr(canary, "publish", lambda events, config: 0)
    assert canary.record_hit(
        cfg, canary.TokenStore(cfg), "deadbeef",
        peer_ip="192.0.2.10", peer_port=1, protocol="tcp",
    ) is None


def test_http_listener_trips_and_serves_a_fixed_404(tmp_path, monkeypatch):
    cfg = _config(tmp_path)
    store = canary.TokenStore(cfg)
    token = store.create("url")
    seen = []
    monkeypatch.setattr(canary, "publish", lambda events, config: seen.extend(events) or len(events))
    server = canary.make_http_server(cfg, store, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/c/{token.id}", timeout=5)
        assert exc.value.code == 404
        assert seen and seen[0]["data"]["canary"]["canary_id"] == token.id
        with pytest.raises(urllib.error.HTTPError):
            urllib.request.urlopen(f"http://127.0.0.1:{port}/not-a-token", timeout=5)
        assert len(seen) == 1
    finally:
        server.shutdown()
        server.server_close()


def test_dns_query_trips_only_for_a_known_token_in_zone(tmp_path, monkeypatch):
    cfg = _config(tmp_path, zone="bait.lan")
    store = canary.TokenStore(cfg)
    token = store.create("dns")
    seen = []
    monkeypatch.setattr(canary, "publish", lambda events, config: seen.extend(events) or len(events))
    response = canary.handle_dns_query(
        cfg, store, _dns_query(f"{token.id}.bait.lan"), ("192.0.2.20", 4444)
    )
    assert struct.unpack_from(">H", response, 2)[0] & 0x0F == 3  # NXDOMAIN
    assert seen and seen[0]["data"]["canary"]["protocol"] == "udp"
    seen.clear()
    canary.handle_dns_query(cfg, store, _dns_query("unknown.bait.lan"), ("192.0.2.20", 4444))
    assert seen == []
    canary.handle_dns_query(cfg, store, _dns_query(f"{token.id}.other.lan"), ("192.0.2.20", 4444))
    assert seen == []


def test_malformed_dns_gets_no_response(tmp_path):
    cfg = _config(tmp_path)
    store = canary.TokenStore(cfg)
    assert canary.handle_dns_query(cfg, store, b"\x00" * 5, ("192.0.2.20", 1)) == b""


def test_canary_event_rejects_payload_fields():
    event = canary_event(
        host="h", timestamp="2026-12-16T00:00:00Z", canary_id="abc",
        kind="url", protocol="tcp", peer_ip="192.0.2.1", peer_port=1,
        http_path="/x",
    )
    event["data"]["canary"]["password"] = "x"
    with pytest.raises(ValueError, match="forbidden"):
        from wyrm.contracts import validate_canary_event

        validate_canary_event(event)


def test_cli_registers_short_verbs():
    from wyrm.cli import build_parser

    parser = build_parser()
    args = parser.parse_args(["canary", "url"])
    assert args.canary_action == "url"
    args = parser.parse_args(["canary", "run"])
    assert args.canary_action == "run"


def test_canary_run_is_explicit_and_needs_no_enabled_flag(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from wyrm_canary.cli import cmd_canary

    cfg = _config(tmp_path)
    cfg.canary.enabled = False
    path = tmp_path / "config.json"
    cfg.save(path)
    called = []

    def fake_serve(config):
        called.append(config)
        raise KeyboardInterrupt

    monkeypatch.setattr("wyrm_canary.cli.serve", fake_serve)
    rc = cmd_canary(SimpleNamespace(config=str(path), canary_action="run"))
    assert rc == 0
    assert called


def test_canary_config_rejects_strings_wildcards_and_bad_zones(tmp_path):
    import pytest

    cfg = _config(tmp_path)
    cfg.canary.allow_lan = "false"  # type: ignore[assignment]
    with pytest.raises(ValueError, match="allow_lan must be boolean"):
        cfg.validate()
    cfg = _config(tmp_path, bind="0.0.0.0", allow_lan=True)
    with pytest.raises(ValueError, match="concrete unicast"):
        cfg.validate()
    cfg = _config(tmp_path, bind="::1")
    with pytest.raises(ValueError, match="must be IPv4"):
        cfg.validate()
    cfg = _config(tmp_path, zone="not a zone")
    with pytest.raises(ValueError, match="zone must be a DNS name"):
        cfg.validate()
    cfg = _config(tmp_path, bind="192.0.2.10", allow_lan=True)
    cfg.validate()


def test_hit_limiter_is_bounded():
    limiter = canary.HitLimiter(5, max_keys=3)
    for index in range(10):
        limiter.allow("token", f"192.0.2.{index}", now=1000 + index)
    assert len(limiter._hits) <= 3


def test_hit_limiter_global_per_token_cap():
    limiter = canary.HitLimiter(2)
    assert limiter.allow("tok", "192.0.2.1", now=1000.0) is True
    assert limiter.allow("tok", "192.0.2.2", now=1000.0) is True
    # A third distinct source hits the global per-token cap even though its own
    # per-(token, peer) bucket is empty (spoofed UDP sources must not bypass).
    assert limiter.allow("tok", "192.0.2.3", now=1000.0) is False
    assert limiter.allow("other", "192.0.2.1", now=1000.0) is True
