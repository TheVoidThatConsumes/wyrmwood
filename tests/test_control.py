from __future__ import annotations

import json
import urllib.error
import urllib.request

import pytest

from wyrm_ids import control
from wyrm.config import Config


def _request(base, method, path, token=None, body=None):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(base + path, data=data, method=method)
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, response.headers, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read()


def _start(tmp_path, monkeypatch, token="t" * 32):
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.control.enabled = True
    cfg.control.bind = "127.0.0.1"
    cfg.control.port = 8787
    cfg.control.token = token
    cfg.vpn.endpoint_name = "sensor.lan"
    cfg.vpn.provider = "strongswan"
    monkeypatch.setattr(
        control,
        "build_configured_profile",
        lambda config, name, kind, **kwargs: (b"artifact-bytes", "sensor.lan"),
    )
    server = control.ControlServer(cfg, port=0)
    base = server.start()
    return server, base, cfg


def test_control_requires_bearer_token(tmp_path, monkeypatch):
    server, base, _ = _start(tmp_path, monkeypatch)
    try:
        status, _, _ = _request(base, "GET", "/version")
        assert status == 401
        status, _, body = _request(base, "GET", "/version", "t" * 32)
        assert status == 200
        assert b"schema_version" in body
    finally:
        server.stop()


def test_profile_issue_list_artifact_rotate_delete(tmp_path, monkeypatch):
    server, base, _ = _start(tmp_path, monkeypatch)
    token = "t" * 32
    try:
        status, _, body = _request(
            base,
            "POST",
            "/vpn/profiles",
            token,
            {"name": "tablet", "kind": "ikev2-psk", "ttl_seconds": 3600},
        )
        assert status == 201
        profile = json.loads(body)["profile"]
        assert profile["endpoint"] == "sensor.lan"
        assert "artifact" not in profile
        profile_id = profile["id"]

        status, _, body = _request(base, "GET", "/vpn/profiles", token)
        assert status == 200
        listed = json.loads(body)["profiles"]
        assert listed[0]["id"] == profile_id
        assert "artifact-bytes" not in body.decode()

        status, headers, body = _request(
            base, "GET", f"/vpn/profiles/{profile_id}/artifact", token
        )
        assert status == 200
        assert body == b"artifact-bytes"
        assert headers["Content-Type"] == "application/x-apple-aspen-config"

        status, _, _ = _request(
            base, "GET", f"/vpn/profiles/{profile_id}/artifact", token
        )
        assert status == 410

        status, _, body = _request(
            base,
            "POST",
            "/vpn/profiles",
            token,
            {"name": "tablet", "kind": "ikev2-psk"},
        )
        assert status == 201
        old_id = json.loads(body)["profile"]["id"]
        status, _, body = _request(
            base, "POST", f"/vpn/profiles/{old_id}/rotate", token, {}
        )
        assert status == 201
        rotated = json.loads(body)
        assert rotated["rotated_from"] == old_id
        assert rotated["profile"]["id"] != old_id

        status, _, _ = _request(base, "DELETE", f"/vpn/profiles/{old_id}", token)
        assert status == 200
        status, _, _ = _request(
            base, "GET", f"/vpn/profiles/{old_id}/artifact", token
        )
        assert status == 410
    finally:
        server.stop()


def test_revoking_old_same_name_profile_keeps_active_identity(tmp_path, monkeypatch):
    server, base, _ = _start(tmp_path, monkeypatch)
    token = "t" * 32
    removed = []
    monkeypatch.setattr(
        control.ike_peers,
        "remove",
        lambda config, name: removed.append(name),
    )
    try:
        ids = []
        for _ in range(2):
            status, _, body = _request(
                base,
                "POST",
                "/vpn/profiles",
                token,
                {"name": "VOIDGATE", "kind": "ikev2-psk"},
            )
            assert status == 201
            ids.append(json.loads(body)["profile"]["id"])
        assert ids[0] != ids[1]
        status, _, _ = _request(
            base, "DELETE", f"/vpn/profiles/{ids[0]}", token
        )
        assert status == 200
        # Another unrevoked profile with the same identity name still owns
        # the underlying IKEv2 peer secret.
        assert removed == []
        status, _, _ = _request(
            base, "DELETE", f"/vpn/profiles/{ids[1]}", token
        )
        assert status == 200
        assert removed == ["VOIDGATE"]
        status, _, _ = _request(
            base, "DELETE", f"/vpn/profiles/{ids[0]}", token
        )
        assert status == 200
        assert removed == ["VOIDGATE"]
    finally:
        server.stop()


def test_deleting_rotated_old_profile_keeps_replacement_identity(
    tmp_path, monkeypatch
):
    server, base, _ = _start(tmp_path, monkeypatch)
    token = "t" * 32
    removed = []
    monkeypatch.setattr(
        control.ike_peers,
        "remove",
        lambda config, name: removed.append(name),
    )
    try:
        status, _, body = _request(
            base,
            "POST",
            "/vpn/profiles",
            token,
            {"name": "VOIDGATE", "kind": "ikev2-psk"},
        )
        assert status == 201
        old_id = json.loads(body)["profile"]["id"]
        status, _, body = _request(
            base,
            "POST",
            f"/vpn/profiles/{old_id}/rotate",
            token,
            {},
        )
        assert status == 201
        new_id = json.loads(body)["profile"]["id"]
        status, _, _ = _request(
            base, "DELETE", f"/vpn/profiles/{old_id}", token
        )
        assert status == 200
        assert removed == []
        status, _, _ = _request(
            base, "DELETE", f"/vpn/profiles/{new_id}", token
        )
        assert status == 200
        assert removed == ["VOIDGATE"]
    finally:
        server.stop()


def test_control_config_requires_token_and_private_bind(tmp_path):
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.control.enabled = True
    cfg.control.token = None
    with pytest.raises(ValueError):
        cfg.validate()
    cfg.control.token = "t" * 32
    cfg.control.bind = "0.0.0.0"
    with pytest.raises(ValueError):
        cfg.validate()
    cfg.control.bind = "127.0.0.1"
    cfg.validate()


def test_control_token_is_redacted_in_config_show():
    from wyrm_ids.cli import _redacted_config

    data = {"control": {"token": "secret-control-token"}}
    assert _redacted_config(data)["control"]["token"] == "***"


def test_vpn_verify_endpoint_returns_metadata_only(tmp_path, monkeypatch):
    server, base, _ = _start(tmp_path, monkeypatch)
    token = "t" * 32
    snapshot = {
        "state": "up",
        "live_state": "up",
        "provider": "strongswan",
        "peer_count": 2,
        "connected_peer_count": 1,
        "sa_count": 1,
        "checked_at": "2026-12-07T18:00:00Z",
        "error": None,
    }
    monkeypatch.setattr(control, "read_vpn_live_state", lambda config: snapshot)
    try:
        status, _, body = _request(base, "POST", "/vpn/verify", token, {})
        assert status == 200
        result = json.loads(body)
        assert result == snapshot
        assert "public_key" not in result
        assert "endpoint" not in result
    finally:
        server.stop()


def test_vpn_verify_endpoint_unsupported_is_501(tmp_path, monkeypatch):
    server, base, _ = _start(tmp_path, monkeypatch)
    monkeypatch.setattr(control, "read_vpn_live_state", lambda config: None)
    try:
        status, _, body = _request(base, "POST", "/vpn/verify", "t" * 32, {})
        assert status == 501
        result = json.loads(body)
        assert result["supported"] is False
        assert "not running" in result["error"]
    finally:
        server.stop()


def test_artifact_delivery_is_loopback_only():
    from wyrm_ids.control import _is_loopback

    assert _is_loopback("127.0.0.1") is True
    assert _is_loopback("::1") is True
    assert _is_loopback("192.168.1.5") is False


def test_repeated_bad_tokens_are_throttled(tmp_path, monkeypatch):
    server, base, _ = _start(tmp_path, monkeypatch)
    try:
        for _ in range(10):
            status, _, _ = _request(base, "GET", "/version", "wrong")
            assert status == 401
        status, _, _ = _request(base, "GET", "/version", "wrong")
        assert status == 429
    finally:
        server.stop()


def test_correct_token_is_never_locked_out(tmp_path, monkeypatch):
    server, base, _ = _start(tmp_path, monkeypatch)
    token = "t" * 32
    try:
        for _ in range(10):
            status, _, _ = _request(base, "GET", "/version", "wrong")
            assert status == 401
        # The shared per-IP failure counter must not block a correct token.
        status, _, body = _request(base, "GET", "/version", token)
        assert status == 200
        assert b"schema_version" in body
    finally:
        server.stop()


def test_action_routes_proxy_to_the_enforcer(tmp_path, monkeypatch):
    server, base, _ = _start(tmp_path, monkeypatch)
    seen = {}

    def fake(request):
        seen.update(request)
        if request["verb"] == "capabilities":
            return {
                "ok": True,
                "capabilities": {
                    "block": {"supported": True},
                    "quarantine": {"supported": False},
                },
            }
        return {
            "ok": True,
            "action": {
                "action_id": "abc", "verb": request["verb"], "target": "192.0.2.9",
                "state": "applied", "steps": [{"step": "nft-block", "ok": True}],
            },
        }

    monkeypatch.setattr("wyrm_ids.control.enforcer.request", fake)
    try:
        status, _, body = _request(base, "GET", "/actions/capabilities", "t" * 32)
        assert status == 200
        payload = json.loads(body)
        assert "block" in payload["capabilities"]
        assert "quarantine" not in payload["capabilities"]
        assert payload["details"]["block"]["supported"] is True
        assert seen["actor"] == "oculi-control"
        assert seen["actor_ip"] == "127.0.0.1"

        status, _, body = _request(
            base, "POST", "/actions/block", "t" * 32,
            {"target": "192.0.2.9", "ttl": 600},
        )
        assert status == 200
        assert json.loads(body)["action_id"] == "abc"
        assert json.loads(body)["state"] == "applied"
        assert seen["verb"] == "block"
        assert seen["params"]["target"] == "192.0.2.9"

        status, _, _ = _request(base, "POST", "/actions/nope", "t" * 32, {})
        assert status == 400
    finally:
        server.stop()


def test_action_route_maps_lockout_and_unavailable(tmp_path, monkeypatch):
    server, base, _ = _start(tmp_path, monkeypatch)
    try:
        monkeypatch.setattr(
            "wyrm_ids.control.enforcer.request",
            lambda request: {"ok": False, "error": "refusing to block a management address"},
        )
        status, _, _ = _request(base, "POST", "/actions/block", "t" * 32, {"target": "192.168.1.1"})
        assert status == 403

        def unavailable(request):
            raise OSError("enforcer socket missing")

        monkeypatch.setattr("wyrm_ids.control.enforcer.request", unavailable)
        status, _, body = _request(base, "GET", "/actions/capabilities", "t" * 32)
        assert status == 503
        assert "enforcer unavailable" in json.loads(body)["error"]
    finally:
        server.stop()


def test_control_serves_tls_when_configured(tmp_path, monkeypatch):
    import ssl
    import subprocess
    import urllib.request

    cert = tmp_path / "control.crt"
    key = tmp_path / "control.key"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ed25519", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-days", "1",
            "-subj", "/CN=127.0.0.1",
            "-addext", "subjectAltName=IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.control.enabled = True
    cfg.control.bind = "127.0.0.1"
    cfg.control.token = "t" * 32
    cfg.control.tls_cert = str(cert)
    cfg.control.tls_key = str(key)
    cfg.validate()
    server = control.ControlServer(cfg, port=0)
    base = server.start()
    try:
        assert base.startswith("https://")
        request = urllib.request.Request(
            base + "/version", headers={"Authorization": "Bearer " + "t" * 32}
        )
        with urllib.request.urlopen(
            request, timeout=5, context=ssl._create_unverified_context()
        ) as response:
            assert response.status == 200
            assert json.loads(response.read())["version"]
    finally:
        server.stop()
