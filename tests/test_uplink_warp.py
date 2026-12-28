from __future__ import annotations

import base64
import json
import stat
from pathlib import Path

import pytest

from wyrm.config import Config
from wyrm_uplink import warp
from wyrm_uplink.uplink import UplinkError, UplinkStore

PRIVATE = base64.b64encode(b"a" * 32).decode()
PUBLIC = base64.b64encode(b"b" * 32).decode()


def _store(tmp_path) -> UplinkStore:
    cfg = Config(
        state_dir=str(tmp_path / "state"),
        spool_dir=str(tmp_path / "spool"),
        alert_file=str(tmp_path / "alerts.jsonl"),
    )
    return UplinkStore(cfg)


def _response():
    return {
        "id": "device-id-123",
        "token": "secret-token-xyz",
        "warp_enabled": False,
        "config": {
            "interface": {"addresses": {"v4": "172.16.0.2", "v6": "2606:4700:110:8a36::2"}},
            "peers": [{"public_key": warp.WARP_PEER_KEY}],
        },
    }


def test_provision_warp_registers_and_imports_profile(tmp_path, monkeypatch):
    store = _store(tmp_path)
    monkeypatch.setattr(warp, "_keypair", lambda wg: (PRIVATE, PUBLIC))
    calls = []

    def opener(method, url, data, headers):
        payload = json.loads(data.decode()) if data else None
        calls.append((method, url, payload, dict(headers)))
        if method == "POST":
            assert payload["key"] == PUBLIC
            assert payload["tunnel_type"] == "wireguard"
            assert payload["key_type"] == "curve25519"
            assert payload["os_version"] == "16.0.0"
            return 200, json.dumps(_response()).encode()
        assert method == "PATCH" and url.endswith("/reg/device-id-123")
        assert payload == {"warp_enabled": True}
        assert headers.get("Authorization") == "Bearer secret-token-xyz"
        enabled = _response()
        enabled["warp_enabled"] = True
        return 200, json.dumps(enabled).encode()

    endpoint = warp.provision_warp(store, opener=opener, wg_path="/usr/bin/wg")
    assert endpoint["name"] == "warp"
    assert endpoint["provider"] == "cloudflare-warp"
    assert endpoint["endpoint"] == "engage.cloudflareclient.com:2408"
    assert endpoint["allowed_ips"] == ["0.0.0.0/0", "::/0"]
    assert endpoint["addresses"] == ["172.16.0.2/32", "2606:4700:110:8a36::2/128"]
    assert calls[0][0] == "POST" and calls[0][1].endswith("/reg")
    assert calls[1][0] == "PATCH" and calls[1][2] == {"warp_enabled": True}
    assert "secret-token-xyz" not in repr(calls[0][3])
    account = store.base / "warp.json"
    assert account.exists() and stat.S_IMODE(account.stat().st_mode) == 0o600
    saved = json.loads(account.read_text())
    assert saved["token"] == "secret-token-xyz"
    assert PRIVATE not in account.read_text()


def test_provision_warp_reuses_existing_profile(tmp_path, monkeypatch):
    store = _store(tmp_path)
    monkeypatch.setattr(warp, "_keypair", lambda wg: (PRIVATE, PUBLIC))
    def opener(method, url, data, headers):
        obj = _response()
        if method == "PATCH":
            obj["warp_enabled"] = True
        return 200, json.dumps(obj).encode()

    first = warp.provision_warp(
        store,
        opener=opener,
        wg_path="/usr/bin/wg",
    )

    def forbidden(*args):
        raise AssertionError("must not hit API when profile exists")

    again = warp.provision_warp(store, opener=forbidden, wg_path="/usr/bin/wg")
    assert again["name"] == first["name"]
    assert again["sha256"] if "sha256" in again else True


def test_provision_warp_api_error_no_partial_state_and_redacts(tmp_path, monkeypatch):
    store = _store(tmp_path)
    monkeypatch.setattr(warp, "_keypair", lambda wg: (PRIVATE, PUBLIC))
    with pytest.raises(UplinkError, match="WARP registration failed"):
        warp.provision_warp(
            store,
            opener=lambda *a: (403, b'{"error":"denied"}'),
            wg_path="/usr/bin/wg",
        )
    assert store.list() == []
    assert not (store.base / "warp.json").exists()
    assert "secret-token" not in str(store.list())


def test_provision_warp_incomplete_payload_fails(tmp_path, monkeypatch):
    store = _store(tmp_path)
    monkeypatch.setattr(warp, "_keypair", lambda wg: (PRIVATE, PUBLIC))
    with pytest.raises(UplinkError, match="incomplete"):
        warp.provision_warp(
            store,
            opener=lambda *a: (200, b'{"id":"x"}'),
            wg_path="/usr/bin/wg",
        )
    assert store.list() == []


def test_provision_warp_patch_enable_failure_no_partial_state(tmp_path, monkeypatch):
    store = _store(tmp_path)
    monkeypatch.setattr(warp, "_keypair", lambda wg: (PRIVATE, PUBLIC))
    monkeypatch.setattr(warp.time, "sleep", lambda seconds: None)

    def opener(method, url, data, headers):
        if method == "POST":
            return 200, json.dumps(_response()).encode()
        return 500, b"{\"error\":\"boom\"}"

    with pytest.raises(UplinkError, match="WARP registration failed"):
        warp.provision_warp(store, opener=opener, wg_path="/usr/bin/wg")
    assert store.list() == []
    assert not (store.base / "warp.json").exists()


def test_provision_warp_retries_rate_limit_then_succeeds(tmp_path, monkeypatch):
    store = _store(tmp_path)
    monkeypatch.setattr(warp, "_keypair", lambda wg: (PRIVATE, PUBLIC))
    monkeypatch.setattr(warp.time, "sleep", lambda seconds: None)
    attempts = {"post": 0}

    def opener(method, url, data, headers):
        if method == "POST":
            attempts["post"] += 1
            if attempts["post"] < 3:
                return 429, b"{}"
            return 200, json.dumps(_response()).encode()
        obj = _response()
        obj["warp_enabled"] = True
        return 200, json.dumps(obj).encode()

    endpoint = warp.provision_warp(store, opener=opener, wg_path="/usr/bin/wg")
    assert endpoint["name"] == "warp"
    assert attempts["post"] == 3


def test_delete_warp_calls_api_then_removes_local_state(tmp_path, monkeypatch):
    store = _store(tmp_path)
    monkeypatch.setattr(warp, "_keypair", lambda wg: (PRIVATE, PUBLIC))
    monkeypatch.setattr(warp.time, "sleep", lambda seconds: None)

    def opener(method, url, data, headers):
        if method == "POST":
            return 200, json.dumps(_response()).encode()
        if method == "PATCH":
            obj = _response()
            obj["warp_enabled"] = True
            return 200, json.dumps(obj).encode()
        calls.append((method, url, headers.get("Authorization")))
        return 200, b"{}"

    calls = []
    warp.provision_warp(store, opener=opener, wg_path="/usr/bin/wg")
    result = warp.delete_warp(store, opener=opener)
    assert result["status"] == "deleted"
    assert result["profile_removed"] is True
    assert store.list() == []
    assert not (store.base / "warp.json").exists()
    assert calls and calls[0][0] == "DELETE"
    assert calls[0][2] == "Bearer secret-token-xyz"


def test_delete_warp_failure_keeps_local_profile(tmp_path, monkeypatch):
    store = _store(tmp_path)
    monkeypatch.setattr(warp, "_keypair", lambda wg: (PRIVATE, PUBLIC))
    monkeypatch.setattr(warp.time, "sleep", lambda seconds: None)

    def opener(method, url, data, headers):
        if method == "POST":
            return 200, json.dumps(_response()).encode()
        if method == "PATCH":
            obj = _response()
            obj["warp_enabled"] = True
            return 200, json.dumps(obj).encode()
        return 403, b"{}"

    warp.provision_warp(store, opener=opener, wg_path="/usr/bin/wg")
    with pytest.raises(UplinkError, match="HTTP 403"):
        warp.delete_warp(store, opener=opener)
    assert store.selected()["name"] == "warp"
    assert (store.base / "warp.json").exists()
