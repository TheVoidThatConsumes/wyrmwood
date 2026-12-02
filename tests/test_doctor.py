from __future__ import annotations

import hashlib
import os

import wyrm.vpn as vpn_mod
from wyrm.config import Config
from wyrm.doctor import _check_ocelli_ca, _check_vpn


def test_ocelli_ca_pin_passes(tmp_path):
    ca = tmp_path / "ca.crt"
    ca.write_bytes(b"test-ca")
    os.chmod(ca, 0o640)
    cfg = Config()
    cfg.outputs.ocelli_url = "https://127.0.0.1:8443"
    cfg.outputs.ocelli_ca = str(ca)
    cfg.outputs.ocelli_ca_sha256 = hashlib.sha256(b"test-ca").hexdigest()
    assert _check_ocelli_ca(cfg).status == "PASS"


def test_ocelli_ca_pin_mismatch_fails(tmp_path):
    ca = tmp_path / "ca.crt"
    ca.write_bytes(b"test-ca")
    os.chmod(ca, 0o640)
    cfg = Config()
    cfg.outputs.ocelli_url = "https://127.0.0.1:8443"
    cfg.outputs.ocelli_ca = str(ca)
    cfg.outputs.ocelli_ca_sha256 = "0" * 64
    assert _check_ocelli_ca(cfg).status == "FAIL"


def test_ocelli_ca_writable_fails(tmp_path):
    ca = tmp_path / "ca.crt"
    ca.write_bytes(b"test-ca")
    os.chmod(ca, 0o666)
    cfg = Config()
    cfg.outputs.ocelli_url = "https://127.0.0.1:8443"
    cfg.outputs.ocelli_ca = str(ca)
    cfg.outputs.ocelli_ca_sha256 = hashlib.sha256(b"test-ca").hexdigest()
    assert _check_ocelli_ca(cfg).status == "FAIL"


def test_ocelli_ca_missing_pin_warns(tmp_path):
    ca = tmp_path / "ca.crt"
    ca.write_bytes(b"test-ca")
    os.chmod(ca, 0o640)
    cfg = Config()
    cfg.outputs.ocelli_url = "https://127.0.0.1:8443"
    cfg.outputs.ocelli_ca = str(ca)
    assert _check_ocelli_ca(cfg).status == "WARN"


def test_vpn_disabled_passes(tmp_path, monkeypatch):
    cfg = Config()
    cfg.vpn.enabled = False
    monkeypatch.setattr(vpn_mod, "interface_state", lambda name: (False, False))
    checks = _check_vpn(cfg)
    assert len(checks) == 1
    assert checks[0].name == "vpn"
    assert checks[0].status == "PASS"


def test_vpn_enabled_loose_server_key_fails(tmp_path, monkeypatch):
    cfg = Config()
    cfg.vpn.enabled = True
    cfg.vpn.private_key_file = str(tmp_path / "server.key")
    cfg.vpn.peer_dir = str(tmp_path / "peers")
    (tmp_path / "server.key").write_text("not-a-key", encoding="ascii")
    os.chmod(tmp_path / "server.key", 0o644)

    monkeypatch.setattr(vpn_mod, "interface_state", lambda name: (False, False))
    monkeypatch.setattr(
        "wyrm.doctor.which",
        lambda name: f"/usr/bin/{name}" if name in {"wg", "ip"} else None,
    )
    monkeypatch.setattr("wyrm.doctor._unit_enabled", lambda unit: "disabled")
    monkeypatch.setattr("wyrm.doctor._service_state", lambda unit: ("FAIL", "inactive"))

    checks = _check_vpn(cfg)
    server_key = next(c for c in checks if c.name == "vpn server key")
    assert server_key.status == "FAIL"


def test_vpn_enabled_secure_keys_pass(tmp_path, monkeypatch):
    cfg = Config()
    cfg.vpn.enabled = True
    cfg.vpn.private_key_file = str(tmp_path / "server.key")
    cfg.vpn.peer_dir = str(tmp_path / "peers")
    (tmp_path / "server.key").write_text("not-a-key", encoding="ascii")
    os.chmod(tmp_path / "server.key", 0o600)
    peer_dir = tmp_path / "peers"
    peer_dir.mkdir(mode=0o700)
    os.chmod(peer_dir, 0o700)
    (peer_dir / "laptop.key").write_text("not-a-key", encoding="ascii")
    os.chmod(peer_dir / "laptop.key", 0o600)
    (peer_dir / "laptop.json").write_text("{}", encoding="utf-8")
    os.chmod(peer_dir / "laptop.json", 0o600)

    monkeypatch.setattr(vpn_mod, "interface_state", lambda name: (False, False))
    monkeypatch.setattr(
        "wyrm.doctor.which",
        lambda name: f"/usr/bin/{name}" if name in {"wg", "ip"} else None,
    )
    monkeypatch.setattr("wyrm.doctor._unit_enabled", lambda unit: "disabled")
    monkeypatch.setattr("wyrm.doctor._service_state", lambda unit: ("FAIL", "inactive"))

    checks = _check_vpn(cfg)
    assert next(c for c in checks if c.name == "vpn server key").status == "PASS"
    assert next(c for c in checks if c.name == "vpn peer keys").status == "PASS"
