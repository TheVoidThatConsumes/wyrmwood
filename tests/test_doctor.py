from __future__ import annotations

import hashlib
import os

from wyrm.config import Config
from wyrm.doctor import _check_ocelli_ca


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
