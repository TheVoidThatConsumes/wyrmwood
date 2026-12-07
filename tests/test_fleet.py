from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from wyrm import fleet
from wyrm.config import Config
from wyrm.fleet import FleetError


def _key():
    private = Ed25519PrivateKey.generate()
    raw = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return private, base64.b64encode(raw).decode()


def _config(tmp_path, public_key):
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.fleet.enabled = True
    cfg.fleet.manager_url = "http://manager.test"
    cfg.fleet.sensor_id = "sensor-fixture"
    cfg.fleet.token = "t" * 32
    cfg.fleet.public_key = public_key
    cfg.fleet.interval_seconds = 60
    return cfg


def _envelope(cfg, private, config_data=None, expires=None):
    data = config_data if config_data is not None else {"beacon_threshold": 50}
    revision = hashlib.sha256(fleet._canonical(data)).hexdigest()
    issued = datetime.now(timezone.utc)
    expires_at = expires or (issued + timedelta(hours=1))
    body = {
        "sensor_id": cfg.fleet.sensor_id,
        "revision": revision,
        "config": data,
        "issued_at": issued.isoformat().replace("+00:00", "Z"),
        "expires_at": expires_at.isoformat().replace("+00:00", "Z"),
    }
    signature = private.sign(fleet._canonical(body))
    return {
        **body,
        "algorithm": "ed25519",
        "signature": base64.b64encode(signature).decode(),
    }


def test_verify_envelope_accepts_valid_and_rejects_tamper(tmp_path):
    private, public_key = _key()
    cfg = _config(tmp_path, public_key)
    envelope = _envelope(cfg, private)
    assert fleet.verify_envelope(cfg, envelope)["revision"] == envelope["revision"]
    tampered = json.loads(json.dumps(envelope))
    tampered["config"]["beacon_threshold"] = 999
    with pytest.raises(FleetError):
        fleet.verify_envelope(cfg, tampered)


def test_expired_envelope_is_rejected(tmp_path):
    private, public_key = _key()
    cfg = _config(tmp_path, public_key)
    expired = datetime.now(timezone.utc) - timedelta(minutes=1)
    envelope = _envelope(cfg, private, expires=expired)
    with pytest.raises(FleetError, match="expired"):
        fleet.verify_envelope(cfg, envelope)


def test_fleet_config_validation_requires_identity_and_key(tmp_path):
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.fleet.enabled = True
    cfg.fleet.manager_url = "http://manager.test"
    cfg.fleet.sensor_id = "sensor-fixture"
    with pytest.raises(ValueError):
        cfg.validate()
    cfg.fleet.token = "t" * 32
    with pytest.raises(ValueError):
        cfg.validate()
    _, public_key = _key()
    cfg.fleet.public_key = public_key
    cfg.validate()


def test_sync_caches_and_reports_without_secrets(tmp_path, monkeypatch):
    private, public_key = _key()
    cfg = _config(tmp_path, public_key)
    envelope = _envelope(cfg, private)
    monkeypatch.setattr(fleet, "fetch_signed_config", lambda config: envelope)
    status = fleet.FleetAgent(cfg).sync_once()
    assert status["cache_present"] is True
    assert status["last_error"] is None
    assert status["revision"] == envelope["revision"]
    cached = json.loads((tmp_path / "state" / "fleet-config.json").read_text())
    assert cached["config"] == {"beacon_threshold": 50}
    text = json.dumps(status)
    assert cfg.fleet.token not in text
    assert "signature" not in text


def test_fetch_uses_bearer_and_verifies(tmp_path, monkeypatch):
    private, public_key = _key()
    cfg = _config(tmp_path, public_key)
    envelope = _envelope(cfg, private)
    seen = {}

    class Response:
        def __init__(self, body):
            self.body = body

        def read(self, size=-1):
            return self.body

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def opener(request, *, timeout, context):
        seen["auth"] = request.get_header("Authorization")
        seen["url"] = request.full_url
        return Response(json.dumps(envelope).encode())

    result = fleet.fetch_signed_config(cfg, opener=opener)
    assert seen["auth"] == "Bearer " + "t" * 32
    assert seen["url"].endswith("/api/v1/fleet/sensors/sensor-fixture/config")
    assert result["revision"] == envelope["revision"]
