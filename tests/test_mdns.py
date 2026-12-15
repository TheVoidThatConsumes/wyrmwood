from __future__ import annotations

import socket
import struct

from wyrm_vpn import mdns, mdnsd
from wyrm.config import Config


def _query(name: str, qtype: int = 1) -> bytes:
    qname = b"".join(
        bytes([len(label)]) + label.encode("ascii")
        for label in name.split(".")
    ) + b"\x00"
    header = struct.pack("!HHHHHH", 0x1234, 0, 1, 0, 0, 0)
    return header + qname + struct.pack("!HH", qtype, 1)


def test_local_name_defaults_and_explicit():
    cfg = Config()
    assert mdns.local_name(cfg) == "wyrm.local"
    # A sensor id alone does not imply a fleet: one sensor keeps wyrm.local.
    cfg.outputs.sensor_id = "sensor-wifi-01"
    assert mdns.local_name(cfg) == "wyrm.local"
    cfg.fleet.enabled = True
    assert mdns.local_name(cfg) == "sensor-wifi-01.local"
    cfg.vpn.endpoint_name = "auto"
    assert mdns.local_name(cfg) == "sensor-wifi-01.local"
    cfg.vpn.endpoint_name = "wyrm.local"
    assert mdns.local_name(cfg) == "wyrm.local"
    cfg.vpn.endpoint_name = "wyrm.lan"
    assert mdns.local_name(cfg) == "wyrm.lan"


def test_builtin_responder_builds_a_record():
    responder = mdnsd.Responder("wyrm.local", lambda: "10.0.0.5")
    response = responder.build_response(_query("wyrm.local"))
    assert response is not None
    qid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", response[:12])
    assert qid == 0x1234
    assert flags & 0x8000
    assert (qd, an, ns, ar) == (1, 1, 0, 0)
    assert response[-4:] == socket.inet_aton("10.0.0.5")


def test_builtin_responder_ignores_other_names_and_types():
    responder = mdnsd.Responder("wyrm.local", lambda: "10.0.0.5")
    assert responder.build_response(_query("other.local")) is None
    assert responder.build_response(_query("wyrm.local", qtype=28)) is None
    assert responder.build_response(b"short") is None
    assert responder.build_response(_query("wyrm.local"), address=None) is not None


def test_ensure_starts_builtin_when_no_backend(tmp_path, monkeypatch):
    cfg = Config(state_dir=str(tmp_path / "state"))
    started = []

    class FakeResponder:
        def __init__(self, name, address):
            self.name = name
            self.address = address
            self.running = False

        def start(self):
            self.running = True
            started.append(self.name)

        def stop(self):
            self.running = False

    monkeypatch.setattr(mdns, "avahi_active", lambda: False)
    monkeypatch.setattr(mdns, "resolved_active", lambda: False)
    monkeypatch.setattr(mdns, "resolves", lambda name: True)
    monkeypatch.setattr(mdns, "Responder", FakeResponder)
    try:
        result = mdns.ensure(cfg)
        assert started == ["wyrm.local"]
        assert result["backend"] == "builtin"
        assert result["builtin_active"] is True
    finally:
        mdns.stop(cfg)


def test_responder_start_stop_is_idempotent():
    responder = mdnsd.Responder("wyrm.local", lambda: None, port=0)
    responder.start()
    assert responder.running
    responder.stop()
    assert not responder.running
    responder.stop()
