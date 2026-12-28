from __future__ import annotations

import pytest

from wyrm.config import Config
from wyrm_vpn import engine as engine_mod
from wyrm_vpn import vpn as vpn_mod


class _FakeProvider:
    def __init__(self, *, fail_apply: bool = False, fail_down: bool = False):
        self.fail_apply = fail_apply
        self.fail_down = fail_down
        self.applied = 0
        self.down_calls = 0

    def apply(self):
        self.applied += 1
        if self.fail_apply:
            raise vpn_mod.VpnError("downstream exploded")
        return {"status": "applied", "interface": "wg0", "engine": "wireguard"}

    def down(self):
        self.down_calls += 1
        if self.fail_down:
            raise vpn_mod.VpnError("downstream down failed")
        return {"status": "down", "interface": "wg0"}


def _cfg(tmp_path, *, vpn=True, uplink=True) -> Config:
    cfg = Config(
        state_dir=str(tmp_path / "state"),
        spool_dir=str(tmp_path / "spool"),
        alert_file=str(tmp_path / "alerts.jsonl"),
    )
    cfg.vpn.enabled = vpn
    cfg.uplink.enabled = uplink
    return cfg


def test_apply_all_applies_uplink_before_downlink(monkeypatch, tmp_path):
    events = []
    cfg = _cfg(tmp_path)

    class FakeUplink:
        def __init__(self, config):
            assert config is cfg

        def apply(self):
            events.append("uplink")
            return {"status": "applied", "kind": "wireguard", "interface": "wyrmup0"}

    provider = _FakeProvider()
    monkeypatch.setattr(engine_mod, "UplinkEngine", FakeUplink)
    monkeypatch.setattr(vpn_mod, "get_provider", lambda config: _RecordingProvider(events, provider))
    result = vpn_mod.apply_all(cfg)
    assert events == ["uplink", "vpn"]
    assert result["status"] == "applied"
    assert result["uplink"]["interface"] == "wyrmup0"
    assert result["vpn"]["interface"] == "wg0"


class _RecordingProvider:
    def __init__(self, events, inner):
        self.events = events
        self.inner = inner

    def apply(self):
        self.events.append("vpn")
        return self.inner.apply()

    def down(self):
        self.events.append("vpn-down")
        return self.inner.down()


def test_apply_all_rolls_back_uplink_when_vpn_apply_fails(monkeypatch, tmp_path):
    cfg = _cfg(tmp_path)
    rolled_back = []

    class FakeUplink:
        def __init__(self, config):
            pass

        def apply(self):
            return {"status": "applied"}

        def down(self):
            rolled_back.append(True)
            return {"status": "down"}

    provider = _FakeProvider(fail_apply=True)
    monkeypatch.setattr(engine_mod, "UplinkEngine", FakeUplink)
    monkeypatch.setattr(vpn_mod, "get_provider", lambda config: provider)
    with pytest.raises(vpn_mod.UnifiedVpnError, match="downstream"):
        vpn_mod.apply_all(cfg)
    assert rolled_back == [True]


def test_apply_all_without_uplink_applies_downlink_only(monkeypatch, tmp_path):
    cfg = _cfg(tmp_path, uplink=False)
    called = []

    class FailureUplink:
        def __init__(self, config):
            pass

        def apply(self):
            called.append("uplink")
            raise AssertionError("uplink must not run")

    provider = _FakeProvider()
    monkeypatch.setattr(engine_mod, "UplinkEngine", FailureUplink)
    monkeypatch.setattr(vpn_mod, "get_provider", lambda config: provider)
    result = vpn_mod.apply_all(cfg)
    assert called == []
    assert result["uplink"] is None
    assert result["vpn"]["interface"] == "wg0"


def test_down_all_stops_vpn_before_uplink_and_attempts_both(monkeypatch, tmp_path):
    cfg = _cfg(tmp_path)
    events = []

    class FakeUplink:
        def __init__(self, config):
            pass

        def down(self):
            events.append("uplink-down")
            return {"status": "down", "interface": "wyrmup0"}

    provider = _RecordingProvider(events, _FakeProvider(fail_down=True))
    monkeypatch.setattr(engine_mod, "UplinkEngine", FakeUplink)
    monkeypatch.setattr(vpn_mod, "get_provider", lambda config: provider)
    with pytest.raises(vpn_mod.UnifiedVpnError, match="downstream"):
        vpn_mod.down_all(cfg)
    assert events == ["vpn-down", "uplink-down"]


def test_apply_all_rejects_both_disabled(tmp_path):
    cfg = _cfg(tmp_path, vpn=False, uplink=False)
    with pytest.raises(vpn_mod.UnifiedVpnError, match="disabled"):
        vpn_mod.apply_all(cfg)
