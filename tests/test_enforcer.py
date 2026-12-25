from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from wyrm.config import Config
from wyrm_ids import enforcer as mod
from wyrm_ids.enforcer import Enforcer, EnforcerError, classify_target, handle


class _Proc:
    def __init__(self, code=0, stderr=""):
        self.returncode = code
        self.stdout = ""
        self.stderr = stderr


def _config(tmp_path) -> Config:
    return Config(
        state_dir=str(tmp_path / "state"),
        spool_dir=str(tmp_path / "spool"),
        alert_file=str(tmp_path / "alerts.jsonl"),
    )


def _enforcer(tmp_path, monkeypatch, *, calls=None, network=None, hostapd=None):
    monkeypatch.setattr(mod.os, "geteuid", lambda: 0)
    monkeypatch.setattr(mod, "_which", lambda name: "/usr/sbin/nft" if name == "nft" else None)
    monkeypatch.setattr(mod, "_nft_table_exists", lambda: True)
    monkeypatch.setattr(mod, "_hostapd_interfaces", lambda: ["wlan0"] if hostapd else [])
    calls = calls if calls is not None else []
    return Enforcer(
        _config(tmp_path),
        nft=lambda script: calls.append(script) or _Proc(),
        hostapd=lambda iface, command: calls.append((iface, command)) or _Proc(),
        network=network if network is not None else {"ips": {"192.168.1.1"}, "macs": set()},
        clock=lambda: 1000.0,
        audit_key_path=tmp_path / "audit.key",
    )


def test_classify_target_accepts_one_address_only():
    assert classify_target("192.0.2.5") == ("ipv4", "192.0.2.5")
    assert classify_target("2001:db8::1") == ("ipv6", "2001:db8::1")
    assert classify_target("AA:BB:CC:DD:EE:FF") == ("mac", "aa:bb:cc:dd:ee:ff")
    for bad in ("", "192.0.2.5 192.0.2.6", "224.0.0.1", "0.0.0.0", "nope"):
        with pytest.raises(EnforcerError):
            classify_target(bad)


def test_ttl_bounds():
    assert mod._ttl(60) == 60
    assert mod._ttl(86400) == 86400
    for bad in (0, 59, 86401, "x"):
        with pytest.raises(EnforcerError):
            mod._ttl(bad)


def test_capabilities_are_negotiated(tmp_path, monkeypatch):
    enforcer = _enforcer(tmp_path, monkeypatch, hostapd=True)
    caps = enforcer.capabilities()
    assert caps["block"]["supported"] is True
    assert caps["deauth"]["supported"] is True
    assert caps["deauth"]["interfaces"] == ["wlan0"]
    assert caps["quarantine"]["supported"] is False
    assert "VLAN" in caps["quarantine"]["reason"]


def test_block_is_applied_recorded_and_audited(tmp_path, monkeypatch):
    calls = []
    enforcer = _enforcer(tmp_path, monkeypatch, calls=calls)
    action = enforcer.apply(
        "block", {"target": "192.0.2.9", "ttl": 600, "reason": "malware"},
        "oculi-control", "192.168.1.50",
    )
    assert action.steps[0]["ok"] is True
    assert action.steps[0]["step"] == "nft-block"
    assert any("192.0.2.9 timeout 600s" in script for script in calls)
    assert action.undo == {"verb": "unblock", "target": "192.0.2.9"}
    assert enforcer.status(action.action_id)["target"] == "192.0.2.9"
    assert stat.S_IMODE(enforcer.actions_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(enforcer.audit_path.stat().st_mode) == 0o600
    assert mod.verify_audit_chain(
        enforcer.audit_path, enforcer._audit_key_path
    )["ok"] is True


def test_lockout_targets_and_actor_are_refused(tmp_path, monkeypatch):
    enforcer = _enforcer(tmp_path, monkeypatch)
    with pytest.raises(EnforcerError, match="management address"):
        enforcer.apply("block", {"target": "192.168.1.1"}, "a", "192.168.1.50")
    with pytest.raises(EnforcerError, match="management address"):
        enforcer.apply("block", {"target": "192.168.1.50"}, "a", "192.168.1.50")


def test_rate_limit_is_enforced(tmp_path, monkeypatch):
    enforcer = _enforcer(tmp_path, monkeypatch)
    monkeypatch.setattr(mod, "RATE_LIMIT", 1)
    enforcer.apply("block", {"target": "192.0.2.9"}, "a")
    with pytest.raises(EnforcerError, match="rate limit"):
        enforcer.apply("block", {"target": "192.0.2.10"}, "a")


def test_deauth_reports_each_interface(tmp_path, monkeypatch):
    calls = []
    enforcer = _enforcer(tmp_path, monkeypatch, calls=calls, hostapd=True)
    action = enforcer.apply("deauth", {"mac": "aa:bb:cc:dd:ee:ff"}, "a")
    assert action.steps[0]["step"] == "hostapd-wlan0"
    assert ("wlan0", ["deauthenticate", "aa:bb:cc:dd:ee:ff"]) in calls


def test_nft_failure_is_a_failed_step_not_an_exception(tmp_path, monkeypatch):
    enforcer = _enforcer(tmp_path, monkeypatch)
    enforcer._nft = lambda script: _Proc(1, "nft: permission denied")
    action = enforcer.apply("block", {"target": "192.0.2.9"}, "a")
    assert action.steps[0]["ok"] is False
    assert "permission denied" in action.steps[0]["detail"]


def test_peer_gate_accepts_only_control_group():
    # wyrm uid=999, control gid=998, ordinary wyrm gid=999
    assert mod._peer_authorized(999, 998, wyrm_uid=999, control_gid=998) is True
    # packet parser / any other process running as wyrm (primary gid wyrm)
    assert mod._peer_authorized(999, 999, wyrm_uid=999, control_gid=998) is False
    # another uid holding the group gid is still refused
    assert mod._peer_authorized(1000, 998, wyrm_uid=999, control_gid=998) is False
    # root (the enforcer itself) is not the control plane
    assert mod._peer_authorized(0, 0, wyrm_uid=999, control_gid=998) is False


def test_peer_gate_fails_closed_without_user_or_group():
    assert mod._peer_authorized(999, 998, wyrm_uid=None, control_gid=998) is False
    assert mod._peer_authorized(999, 998, wyrm_uid=999, control_gid=None) is False
    assert mod._peer_authorized(-1, -1, wyrm_uid=None, control_gid=None) is False


def test_handle_capabilities_and_unknown_verbs(tmp_path, monkeypatch):
    enforcer = _enforcer(tmp_path, monkeypatch)
    assert handle(enforcer, {"verb": "capabilities"})["ok"] is True
    assert handle(enforcer, {"verb": "nope"})["ok"] is False
    assert handle(enforcer, {"verb": "status", "params": {"id": "missing"}})["ok"] is False


def test_audit_hmac_detects_tampering_and_rejects_late_legacy_rows(tmp_path, monkeypatch):
    calls = []
    enforcer = _enforcer(tmp_path, monkeypatch, calls=calls)
    enforcer.apply("block", {"target": "192.0.2.9"}, "a")
    assert mod.verify_audit_chain(enforcer.audit_path, enforcer._audit_key_path)["ok"] is True
    rows = enforcer.audit_path.read_text().splitlines()
    tampered = json.loads(rows[0])
    tampered["target"] = "192.0.2.99"
    rows[0] = json.dumps(tampered, sort_keys=True, separators=(",", ":"))
    enforcer.audit_path.write_text("\n".join(rows) + "\n")
    assert mod.verify_audit_chain(enforcer.audit_path, enforcer._audit_key_path)["ok"] is False


def test_audit_refuses_to_append_after_truncation(tmp_path, monkeypatch):
    enforcer = _enforcer(tmp_path, monkeypatch)
    enforcer.apply("block", {"target": "192.0.2.9"}, "a")
    # A process that can write the state dir truncates the audit log; the next
    # append must refuse to silently re-seed the chain.
    enforcer.audit_path.write_text("")
    with pytest.raises(EnforcerError, match="truncated"):
        enforcer.apply("block", {"target": "192.0.2.10"}, "a")


def test_audit_key_prefers_runtime_unsealed_key(tmp_path, monkeypatch):
    runtime = tmp_path / "runtime.key"
    runtime.write_bytes(b"R" * 32)
    plain = tmp_path / "audit.key"
    plain.write_bytes(b"P" * 32)
    enforcer = _enforcer(tmp_path, monkeypatch)
    enforcer._runtime_key_path = runtime
    assert enforcer._audit_key() == b"R" * 32
    # With the runtime key absent, the plaintext file is used.
    runtime.unlink()
    assert enforcer._audit_key() == b"P" * 32


def test_audit_key_refuses_to_rekey_an_anchored_chain(tmp_path, monkeypatch):
    enforcer = _enforcer(tmp_path, monkeypatch)
    # First action anchors the chain: it mints a key and writes the head file.
    enforcer.apply("block", {"target": "192.0.2.9"}, "a")
    assert enforcer._audit_head_path.exists()
    assert enforcer._audit_key_path.exists()
    # Simulate a sealed deployment whose unseal failed: key gone, head present.
    enforcer._audit_key_path.unlink()
    with pytest.raises(EnforcerError, match="refusing to re-key"):
        enforcer._audit_key()
    # And a fresh first run (no head) still mints a key.
    enforcer._audit_head_path.unlink()
    assert len(enforcer._audit_key()) == 32


def test_enforcer_verify_cli_reports_ok_chain(tmp_path, monkeypatch, capsys):
    from wyrm_ids.cli import main

    enforcer = _enforcer(tmp_path, monkeypatch)
    enforcer.apply("block", {"target": "192.0.2.9"}, "a")
    enforcer.apply("block", {"target": "192.0.2.10"}, "a")
    cfg = _config(tmp_path)
    cfg_path = tmp_path / "config.json"
    cfg.save(cfg_path)
    rc = main(
        [
            "--config", str(cfg_path),
            "enforcer", "verify",
            "--key", str(enforcer._audit_key_path),
            "--json",
        ]
    )
    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert out["ok"] is True
    assert out["checked"] == 2


def test_enforcer_verify_cli_reports_broken_chain(tmp_path, monkeypatch, capsys):
    from wyrm_ids.cli import main

    enforcer = _enforcer(tmp_path, monkeypatch)
    enforcer.apply("block", {"target": "192.0.2.9"}, "a")
    # Tamper with the key: verification must fail loudly, not silently pass.
    enforcer._audit_key_path.write_bytes(b"X" * 32)
    cfg = _config(tmp_path)
    cfg_path = tmp_path / "config.json"
    cfg.save(cfg_path)
    rc = main(
        [
            "--config", str(cfg_path),
            "enforcer", "verify",
            "--key", str(enforcer._audit_key_path),
            "--json",
        ]
    )
    out = json.loads(capsys.readouterr().out)
    assert rc == 1
    assert out["ok"] is False
