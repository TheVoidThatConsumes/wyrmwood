from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from wyrm_ids import respond
from wyrm.config import Config
from wyrm_ids.detector import Alert


def _config(tmp_path, **overrides) -> Config:
    cfg = Config(
        state_dir=str(tmp_path / "state"),
        spool_dir=str(tmp_path / "spool"),
        alert_file=str(tmp_path / "alerts.jsonl"),
    )
    cfg.response.enabled = True
    cfg.response.dry_run = True
    for key, value in overrides.items():
        setattr(cfg.response, key, value)
    return cfg


def _alert(**overrides) -> Alert:
    values = dict(
        timestamp="2026-12-14T00:00:00Z",
        type="DEAUTH_FLOOD",
        severity="high",
        src_mac="02:00:00:00:00:01",
        dst_mac="02:00:00:00:00:02",
        bssid="02:00:00:00:00:03",
        ssid="FixtureNet",
        channel=6,
        count=12,
        window_seconds=10,
        first_seen="2026-12-14T00:00:00Z",
        last_seen="2026-12-14T00:00:10Z",
    )
    values.update(overrides)
    return Alert(**values)


def test_disabled_response_never_blocks(tmp_path):
    cfg = _config(tmp_path, enabled=False)
    decision = respond.decide(_alert(), cfg)
    assert decision.allowed is False
    assert "disabled" in decision.reason


def test_policy_requires_severity_type_and_target(tmp_path):
    cfg = _config(tmp_path)
    assert not respond.decide(_alert(severity="low"), cfg).allowed
    assert not respond.decide(_alert(type="BEACON_FLOOD"), cfg).allowed
    assert not respond.decide(_alert(src_mac=None, bssid=None), cfg).allowed
    assert respond.decide(_alert(), cfg).allowed


def test_allowlist_wins(tmp_path):
    cfg = _config(tmp_path, allowlist=["02:00:00:00:00:01"])
    decision = respond.decide(_alert(), cfg)
    assert decision.allowed is False
    assert "allowlisted" in decision.reason


def test_rate_limit_per_target(tmp_path):
    cfg = _config(tmp_path, max_actions_per_minute=2)
    state = {"actions": {"02:00:00:00:00:01": [1000.0, 1010.0]}}
    decision = respond.decide(_alert(), cfg, now=1020.0, state=state)
    assert decision.allowed is False
    assert "rate limit" in decision.reason
    state = {"actions": {"02:00:00:00:00:01": [1000.0]}}
    assert respond.decide(_alert(), cfg, now=1020.0, state=state).allowed


def test_nft_scripts_are_scoped_and_timeout_bounded():
    ensure = respond.ensure_script()
    assert "add table inet wyrm_response" in ensure
    assert "ether saddr @blocklist_mac drop" in ensure
    block = respond.block_script("02:00:00:00:00:01", 600)
    assert "02:00:00:00:00:01" in block
    assert "timeout 600s" in block
    with pytest.raises(respond.ResponseError):
        respond.block_script("not-a-mac", 600)
    with pytest.raises(respond.ResponseError):
        respond.block_script("02:00:00:00:00:01", 0)


def test_dry_run_audits_without_calling_nft(tmp_path, monkeypatch):
    cfg = _config(tmp_path)
    calls = []
    monkeypatch.setattr(respond, "_nft", lambda script: calls.append(script))
    entry = respond.respond(_alert(), cfg)
    assert entry["result"] == "dry-run"
    assert calls == []
    audit = Path(cfg.state_dir) / "response-audit.jsonl"
    assert stat.S_IMODE(audit.stat().st_mode) == 0o600
    assert json.loads(audit.read_text().splitlines()[0])["target"] == "02:00:00:00:00:01"


def test_apply_installs_block_and_records_state(tmp_path, monkeypatch):
    cfg = _config(tmp_path, dry_run=False)
    calls = []
    monkeypatch.setattr(respond, "_nft", lambda script: calls.append(script))
    entry = respond.respond(_alert(), cfg)
    assert entry["result"] == "applied"
    assert len(calls) == 2
    state = json.loads((Path(cfg.state_dir) / "response-state.json").read_text())
    assert state["actions"]["02:00:00:00:00:01"]


def test_apply_override_requires_enabled_policy(tmp_path, monkeypatch):
    cfg = _config(tmp_path, dry_run=True)
    calls = []
    monkeypatch.setattr(respond, "_nft", lambda script: calls.append(script))
    entry = respond.respond(_alert(), cfg, apply_override=True)
    assert entry["result"] == "applied"
    assert calls


def test_nft_failure_is_audited_not_raised(tmp_path, monkeypatch):
    cfg = _config(tmp_path, dry_run=False)

    def fail(script):
        raise respond.ResponseError("nft failed: permission denied")

    monkeypatch.setattr(respond, "_nft", fail)
    entry = respond.respond(_alert(), cfg)
    assert entry["result"] == "error"
    assert "permission denied" in entry["error"]


def test_response_config_is_validated_and_round_trips(tmp_path):
    cfg = _config(tmp_path)
    path = tmp_path / "config.json"
    cfg.save(path)
    loaded = Config.load(path)
    assert loaded.response.enabled is True
    loaded.response.min_severity = "nope"
    with pytest.raises(ValueError, match="response.min_severity"):
        loaded.validate()


def test_response_audit_is_hash_chained_and_detects_tampering(tmp_path):
    from wyrm_ids.respond import audit, verify_audit_chain

    cfg = _config(tmp_path)
    audit(cfg, {"alert_type": "DEAUTH_FLOOD", "result": "dry-run"})
    audit(cfg, {"alert_type": "EVIL_TWIN", "result": "skipped"})
    path = Path(cfg.state_dir) / "response-audit.jsonl"
    result = verify_audit_chain(path)
    assert result["ok"] is True
    assert result["checked"] == 2
    rows = path.read_text().splitlines()
    tampered = json.loads(rows[1])
    tampered["result"] = "applied"
    rows[1] = json.dumps(tampered, sort_keys=True)
    path.write_text("\n".join(rows) + "\n")
    broken = verify_audit_chain(path)
    assert broken["ok"] is False
    assert broken["broken_at"] == 2


def test_response_audit_tolerates_legacy_rows(tmp_path):
    from wyrm_ids.respond import audit, verify_audit_chain

    cfg = _config(tmp_path)
    path = Path(cfg.state_dir) / "response-audit.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('{"legacy": true}\n')
    audit(cfg, {"alert_type": "DEAUTH_FLOOD", "result": "dry-run"})
    result = verify_audit_chain(path)
    assert result["ok"] is True
    assert result["legacy"] == 1
    assert result["checked"] == 1


def test_unchained_row_after_the_chain_is_a_break(tmp_path):
    from wyrm_ids.respond import audit, verify_audit_chain

    cfg = _config(tmp_path)
    audit(cfg, {"alert_type": "A", "result": "dry-run"})
    path = Path(cfg.state_dir) / "response-audit.jsonl"
    with path.open("a") as handle:
        handle.write('{"legacy": true}\n')
    assert verify_audit_chain(path)["ok"] is False


def test_existing_nft_table_is_not_recreated(tmp_path, monkeypatch):
    cfg = _config(tmp_path, dry_run=False)
    calls = []
    monkeypatch.setattr(respond, "_nft_table_exists", lambda: True)
    monkeypatch.setattr(respond, "_nft", lambda script: calls.append(script))
    entry = respond.respond(_alert(), cfg)
    assert entry["result"] == "applied"
    assert len(calls) == 1
    assert "add table" not in calls[0]


def test_respond_refuses_gateway_mac(tmp_path, monkeypatch):
    monkeypatch.setattr(
        respond, "_management_macs", lambda: {"02:00:00:00:00:01"}
    )
    cfg = _config(tmp_path)
    decision = respond.decide(_alert(), cfg)
    assert decision.allowed is False
    assert "gateway" in decision.reason


def test_unblock_and_flush_scripts():
    unblock = respond.unblock_script("02:00:00:00:00:01")
    assert "delete element" in unblock
    assert "02:00:00:00:00:01" in unblock
    assert "flush set" in respond.flush_script()
