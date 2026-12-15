from __future__ import annotations

import json
import plistlib
import stat
import subprocess
from pathlib import Path

from wyrm_vpn import ike_peers
from wyrm.config import Config
from wyrm_vpn.profiles import build_configured_profile


def _config(tmp_path):
    cfg = Config(
        state_dir=str(tmp_path / "state"),
        spool_dir=str(tmp_path / "spool"),
    )
    cfg.vpn.provider = "strongswan"
    cfg.vpn.enabled = True
    cfg.vpn.endpoint_name = "wyrm.local"
    cfg.vpn.strongswan.config_dir = str(tmp_path / "swanctl")
    return cfg


def test_profile_issue_assigns_unique_per_device_psk(tmp_path):
    cfg = _config(tmp_path)
    first, _ = build_configured_profile(cfg, "tablet-a", "ikev2-psk")
    second, _ = build_configured_profile(cfg, "tablet-b", "ikev2-psk")
    first_secret = plistlib.loads(first)["PayloadContent"][0]["IKEv2"]["SharedSecret"]
    second_secret = plistlib.loads(second)["PayloadContent"][0]["IKEv2"]["SharedSecret"]
    assert first_secret != second_secret
    peers = ike_peers.load(cfg)
    assert len(peers) == 2
    assert peers["tablet-a"]["secret"] == first_secret.decode()
    assert peers["tablet-b"]["secret"] == second_secret.decode()
    raw = (Path(cfg.state_dir) / "ikev2-peers.json").read_text()
    assert first_secret.decode() in raw
    assert stat.S_IMODE((Path(cfg.state_dir) / "ikev2-peers.json").stat().st_mode) == 0o600


def test_sync_writes_managed_secrets_and_terminates_removed(tmp_path, monkeypatch):
    cfg = _config(tmp_path)
    build_configured_profile(cfg, "tablet", "ikev2-psk")
    calls = []
    monkeypatch.setattr(ike_peers.os, "geteuid", lambda: 0)
    monkeypatch.setattr(ike_peers.shutil, "which", lambda name: "/usr/bin/swanctl")
    def fake_run(cmd, *a, **k):
        calls.append(list(cmd))
        if "--list-sas" in cmd:
            return subprocess.CompletedProcess(
                cmd,
                0,
                "wyrm: #1, reqid 1, ESTABLISHED, IKEv2\n"
                "  local  '192.168.1.215' @ 192.168.1.215[500]\n"
                "  remote 'tablet' @ 192.168.1.216[500]\n"
                "  wyrm: #2, reqid 2, INSTALLED\n",
                "",
            )
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(ike_peers.subprocess, "run", fake_run)
    result = ike_peers.sync(cfg)
    assert result["peers"] == 1
    path = Path(cfg.vpn.strongswan.config_dir) / "wyrm-profile-secrets.conf"
    text = path.read_text()
    assert "id = tablet" in text
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert any("--load-all" in c for c in calls)
    ike_peers.remove(cfg, "tablet")
    result = ike_peers.sync(cfg)
    assert result["removed"] == ["tablet"]
    assert "id = tablet" not in path.read_text()
    assert any("--terminate" in c and "--ike-id" in c and "1" in c for c in calls)
    assert result["terminated"] == [1]


def test_sync_is_noop_when_secret_set_is_unchanged(tmp_path, monkeypatch):
    cfg = _config(tmp_path)
    build_configured_profile(cfg, "tablet", "ikev2-psk")
    calls = []
    monkeypatch.setattr(ike_peers.os, "geteuid", lambda: 0)
    monkeypatch.setattr(ike_peers.shutil, "which", lambda name: "/usr/bin/swanctl")
    monkeypatch.setattr(
        ike_peers.subprocess,
        "run",
        lambda cmd, *a, **k: calls.append(list(cmd))
        or subprocess.CompletedProcess(cmd, 0, "", ""),
    )
    first = ike_peers.sync(cfg)
    assert first["reloaded"] is True
    calls.clear()
    second = ike_peers.sync(cfg)
    assert second["reloaded"] is False
    assert calls == []


def test_sync_reloads_and_terminates_when_secret_changes(tmp_path, monkeypatch):
    cfg = _config(tmp_path)
    build_configured_profile(cfg, "tablet", "ikev2-psk")
    calls = []
    monkeypatch.setattr(ike_peers.os, "geteuid", lambda: 0)
    monkeypatch.setattr(ike_peers.shutil, "which", lambda name: "/usr/bin/swanctl")
    def fake_run(cmd, *a, **k):
        calls.append(list(cmd))
        if "--list-sas" in cmd:
            return subprocess.CompletedProcess(
                cmd,
                0,
                "wyrm: #3, reqid 3, ESTABLISHED, IKEv2\n"
                "  remote 'tablet' @ 192.168.1.216[500]\n",
                "",
            )
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(ike_peers.subprocess, "run", fake_run)
    ike_peers.sync(cfg)
    calls.clear()
    ike_peers.upsert(cfg, "tablet", "b" * 32)
    result = ike_peers.sync(cfg)
    assert result["reloaded"] is True
    assert any("--load-all" in c for c in calls)
    assert any("--terminate" in c and "--ike-id" in c and "3" in c for c in calls)


def test_sa_ids_parser_matches_only_the_requested_identity():
    raw = (
        "wyrm: #7, reqid 1, ESTABLISHED, IKEv2\n"
        "  local  '192.168.1.215' @ 192.168.1.215[500]\n"
        "  remote 'tablet' @ 192.168.1.216[500]\n"
        "  wyrm: #8, reqid 2, INSTALLED\n"
        "\n"
        "wyrm: #9, reqid 3, ESTABLISHED, IKEv2\n"
        "  remote 'phone' @ 192.168.1.217[500]\n"
    )
    assert ike_peers._sa_ids_for_identity(raw, "tablet") == [7]
    assert ike_peers._sa_ids_for_identity(raw, "phone") == [9]
    assert ike_peers._sa_ids_for_identity(raw, "missing") == []
