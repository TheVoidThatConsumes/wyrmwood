from __future__ import annotations

import base64
import json
import stat
import subprocess
import time
from pathlib import Path

import pytest

from wyrm.config import Config
from wyrm_uplink import engine as eng
from wyrm_uplink.engine import UplinkEngine
from wyrm_uplink.uplink import UplinkError, UplinkStore

PRIVATE = base64.b64encode(b"a" * 32).decode()
PUBLIC = base64.b64encode(b"b" * 32).decode()

WG_CONF = f"""[Interface]
PrivateKey = {PRIVATE}
Address = 10.9.0.2/32
DNS = 1.1.1.1
MTU = 1280

[Peer]
PublicKey = {PUBLIC}
AllowedIPs = 0.0.0.0/0
Endpoint = 203.0.113.10:51820
PersistentKeepalive = 25
"""


def _config(tmp_path, enabled=True) -> Config:
    cfg = Config(
        state_dir=str(tmp_path / "state"),
        spool_dir=str(tmp_path / "spool"),
        alert_file=str(tmp_path / "alerts.jsonl"),
    )
    cfg.uplink.enabled = enabled
    return cfg


def _import_wg(cfg: Config, text: str = WG_CONF, name: str = "wg") -> UplinkStore:
    store = UplinkStore(cfg)
    store.import_config(text, name=name)
    return store


class Recorder:
    def __init__(self, fail_on: str | None = None, state: dict | None = None):
        self.calls: list[tuple[list[str], str | None]] = []
        self.fail_on = fail_on
        self.state = state

    def __call__(self, cmd, *, input_text=None, timeout=30, ignore_error=False):
        self.calls.append((list(cmd), input_text))
        if self.state is not None and len(cmd) >= 2 and cmd[1] == "link":
            if "add" in cmd:
                self.state["present"] = True
            elif "del" in cmd:
                self.state["present"] = False
                self.state["up"] = False
            if cmd[-1] == "up":
                self.state["up"] = True
        if self.fail_on and self.fail_on in " ".join(cmd) and not ignore_error:
            raise UplinkError(f"injected failure: {' '.join(cmd)}")
        return subprocess.CompletedProcess(cmd, 0, "", "")


def _install_fake(monkeypatch, tmp_path, *, fail_on=None, present=False):
    cfg = _config(tmp_path)
    store = _import_wg(cfg)
    monkeypatch.setattr(eng, "_euid", lambda: 0)
    monkeypatch.setattr(eng.shutil, "which", lambda name: name)
    monkeypatch.setattr(
        eng,
        "ensure_wireguard",
        lambda **k: {
            "available": True,
            "backend": "kernel",
            "wg": "/usr/bin/wg",
            "wireguard_go": None,
            "installed": [],
            "module_loaded": True,
        },
    )
    state = {"present": present, "up": present}
    monkeypatch.setattr(eng, "interface_state", lambda name: (state["present"], state["up"]))
    monkeypatch.setattr(eng, "_is_wireguard", lambda name: True)
    rec = Recorder(fail_on=fail_on, state=state)
    monkeypatch.setattr(eng, "_run", rec)
    return cfg, store, rec, state


def test_apply_builds_interface_routes_rules_nft_and_live_state(tmp_path, monkeypatch):
    cfg, store, rec, state = _install_fake(monkeypatch, tmp_path)
    result = UplinkEngine(cfg).apply()
    assert result["status"] == "applied"
    cmds = [c[0] for c in rec.calls]
    assert ["ip", "link", "add", "dev", "wyrmup0", "type", "wireguard"] in cmds
    assert ["ip", "addr", "replace", "10.9.0.2/32", "dev", "wyrmup0"] in cmds
    setconf = [c for c in rec.calls if c[0][:2] == ["wg", "setconf"]]
    assert setconf and setconf[0][0][-1] == "/dev/stdin"
    text = setconf[0][1] or ""
    assert "PrivateKey = " + PRIVATE in text
    assert "FwMark = 0x574d" in text
    assert all(PRIVATE not in " ".join(cmd) for cmd in cmds)
    assert ["ip", "-4", "route", "replace", "0.0.0.0/0", "dev", "wyrmup0", "table", "51820"] in cmds
    assert ["ip", "-4", "rule", "add", "table", "main", "suppress_prefixlength", "0", "priority", "1000"] in cmds
    assert ["ip", "-4", "rule", "add", "not", "fwmark", "22349", "lookup", "51820", "priority", "1001"] in cmds
    assert any(cmd[0] == "/usr/bin/nft" or cmd[0].endswith("nft") for cmd in cmds)
    nft_script = next(text for cmd, text in rec.calls if cmd[0].endswith("nft") and "-f" in cmd)
    assert "premangle meta l4proto udp meta mark set ct mark" in nft_script
    assert "postmangle meta l4proto udp meta mark 0x574d ct mark set meta mark" in nft_script
    live = Path(cfg.state_dir) / "uplink" / "live.json"
    assert live.exists() and stat.S_IMODE(live.stat().st_mode) == 0o600
    saved = json.loads(live.read_text())
    assert saved["kind"] == "wireguard"
    assert saved["name"] == "wg"


def test_apply_ipv4_only_profile_has_no_ip6_commands(tmp_path, monkeypatch):
    cfg, store, rec, state = _install_fake(monkeypatch, tmp_path)
    state["present"] = False
    UplinkEngine(cfg).apply()
    assert all("-6" not in cmd for cmd, _ in rec.calls)
    assert not any(":" in " ".join(cmd) and "rule" in cmd for cmd, _ in rec.calls)


def test_apply_rolls_back_on_failure(tmp_path, monkeypatch):
    cfg, store, rec, state = _install_fake(monkeypatch, tmp_path, fail_on="rule")
    with pytest.raises(UplinkError):
        UplinkEngine(cfg).apply()
    cmds = [c[0] for c in rec.calls]
    assert any("link" in cmd and "del" in cmd for cmd in cmds)
    assert not (Path(cfg.state_dir) / "uplink" / "live.json").exists()


def test_apply_refuses_disabled_unselected_and_existing(tmp_path, monkeypatch):
    cfg = _config(tmp_path, enabled=False)
    _import_wg(cfg)
    monkeypatch.setattr(eng, "_euid", lambda: 0)
    with pytest.raises(UplinkError, match="disabled"):
        UplinkEngine(cfg).apply()
    cfg2 = _config(tmp_path / "b", enabled=True)
    monkeypatch.setattr(eng, "_euid", lambda: 0)
    with pytest.raises(UplinkError, match="no uplink selected"):
        UplinkEngine(cfg2).apply()
    cfg3, _, _, state = _install_fake(monkeypatch, tmp_path / "c", present=True)
    with pytest.raises(UplinkError, match="existing interface"):
        UplinkEngine(cfg3).apply()


def test_down_uses_live_state_not_current_selection_and_is_idempotent(tmp_path, monkeypatch):
    cfg, store, rec, state = _install_fake(monkeypatch, tmp_path)
    UplinkEngine(cfg).apply()
    big = WG_CONF.replace("fd00::2/128", "")
    # add a second profile and select it after apply
    store.import_config(big.replace("203.0.113.10:51820", "203.0.113.11:51820"), name="other")
    store.use("other")
    state["present"] = True
    rec.calls.clear()
    result = UplinkEngine(cfg).down()
    assert result["status"] == "down"
    assert result["name"] == "wg"
    cmds = [c[0] for c in rec.calls]
    assert any("rule" in cmd and "del" in cmd for cmd in cmds)
    assert any("route" in cmd and "flush" in cmd for cmd in cmds)
    assert any("link" in cmd and "del" in cmd for cmd in cmds)
    state["present"] = False
    assert UplinkEngine(cfg).down()["status"] == "absent"


def test_verify_parses_wg_dump_and_reports_handshake_age(tmp_path, monkeypatch):
    cfg, store, rec, state = _install_fake(monkeypatch, tmp_path)
    UplinkEngine(cfg).apply()
    now = 1_800_000_000
    monkeypatch.setattr(eng.time, "time", lambda: now)
    dump = (
        "srvpriv\tsrvpub\t51820\toff\n"
        f"{PUBLIC}\t(none)\t203.0.113.10:51820\t0.0.0.0/0\t{now - 30}\t100\t200\t25\n"
    )

    def fake_run(cmd, *, input_text=None, timeout=30, ignore_error=False):
        return subprocess.CompletedProcess(cmd, 0, dump, "")

    monkeypatch.setattr(eng, "_run", fake_run)
    result = UplinkEngine(cfg).verify()
    assert result["state"] == "up"
    assert result["handshake_age_s"] == 30
    assert result["rx_bytes"] == 100 and result["tx_bytes"] == 200
    assert "peer_fingerprint" in result and PRIVATE not in json.dumps(result)
    cfg.uplink.handshake_timeout = 10
    assert UplinkEngine(cfg).verify()["state"] == "degraded"


def test_run_error_does_not_echo_stdin_secret(tmp_path, monkeypatch):
    cfg, store, rec, state = _install_fake(monkeypatch, tmp_path)

    def fake_run(cmd, *, input_text=None, timeout=30, ignore_error=False):
        if cmd[:2] == ["wg", "setconf"]:
            raise UplinkError("uplink command failed: wg setconf")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(eng, "_run", fake_run)
    with pytest.raises(UplinkError) as exc:
        UplinkEngine(cfg).apply()
    assert PRIVATE not in str(exc.value)


def test_openvpn_apply_and_verify(tmp_path, monkeypatch):
    from wyrm_uplink.openvpn import OpenVpnStore

    cfg = _config(tmp_path)
    auth = tmp_path / "auth.txt"
    auth.write_text("user\npass\n")
    auth.chmod(0o600)
    ovpn_text = """client
dev tun
proto udp
remote 203.0.113.77 1194
remote-cert-tls server
tls-client
auth-user-pass
"""
    ovpn = OpenVpnStore(cfg)
    rec_meta = ovpn.import_profile(ovpn_text, name="proton", base_dir=tmp_path, auth_file=auth)
    ovpn.use("proton")
    monkeypatch.setattr(eng, "_euid", lambda: 0)
    monkeypatch.setattr(eng.shutil, "which", lambda name: name)
    monkeypatch.setattr(eng, "ensure_openvpn", lambda **k: "/usr/bin/openvpn")
    state = {"present": False, "up": False}
    monkeypatch.setattr(eng, "interface_state", lambda name: (state["present"], state["up"]))
    rec = Recorder()

    def fake_run(cmd, *, input_text=None, timeout=30, ignore_error=False):
        rec.calls.append((list(cmd), input_text))
        if cmd[0].endswith("openvpn"):
            state["present"] = True
            state["up"] = True
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(eng, "_run", fake_run)
    monkeypatch.setattr(eng, "_resolve_host", lambda host: ["203.0.113.77"])
    result = UplinkEngine(cfg).apply()
    assert result["kind"] == "openvpn"
    cmds = [c[0] for c in rec.calls]
    assert any(cmd[0].endswith("openvpn") and "--daemon" in cmd for cmd in cmds)
    assert ["ip", "-4", "rule", "add", "to", "203.0.113.77", "lookup", "main", "priority", "1000"] in cmds
    assert ["ip", "-4", "rule", "add", "table", "main", "suppress_prefixlength", "0", "priority", "1001"] in cmds
    assert ["ip", "-4", "rule", "add", "lookup", "51820", "priority", "1002"] in cmds
    pidfile = Path(rec_meta and (ovpn.config_path(rec_meta).parent / "openvpn.pid"))
    pidfile.write_text(str(__import__("os").getpid()))
    verify = UplinkEngine(cfg).verify()
    assert verify["kind"] == "openvpn"
    assert verify["state"] == "up"
