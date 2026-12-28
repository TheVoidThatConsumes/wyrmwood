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
    live = store.base / "live.json"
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
    assert not (store.base / "live.json").exists()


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
    monkeypatch.setattr(eng, "_openvpn_privdrop", lambda: ("nobody", "nogroup"))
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
    ovpn_cmd = next(cmd for cmd in cmds if cmd[0].endswith("openvpn"))
    assert "--daemon" in ovpn_cmd
    assert ovpn_cmd[ovpn_cmd.index("--user") + 1] == "nobody"
    assert ovpn_cmd[ovpn_cmd.index("--group") + 1] == "nogroup"
    assert ovpn_cmd[ovpn_cmd.index("--script-security") + 1] == "0"
    assert "--status" in ovpn_cmd
    assert ["ip", "-4", "rule", "add", "to", "203.0.113.77", "lookup", "main", "priority", "1000"] in cmds
    assert ["ip", "-4", "rule", "add", "table", "main", "suppress_prefixlength", "0", "priority", "1001"] in cmds
    assert ["ip", "-4", "rule", "add", "lookup", "51820", "priority", "1002"] in cmds
    pidfile = Path(rec_meta and (ovpn.config_path(rec_meta).parent / "openvpn.pid"))
    pidfile.write_text(str(__import__("os").getpid()))
    statusfile = ovpn.config_path(rec_meta).parent / "openvpn-status.txt"
    statusfile.write_text("OpenVPN STATISTICS\n")
    monkeypatch.setattr(eng, "_pid_is_openvpn", lambda pid, config: True)
    monkeypatch.setattr(eng, "_openvpn_status_fresh", lambda path, **k: True)
    verify = UplinkEngine(cfg).verify()
    assert verify["kind"] == "openvpn"
    assert verify["state"] == "up"


def test_kill_switch_nft_script_blocks_unmarked_output(tmp_path, monkeypatch):
    cfg, store, rec, state = _install_fake(monkeypatch, tmp_path)
    cfg.uplink.kill_switch = True
    calls = []
    original = eng._run

    def fake_run(cmd, *, input_text=None, timeout=30, ignore_error=False):
        if cmd[:2] == ["ip", "-4"] and "scope" in cmd and "link" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "192.168.10.0/24 dev wlan0 scope link\n", "")
        if cmd[:2] == ["ip", "-6"] and "scope" in cmd and "link" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "fe80::/64 dev wlan0 scope link\n", "")
        return original(cmd, input_text=input_text, timeout=timeout, ignore_error=ignore_error)

    monkeypatch.setattr(eng, "_run", fake_run)
    UplinkEngine(cfg).apply()
    nft_script = next(text for cmd, text in rec.calls if cmd[0].endswith("nft") and "-f" in cmd)
    assert "output { type filter hook output priority 0; policy drop; }" in nft_script
    assert 'output oifname "lo" accept' in nft_script
    assert 'output oifname "wyrmup0" accept' in nft_script
    assert "output meta mark 0x574d accept" in nft_script
    assert "output ip daddr 192.168.10.0/24 accept" in nft_script
    assert "output ip6 daddr fe80::/64 accept" in nft_script


def test_wireguard_preshared_key_goes_over_stdin_not_metadata(tmp_path, monkeypatch):
    cfg, store, rec, state = _install_fake(monkeypatch, tmp_path)
    # import psk profile separately
    psk = base64.b64encode(b"c" * 32).decode()
    cfg2 = _config(tmp_path / "psk")
    store2 = UplinkStore(cfg2)
    store2.import_config(WG_CONF.replace("Endpoint =", f"PresharedKey = {psk}\nEndpoint ="), name="wg")
    calls = []
    monkeypatch.setattr(eng, "_euid", lambda: 0)
    monkeypatch.setattr(eng.shutil, "which", lambda name: name)
    monkeypatch.setattr(eng, "ensure_wireguard", lambda **k: {"available": True, "backend": "kernel", "wg": "/usr/bin/wg", "wireguard_go": None, "installed": [], "module_loaded": True})
    state2 = {"present": False, "up": False}
    monkeypatch.setattr(eng, "interface_state", lambda name: (state2["present"], state2["up"]))
    monkeypatch.setattr(eng, "_is_wireguard", lambda name: True)
    rec2 = Recorder(state=state2)
    monkeypatch.setattr(eng, "_run", rec2)
    UplinkEngine(cfg2).apply()
    setconf = next(c for c in rec2.calls if c[0][:2] == ["wg", "setconf"])
    assert f"PresharedKey = {psk}" in (setconf[1] or "")
    assert psk not in json.dumps(store2.list())
    assert all(psk not in " ".join(cmd) for cmd, _ in rec2.calls)


def test_apply_failure_cleanup_keeps_live_state_when_interface_stuck(tmp_path, monkeypatch):
    cfg, store, rec, state = _install_fake(monkeypatch, tmp_path)
    UplinkEngine(cfg).apply()
    live_before = (store.base / "live.json").read_text()
    state["present"] = True
    # Simulate a foreign/stuck interface that cleanup cannot remove.
    monkeypatch.setattr(eng, "_is_wireguard", lambda name: False)
    monkeypatch.setattr(eng, "_run", lambda cmd, **k: subprocess.CompletedProcess(cmd, 0, "", ""))
    with pytest.raises(UplinkError, match="cleanup is incomplete"):
        UplinkEngine(cfg).apply()
    assert (store.base / "live.json").read_text() == live_before


def test_openvpn_verify_degrades_without_fresh_status(tmp_path, monkeypatch):
    from wyrm_uplink.openvpn import OpenVpnStore

    cfg = _config(tmp_path)
    auth = tmp_path / "auth.txt"
    auth.write_text("u\np\n"); auth.chmod(0o600)
    ovpn = OpenVpnStore(cfg)
    rec = ovpn.import_profile(
        "client\ndev tun\nproto udp\nremote 203.0.113.77 1194\nremote-cert-tls server\ntls-client\nauth-user-pass\n",
        name="proton", base_dir=tmp_path, auth_file=auth,
    )
    ovpn.use("proton")
    monkeypatch.setattr(eng, "_euid", lambda: 0)
    monkeypatch.setattr(eng.shutil, "which", lambda name: name)
    monkeypatch.setattr(eng, "ensure_openvpn", lambda **k: "/usr/bin/openvpn")
    monkeypatch.setattr(eng, "_openvpn_privdrop", lambda: ("nobody", "nogroup"))
    state = {"present": False, "up": False}
    monkeypatch.setattr(eng, "interface_state", lambda name: (state["present"], state["up"]))
    monkeypatch.setattr(eng, "_resolve_host", lambda host: ["203.0.113.77"])

    def fake_run(cmd, **k):
        if cmd[0].endswith("openvpn"):
            state["present"] = True; state["up"] = True
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(eng, "_run", fake_run)
    UplinkEngine(cfg).apply()
    pidfile = ovpn.config_path(rec).parent / "openvpn.pid"
    pidfile.write_text(str(__import__("os").getpid()))
    monkeypatch.setattr(eng, "_pid_is_openvpn", lambda pid, config: True)
    assert UplinkEngine(cfg).verify()["state"] == "degraded"
    statusfile = ovpn.config_path(rec).parent / "openvpn-status.txt"
    statusfile.write_text("OpenVPN STATISTICS\n")
    monkeypatch.setattr(eng, "_openvpn_status_fresh", lambda path, **k: True)
    assert UplinkEngine(cfg).verify()["state"] == "up"


def test_reconcile_reapplies_when_unhealthy_and_reports_ok(tmp_path, monkeypatch):
    cfg, store, rec, state = _install_fake(monkeypatch, tmp_path)
    engine = UplinkEngine(cfg)
    monkeypatch.setattr(engine, "verify", lambda: {"state": "up", "kind": "wireguard", "name": "wg", "interface": "wyrmup0"})
    assert engine.reconcile()["status"] == "ok"
    apply_calls = []
    monkeypatch.setattr(engine, "verify", lambda: {"state": "down", "kind": "wireguard", "name": "wg", "interface": "wyrmup0"})
    monkeypatch.setattr(engine, "apply", lambda: apply_calls.append(1) or {"status": "applied"})
    # After apply, verify becomes up
    seq = iter([{"state": "down"}, {"state": "down"}, {"state": "up"}])
    monkeypatch.setattr(engine, "verify", lambda: next(seq))
    result = engine.reconcile()
    assert apply_calls == [1]
    assert result["status"] == "reconciled"


def test_public_status_snapshot_contains_no_secrets(tmp_path, monkeypatch):
    cfg, store, rec, state = _install_fake(monkeypatch, tmp_path)
    UplinkEngine(cfg).apply()
    snapshot = tmp_path / "uplink-status.json"
    assert snapshot.exists()
    text = snapshot.read_text()
    assert "wg" in text and "wyrmup0" in text
    assert PRIVATE not in text
    assert stat.S_IMODE(snapshot.stat().st_mode) == 0o644


def test_openvpn_cleanup_finds_daemon_without_pidfile(tmp_path, monkeypatch):
    cfg = _config(tmp_path)
    from wyrm_uplink import uplink as uplink_mod

    base = uplink_mod.uplink_base(cfg)
    base.mkdir(parents=True, exist_ok=True)
    config_path = str(tmp_path / "client.ovpn")
    live = {
        "version": 1,
        "kind": "openvpn",
        "name": "proton",
        "interface": "wyrmup0",
        "route_table": 51820,
        "rule_priority": 1000,
        "families": ["4"],
        "remote_ips": [],
        "pidfile": str(tmp_path / "missing.pid"),
        "statusfile": str(tmp_path / "missing.status"),
        "config": config_path,
    }
    (base / "live.json").write_text(json.dumps(live))
    stopped = []
    monkeypatch.setattr(eng, "_euid", lambda: 0)
    monkeypatch.setattr(eng, "_run", lambda cmd, **k: subprocess.CompletedProcess(cmd, 0, "", ""))
    monkeypatch.setattr(eng, "interface_state", lambda name: (False, False))
    monkeypatch.setattr(eng, "_openvpn_pids", lambda config: [4242])
    monkeypatch.setattr(eng, "_stop_openvpn_pid", lambda pid, config: stopped.append((pid, config)))
    assert UplinkEngine(cfg).down()["status"] == "down"
    assert stopped == [(4242, config_path)]


def test_openvpn_kill_switch_allows_all_remotes_and_proto_port(tmp_path, monkeypatch):
    from wyrm_uplink.openvpn import OpenVpnStore

    cfg = _config(tmp_path)
    cfg.uplink.kill_switch = True
    auth = tmp_path / "auth.txt"; auth.write_text("u\np\n"); auth.chmod(0o600)
    ovpn = OpenVpnStore(cfg)
    rec_meta = ovpn.import_profile(
        "client\ndev tun\nproto udp\nremote 203.0.113.1 1194\nremote 203.0.113.2 443\n"
        "remote-cert-tls server\ntls-client\nauth-user-pass\n",
        name="proton", base_dir=tmp_path, auth_file=auth,
    )
    assert rec_meta["remotes"] == ["203.0.113.1 1194", "203.0.113.2 443"]
    ovpn.use("proton")
    monkeypatch.setattr(eng, "_euid", lambda: 0)
    monkeypatch.setattr(eng.shutil, "which", lambda name: name)
    monkeypatch.setattr(eng, "ensure_openvpn", lambda **k: "/usr/bin/openvpn")
    monkeypatch.setattr(eng, "_openvpn_privdrop", lambda: ("nobody", "nogroup"))
    state = {"present": False, "up": False}
    monkeypatch.setattr(eng, "interface_state", lambda name: (state["present"], state["up"]))
    monkeypatch.setattr(eng, "_resolve_host", lambda spec: [spec.split()[0]])
    rec = Recorder()

    def fake_run(cmd, *, input_text=None, timeout=30, ignore_error=False):
        rec.calls.append((list(cmd), input_text))
        if cmd[0].endswith("openvpn"):
            state["present"] = True; state["up"] = True
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(eng, "_run", fake_run)
    result = UplinkEngine(cfg).apply()
    assert result["kill_switch"] is True
    assert result["dns_policy"] == "unchanged"
    nft_script = next(text for cmd, text in rec.calls if cmd[0].endswith("nft") and "-f" in cmd)
    assert "policy drop" in nft_script
    assert "output ip daddr 203.0.113.1 udp dport 1194 accept" in nft_script
    assert "output ip daddr 203.0.113.2 udp dport 443 accept" in nft_script


def test_openvpn_remote_spec_space_format_resolves_and_keeps_port(monkeypatch):
    seen = []
    def fake_getaddrinfo(host, port, *a, **k):
        seen.append((host, port))
        return [(2, 2, 17, "", ("203.0.113.77", port))]
    monkeypatch.setattr(eng.socket, "getaddrinfo", fake_getaddrinfo)
    assert eng._resolve_host("203.0.113.77 1194") == ["203.0.113.77"]
    assert seen == [("203.0.113.77", 1194)]


def _install_fake_dns(monkeypatch, tmp_path, *, resolved=False, route_line="1.1.1.1 dev wyrmup0 table 51820"):
    cfg, store, rec, state = _install_fake(monkeypatch, tmp_path)
    cfg.uplink.dns_policy = "tunnel"
    resolv = tmp_path / "resolv.conf"
    resolv.write_text("nameserver 192.168.1.1\nsearch lan\n")
    monkeypatch.setattr(eng, "RESOLV_CONF", resolv)
    monkeypatch.setattr(eng, "_resolved_active", lambda: resolved)

    def fake_run(cmd, *, input_text=None, timeout=30, ignore_error=False):
        if cmd[:1] == ["ip"] and "route" in cmd and "get" in cmd:
            rec.calls.append((list(cmd), input_text))
            return subprocess.CompletedProcess(cmd, 0, route_line + "\n", "")
        return rec(cmd, input_text=input_text, timeout=timeout, ignore_error=ignore_error)

    monkeypatch.setattr(eng, "_run", fake_run)
    return cfg, store, rec, state, resolv


def test_dns_policy_tunnel_rewrites_and_restores_resolv_conf(tmp_path, monkeypatch):
    cfg, store, rec, state, resolv = _install_fake_dns(monkeypatch, tmp_path)
    original = resolv.read_text()
    result = UplinkEngine(cfg).apply()
    assert result["dns_policy"] == "tunnel"
    assert result["dns_servers"] == ["1.1.1.1"]
    text = resolv.read_text()
    assert "nameserver 1.1.1.1" in text
    assert "nameserver 192.168.1.1" not in text
    assert "search lan" in text
    backup = store.base / eng.RESOLV_BACKUP_NAME
    assert backup.read_text() == original
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600
    saved = json.loads((store.base / "live.json").read_text())
    assert saved["dns"]["backend"] == "resolv.conf"
    assert saved["dns"]["servers"] == ["1.1.1.1"]
    nft_script = next(
        text for cmd, text in rec.calls if cmd[0].endswith("nft") and "-f" in cmd
    )
    assert "output { type filter hook output priority 0; policy accept; }" in nft_script
    assert "output udp dport { 53, 853 } drop" in nft_script
    assert "output tcp dport { 53, 853 } drop" in nft_script
    assert ["ip", "-4", "route", "get", "1.1.1.1"] in [cmd for cmd, _ in rec.calls]
    UplinkEngine(cfg).down()
    assert resolv.read_text() == original
    assert not backup.exists()


def test_dns_policy_tunnel_uses_systemd_resolved_per_link(tmp_path, monkeypatch):
    cfg, store, rec, state, resolv = _install_fake_dns(
        monkeypatch, tmp_path, resolved=True
    )
    original = resolv.read_text()
    result = UplinkEngine(cfg).apply()
    assert result["dns_policy"] == "tunnel"
    cmds = [cmd for cmd, _ in rec.calls]
    assert ["resolvectl", "dns", "wyrmup0", "1.1.1.1"] in cmds
    assert ["resolvectl", "domain", "wyrmup0", "~."] in cmds
    assert resolv.read_text() == original
    assert not (store.base / eng.RESOLV_BACKUP_NAME).exists()
    UplinkEngine(cfg).down()
    assert ["resolvectl", "revert", "wyrmup0"] in [cmd for cmd, _ in rec.calls]


def test_dns_policy_tunnel_rejects_resolver_not_routed_via_uplink(tmp_path, monkeypatch):
    cfg, store, rec, state, resolv = _install_fake_dns(
        monkeypatch, tmp_path, route_line="1.1.1.1 dev wlan0 src 192.168.1.2"
    )
    original = resolv.read_text()
    with pytest.raises(UplinkError, match="not routed through uplink"):
        UplinkEngine(cfg).apply()
    assert resolv.read_text() == original
    assert not (store.base / "live.json").exists()
    assert not (store.base / eng.RESOLV_BACKUP_NAME).exists()
    cmds = [cmd for cmd, _ in rec.calls]
    assert any("link" in cmd and "del" in cmd for cmd in cmds)


def test_dns_policy_tunnel_restores_on_post_dns_failure(tmp_path, monkeypatch):
    cfg, store, rec, state, resolv = _install_fake_dns(monkeypatch, tmp_path)
    original = resolv.read_text()
    monkeypatch.setattr(
        UplinkEngine,
        "_write_live",
        lambda self, data: (_ for _ in ()).throw(OSError("disk full")),
    )
    with pytest.raises(UplinkError, match="disk full"):
        UplinkEngine(cfg).apply()
    assert resolv.read_text() == original
    assert not (store.base / eng.RESOLV_BACKUP_NAME).exists()


def test_dns_policy_tunnel_refuses_symlink_resolv_conf(tmp_path, monkeypatch):
    cfg, store, rec, state, resolv = _install_fake_dns(monkeypatch, tmp_path)
    target = tmp_path / "real-resolv.conf"
    target.write_text("nameserver 192.168.1.1\n")
    resolv.unlink()
    resolv.symlink_to(target)
    with pytest.raises(UplinkError, match="regular file|symlink"):
        UplinkEngine(cfg).apply()
    assert target.read_text() == "nameserver 192.168.1.1\n"


def test_dns_policy_tunnel_requires_dns_servers_and_nft(tmp_path, monkeypatch):
    cfg, store, rec, state, resolv = _install_fake_dns(monkeypatch, tmp_path)
    engine = UplinkEngine(cfg)
    with pytest.raises(UplinkError, match="requires uplink.dns_servers"):
        engine._dns_servers({"dns": []})
    assert engine._dns_servers({"dns": ["9.9.9.9"]}) == ["9.9.9.9"]
    monkeypatch.setattr(
        eng.shutil,
        "which",
        lambda name: None if name == "nft" else name,
    )
    original = resolv.read_text()
    with pytest.raises(UplinkError, match="requires nftables"):
        engine.apply()
    assert resolv.read_text() == original


def test_openvpn_dns_policy_uses_profile_dns_metadata(tmp_path, monkeypatch):
    from wyrm_uplink.openvpn import OpenVpnStore

    cfg = _config(tmp_path)
    cfg.uplink.dns_policy = "tunnel"
    auth = tmp_path / "auth.txt"
    auth.write_text("u\np\n")
    auth.chmod(0o600)
    ovpn = OpenVpnStore(cfg)
    rec_meta = ovpn.import_profile(
        "client\ndev tun\nproto udp\nremote 203.0.113.77 1194\n"
        "remote-cert-tls server\ntls-client\nauth-user-pass\n"
        "dhcp-option DNS 1.1.1.1\n",
        name="proton",
        base_dir=tmp_path,
        auth_file=auth,
    )
    assert rec_meta["dns"] == ["1.1.1.1"]
    ovpn.use("proton")
    monkeypatch.setattr(eng, "_euid", lambda: 0)
    monkeypatch.setattr(eng.shutil, "which", lambda name: name)
    monkeypatch.setattr(eng, "ensure_openvpn", lambda **k: "/usr/bin/openvpn")
    monkeypatch.setattr(eng, "_openvpn_privdrop", lambda: ("nobody", "nogroup"))
    monkeypatch.setattr(eng, "_resolved_active", lambda: True)
    state = {"present": False, "up": False}
    monkeypatch.setattr(eng, "interface_state", lambda name: (state["present"], state["up"]))
    monkeypatch.setattr(eng, "_resolve_host", lambda spec: [spec.split()[0]])
    calls = []

    def fake_run(cmd, *, input_text=None, timeout=30, ignore_error=False):
        calls.append(list(cmd))
        if cmd[0].endswith("openvpn"):
            state["present"] = True
            state["up"] = True
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[:1] == ["ip"] and "route" in cmd and "get" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "1.1.1.1 dev wyrmup0 table 51820\n", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(eng, "_run", fake_run)
    result = UplinkEngine(cfg).apply()
    assert result["dns_policy"] == "tunnel"
    assert result["dns_servers"] == ["1.1.1.1"]
    assert ["resolvectl", "dns", "wyrmup0", "1.1.1.1"] in calls
    assert ["resolvectl", "domain", "wyrmup0", "~."] in calls
