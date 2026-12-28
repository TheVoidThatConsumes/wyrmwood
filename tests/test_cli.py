from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from wyrm_ids.cli import build_parser, cmd_config, cmd_detect, cmd_replay
from wyrm.config import Config


def test_config_retention_command(tmp_path):
    path = tmp_path / "config.json"
    Config().save(path)

    rc = cmd_config(
        SimpleNamespace(
            action="retention",
            config=str(path),
            pcap_days=2,
            alert_days=14,
        )
    )
    assert rc == 0
    cfg = Config.load(path)
    assert cfg.retention.pcap_days == 2
    assert cfg.retention.alert_days == 14


def test_config_set_command(tmp_path):
    path = tmp_path / "config.json"
    Config().save(path)

    rc = cmd_config(
        SimpleNamespace(
            action="set",
            config=str(path),
            key="detection.emit_single",
            value="true",
        )
    )
    assert rc == 0
    assert Config.load(path).detection.emit_single is True


def test_config_set_list_value_prints_json_hint(tmp_path, capsys):
    path = tmp_path / "config.json"
    Config().save(path)
    rc = cmd_config(
        SimpleNamespace(
            action="set",
            config=str(path),
            key="detection.rogue_ap_allowlist",
            value="aa:bb:cc:dd:ee:ff",
        )
    )
    err = capsys.readouterr().err
    assert rc == 2
    assert "JSON" in err
    assert '["aa:bb:cc:dd:ee:ff"]' in err


def test_config_set_list_value_accepts_json(tmp_path):
    path = tmp_path / "config.json"
    Config().save(path)
    rc = cmd_config(
        SimpleNamespace(
            action="set",
            config=str(path),
            key="detection.rogue_ap_allowlist",
            value='["aa:bb:cc:dd:ee:ff"]',
        )
    )
    assert rc == 0
    assert Config.load(path).detection.rogue_ap_allowlist == ["aa:bb:cc:dd:ee:ff"]


def test_detect_learn_aps_writes_allowlists(tmp_path, capsys):
    from scapy.all import Dot11, Dot11Beacon, Dot11Elt, RadioTap, wrpcap

    ap = "bb:bb:bb:bb:bb:bb"
    pcap = tmp_path / "train.pcap"
    wrpcap(
        str(pcap),
        [
            RadioTap()
            / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=ap, addr3=ap)
            / Dot11Beacon()
            / Dot11Elt(ID=0, info=b"home")
        ],
    )
    path = tmp_path / "config.json"
    Config().save(path)
    rc = cmd_detect(
        SimpleNamespace(
            pcap=str(pcap), json=False, learn_aps=True, write=True, config=str(path)
        )
    )
    assert rc == 0
    cfg = Config.load(path)
    assert cfg.detection.rogue_ssid_allowlist == ["home"]
    assert cfg.detection.rogue_ap_allowlist == [ap]
    printed = capsys.readouterr().out
    assert '"rogue_ap_allowlist"' in printed


def test_replay_writes_alerts(tmp_path):
    path = tmp_path / "config.json"
    cfg = Config(alert_file=str(tmp_path / "alerts.jsonl"))
    cfg.save(path)

    fixture = Path(__file__).parent / "fixtures" / "deauth-flood.pcap"
    rc = cmd_replay(
        SimpleNamespace(
            pcap=str(fixture),
            config=str(path),
            no_local=False,
            json=False,
        )
    )
    assert rc == 0
    rows = [
        json.loads(line)
        for line in (tmp_path / "alerts.jsonl").read_text().splitlines()
        if line.strip()
    ]
    assert rows
    assert rows[0]["type"] == "DEAUTH_FLOOD"


def test_health_subcommands_accept_config_flag():
    from wyrm_ids.cli import build_parser

    parser = build_parser()
    args = parser.parse_args(
        ["health", "status", "--config", "/tmp/config.json"]
    )
    assert args.config == "/tmp/config.json"
    assert args.action == "status"

    args = parser.parse_args(
        ["--config", "/tmp/config.json", "health", "emit", "--json"]
    )
    assert args.config == "/tmp/config.json"
    assert args.action == "emit"


def test_mirror_enable_disable(tmp_path):
    from types import SimpleNamespace

    from wyrm_ids.cli import cmd_mirror

    path = tmp_path / "config.json"
    Config().save(path)

    rc = cmd_mirror(
        SimpleNamespace(action="enable", config=str(path), interface="eth1")
    )
    assert rc == 0
    cfg = Config.load(path)
    assert cfg.mirror.enabled is True
    assert cfg.mirror.interface == "eth1"

    rc = cmd_mirror(SimpleNamespace(action="disable", config=str(path)))
    assert rc == 0
    assert Config.load(path).mirror.enabled is False


def test_vpn_enable_l7_and_disable(tmp_path):
    from types import SimpleNamespace

    from wyrm_vpn.cli import cmd_vpn

    path = tmp_path / "config.json"
    Config().save(path)

    rc = cmd_vpn(
        SimpleNamespace(
            action="enable-l7", config=str(path), interface="wg0", no_apply=True
        )
    )
    assert rc == 0
    cfg = Config.load(path)
    assert cfg.vpn.enabled is True
    assert cfg.vpn.suricata_interface == "wg0"

    rc = cmd_vpn(SimpleNamespace(action="disable-l7", config=str(path)))
    assert rc == 0
    cfg = Config.load(path)
    assert cfg.vpn.suricata_interface is None
    assert cfg.vpn.enabled is True  # disable-l7 leaves the VPN itself alone


def test_vpn_enable_l7_defaults_to_strongswan_xfrmi(tmp_path):
    from types import SimpleNamespace

    from wyrm_vpn.cli import cmd_vpn

    path = tmp_path / "config.json"
    cfg = Config()
    cfg.vpn.provider = "strongswan"
    cfg.vpn.enabled = True
    cfg.vpn.strongswan.remote_gateway = "192.168.1.240"
    cfg.vpn.strongswan.local_ts = ["0.0.0.0/0"]
    cfg.vpn.strongswan.remote_ts = ["10.10.0.0/24"]
    psk = tmp_path / "wyrm.psk"
    psk.write_text("secret")
    psk.chmod(0o600)
    cfg.vpn.strongswan.psk_file = str(psk)
    cfg.save(path)

    rc = cmd_vpn(
        SimpleNamespace(
            action="enable-l7", config=str(path), interface=None, no_apply=True
        )
    )
    assert rc == 0
    cfg = Config.load(path)
    assert cfg.vpn.strongswan.xfrm_if_id == 42
    assert cfg.vpn.suricata_interface == "xfrmi42"
    rc = cmd_vpn(
        SimpleNamespace(
            action="enable-l7", config=str(path), interface="xfrmi99", no_apply=True
        )
    )
    assert rc == 0
    cfg = Config.load(path)
    assert cfg.vpn.strongswan.xfrm_if_id == 99
    assert cfg.vpn.suricata_interface == "xfrmi99"


def test_vpn_enable_l7_applies_by_default(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from wyrm_vpn import cli

    path = tmp_path / "config.json"
    Config().save(path)
    applied = {}

    class FakeProvider:
        def apply(self):
            applied["ran"] = True
            return {"status": "applied"}

    from wyrm_vpn import vpn as vpn_mod

    monkeypatch.setattr(vpn_mod, "get_provider", lambda config: FakeProvider())
    rc = cli.cmd_vpn(
        SimpleNamespace(
            action="enable-l7", config=str(path), interface="wg0", no_apply=False
        )
    )
    assert rc == 0
    assert applied.get("ran") is True


def _unified_vpn_config(tmp_path, *, provider="wireguard"):
    cfg = Config(
        state_dir=str(tmp_path / "state"),
        spool_dir=str(tmp_path / "spool"),
        alert_file=str(tmp_path / "alerts.jsonl"),
    )
    cfg.vpn.provider = provider
    cfg.vpn.peer_dir = str(tmp_path / "peers")
    cfg.vpn.private_key_file = str(tmp_path / "wg.key")
    cfg.vpn.endpoint_name = "wyrm.test"
    if provider == "strongswan":
        cfg.vpn.strongswan.per_device_psk = True
    return cfg


def test_vpn_up_defaults_to_warp_and_creates_phone_peer(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    from wyrm_vpn import cli as cli_module
    from wyrm_vpn import vpn as vpn_module
    from wyrm_vpn.cli import cmd_vpn

    path = tmp_path / "config.json"
    _unified_vpn_config(tmp_path).save(path)
    calls = {}

    def fake_ensure(config, *, profile_file=None, auth_file=None, refresh_warp=False):
        calls.update(
            profile_file=profile_file,
            auth_file=auth_file,
            refresh_warp=refresh_warp,
        )
        return {"name": "warp", "provider": "cloudflare-warp"}

    applied = {}

    def fake_apply_all(config):
        applied["peers"] = [
            peer.name for peer in vpn_module.WireGuardProvider(config).list_peers()
        ]
        return {
            "status": "applied",
            "vpn": {
                "status": "applied",
                "interface": config.vpn.interface,
                "address": config.vpn.address,
                "listen_port": config.vpn.listen_port,
            },
            "uplink": {
                "status": "applied",
                "kind": "wireguard",
                "name": "warp",
                "interface": config.uplink.interface,
            },
        }

    monkeypatch.setattr(cli_module, "ensure_uplink_profile", fake_ensure)
    monkeypatch.setattr(cli_module, "_enable_vpn_service", lambda config: False)
    monkeypatch.setattr(cli_module, "_ensure_strongswan_daemon", lambda config: None)
    monkeypatch.setattr(vpn_module, "apply_all", fake_apply_all)
    monkeypatch.setattr(vpn_module, "server_public_key", lambda config: "SERVERKEY")
    monkeypatch.setattr(vpn_module, "print_peer_qr", lambda conf: True)

    rc = cmd_vpn(
        SimpleNamespace(
            action="up",
            config=str(path),
            interface="wg7",
            l7=True,
            peer=None,
            public_key=None,
            uplink_profile=None,
            auth_file=None,
            refresh_warp=False,
            json=False,
        )
    )
    assert rc == 0
    cfg = Config.load(path)
    assert cfg.uplink.enabled is True
    assert cfg.vpn.enabled is True
    assert cfg.vpn.nat is True
    assert cfg.vpn.interface == "wg7"
    assert cfg.vpn.suricata_interface == "wg7"
    assert calls == {"profile_file": None, "auth_file": None, "refresh_warp": False}
    assert applied["peers"] == ["phone"]
    out = capsys.readouterr().out
    assert "uplink: applied" in out
    assert "scan with the WireGuard app" in out
    assert "phone" in out


def test_vpn_up_is_idempotent_with_existing_peer(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from wyrm_vpn import cli as cli_module
    from wyrm_vpn import vpn as vpn_module
    from wyrm_vpn.cli import cmd_vpn

    path = tmp_path / "config.json"
    cfg = _unified_vpn_config(tmp_path)
    cfg.save(path)
    existing, created = vpn_module.WireGuardProvider(cfg).add_peer("phone")
    assert created is True

    ensure_calls = []
    monkeypatch.setattr(
        cli_module,
        "ensure_uplink_profile",
        lambda config, **kwargs: ensure_calls.append(kwargs) or {"name": "warp"},
    )
    monkeypatch.setattr(cli_module, "_enable_vpn_service", lambda config: False)
    monkeypatch.setattr(cli_module, "_ensure_strongswan_daemon", lambda config: None)
    monkeypatch.setattr(
        vpn_module,
        "apply_all",
        lambda config: {
            "status": "applied",
            "vpn": {"status": "applied", "interface": config.vpn.interface},
            "uplink": {"status": "applied", "name": "warp", "interface": "wyrmup0"},
        },
    )
    monkeypatch.setattr(vpn_module, "server_public_key", lambda config: "SERVERKEY")
    monkeypatch.setattr(vpn_module, "print_peer_qr", lambda conf: True)
    args = SimpleNamespace(
        action="up",
        config=str(path),
        interface=None,
        l7=False,
        peer=None,
        public_key=None,
        uplink_profile=None,
        auth_file=None,
        refresh_warp=False,
        json=True,
    )
    assert cmd_vpn(args) == 0
    assert cmd_vpn(args) == 0
    peers = vpn_module.WireGuardProvider(Config.load(path)).list_peers()
    assert [peer.name for peer in peers] == ["phone"]
    assert peers[0].public_key == existing.public_key
    assert ensure_calls and all(call["refresh_warp"] is False for call in ensure_calls)


def test_vpn_up_strongswan_does_not_create_wireguard_peer(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    from wyrm_vpn import cli as cli_module
    from wyrm_vpn import vpn as vpn_module
    from wyrm_vpn.cli import cmd_vpn

    path = tmp_path / "config.json"
    _unified_vpn_config(tmp_path, provider="strongswan").save(path)
    applied = {}

    def fake_apply_all(config):
        applied["called"] = True
        return {
            "status": "applied",
            "vpn": {
                "status": "applied",
                "provider": "strongswan",
                "connection": "wyrm",
                "psk": True,
            },
            "uplink": {
                "status": "applied",
                "kind": "wireguard",
                "name": "warp",
                "interface": "wyrmup0",
            },
        }

    monkeypatch.setattr(
        cli_module, "ensure_uplink_profile", lambda config, **kwargs: {"name": "warp"}
    )
    monkeypatch.setattr(cli_module, "_enable_vpn_service", lambda config: False)
    monkeypatch.setattr(cli_module, "_ensure_strongswan_daemon", lambda config: None)
    monkeypatch.setattr(vpn_module, "apply_all", fake_apply_all)

    rc = cmd_vpn(
        SimpleNamespace(
            action="up",
            config=str(path),
            interface=None,
            l7=False,
            peer=None,
            public_key=None,
            uplink_profile=None,
            auth_file=None,
            refresh_warp=False,
            json=False,
        )
    )
    assert rc == 0
    assert applied["called"] is True
    peer_dir = tmp_path / "peers"
    assert not peer_dir.exists() or not list(peer_dir.glob("*.json"))
    out = capsys.readouterr().out
    assert "uplink: applied" in out
    assert "scan with the WireGuard app" not in out


def test_vpn_up_oculi_skips_peer_pairs_and_prints_panel_instruction(
    tmp_path, monkeypatch, capsys
):
    from types import SimpleNamespace

    from wyrm_vpn import cli as cli_module
    from wyrm_vpn import vpn as vpn_module
    from wyrm_vpn.cli import cmd_vpn

    path = tmp_path / "config.json"
    _unified_vpn_config(tmp_path).save(path)
    calls = {}

    def fake_pair(config, config_path, *, oculi_config=None, oculi_token_file=None):
        calls["pair"] = str(config_path)
        assert config.vpn.enabled is True
        assert config.vpn.nat is True
        assert config.uplink.enabled is True
        config.control.enabled = True
        config.control.bind = "127.0.0.1"
        config.control.port = 6666
        config.control.token = "t" * 32
        config.outputs.oculi_url = "https://127.0.0.1:6969"
        return {
            "control_enabled": True,
            "bind": "127.0.0.1",
            "port": 6666,
            "oculi_config": "/tmp/oculi/server.json",
            "oculi_token_file": "/tmp/oculi/wyrm-control.token",
            "oculi_url": "https://127.0.0.1:6969",
            "oculi_user_uid": 1000,
        }

    applied = {}

    def fake_apply_all(config):
        applied["pair_seen_by_apply"] = config.control.enabled
        return {
            "status": "applied",
            "vpn": {"status": "applied", "interface": "wg0"},
            "uplink": {
                "status": "applied",
                "kind": "wireguard",
                "name": "warp",
                "interface": "wyrmup0",
            },
        }

    def fake_start(config):
        calls["start"] = config.vpn.provider
        return {"control_started": True}

    monkeypatch.setattr(
        cli_module, "ensure_uplink_profile", lambda config, **kwargs: {"name": "warp"}
    )
    monkeypatch.setattr(cli_module, "_enable_vpn_service", lambda config: False)
    monkeypatch.setattr(cli_module, "_ensure_strongswan_daemon", lambda config: None)
    monkeypatch.setattr(cli_module, "_start_oculi_services", fake_start)
    monkeypatch.setattr("wyrm.pairing.pair_oculi", fake_pair)
    monkeypatch.setattr("wyrm.pairing.oculi_running", lambda uid=None: False)
    monkeypatch.setattr(vpn_module, "apply_all", fake_apply_all)

    rc = cmd_vpn(
        SimpleNamespace(
            action="up",
            config=str(path),
            interface=None,
            l7=False,
            peer=None,
            public_key=None,
            uplink_profile=None,
            auth_file=None,
            refresh_warp=False,
            oculi=True,
            oculi_config=None,
            oculi_token_file=None,
            json=False,
        )
    )
    assert rc == 0
    assert calls == {"pair": str(path), "start": "wireguard"}
    assert applied["pair_seen_by_apply"] is True
    cfg = Config.load(path)
    assert cfg.control.enabled is True
    assert cfg.control.port == 6666
    peer_dir = tmp_path / "peers"
    assert not peer_dir.exists() or not list(peer_dir.glob("*.json"))
    out = capsys.readouterr().out
    assert "Oculi VPN panel" in out
    assert "no local peer created" in out
    assert "scan with the WireGuard app" not in out


def test_vpn_up_oculi_json_reports_oculi_without_peer(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    from wyrm_vpn import cli as cli_module
    from wyrm_vpn import vpn as vpn_module
    from wyrm_vpn.cli import cmd_vpn

    path = tmp_path / "config.json"
    _unified_vpn_config(tmp_path).save(path)

    def fake_pair(config, config_path, *, oculi_config=None, oculi_token_file=None):
        config.control.enabled = True
        config.control.bind = "127.0.0.1"
        config.control.port = 6667
        config.control.token = "t" * 32
        return {
            "control_enabled": True,
            "bind": "127.0.0.1",
            "port": 6667,
            "oculi_config": "/tmp/oculi/server.json",
            "oculi_token_file": "/tmp/oculi/wyrm-control.token",
            "oculi_url": None,
            "oculi_user_uid": 1000,
        }

    monkeypatch.setattr(
        cli_module, "ensure_uplink_profile", lambda config, **kwargs: {"name": "warp"}
    )
    monkeypatch.setattr(cli_module, "_enable_vpn_service", lambda config: False)
    monkeypatch.setattr(cli_module, "_ensure_strongswan_daemon", lambda config: None)
    monkeypatch.setattr(
        cli_module, "_start_oculi_services", lambda config: {"control_started": True}
    )
    monkeypatch.setattr("wyrm.pairing.pair_oculi", fake_pair)
    monkeypatch.setattr("wyrm.pairing.oculi_running", lambda uid=None: True)
    monkeypatch.setattr(
        vpn_module,
        "apply_all",
        lambda config: {
            "status": "applied",
            "vpn": {"status": "applied", "interface": "wg0"},
            "uplink": {"status": "applied", "name": "warp", "interface": "wyrmup0"},
        },
    )
    rc = cmd_vpn(
        SimpleNamespace(
            action="up",
            config=str(path),
            interface=None,
            l7=False,
            peer=None,
            public_key=None,
            uplink_profile=None,
            auth_file=None,
            refresh_warp=False,
            oculi=True,
            oculi_config=None,
            oculi_token_file=None,
            json=True,
        )
    )
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["status"] == "applied"
    assert data["peer"] is None
    assert data["mode"] == "oculi"
    assert data["oculi"]["paired"] is True
    assert data["oculi"]["port"] == 6667
    assert "Oculi VPN panel" in data["oculi"]["next"]
    assert data["oculi"]["oculi_restart_required"] is True


def test_vpn_up_oculi_rejects_peer_flags(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    from wyrm_vpn import vpn as vpn_module
    from wyrm_vpn.cli import cmd_vpn

    path = tmp_path / "config.json"
    _unified_vpn_config(tmp_path).save(path)
    monkeypatch.setattr(
        vpn_module,
        "apply_all",
        lambda config: (_ for _ in ()).throw(AssertionError("must not apply")),
    )
    rc = cmd_vpn(
        SimpleNamespace(
            action="up",
            config=str(path),
            interface=None,
            l7=False,
            peer="phone",
            public_key=None,
            uplink_profile=None,
            auth_file=None,
            refresh_warp=False,
            oculi=True,
            oculi_config=None,
            oculi_token_file=None,
            json=False,
        )
    )
    assert rc == 2
    assert "does not create local peers" in capsys.readouterr().err


def test_vpn_up_oculi_reuses_existing_pairing_on_rerun(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    from wyrm_vpn import cli as cli_module
    from wyrm_vpn import vpn as vpn_module
    from wyrm_vpn.cli import cmd_vpn

    path = tmp_path / "config.json"
    cfg = _unified_vpn_config(tmp_path)
    cfg.control.enabled = True
    cfg.control.bind = "127.0.0.1"
    cfg.control.port = 6669
    cfg.control.token = "t" * 32
    cfg.save(path)
    calls = []
    monkeypatch.setattr(
        cli_module, "ensure_uplink_profile", lambda config, **kwargs: {"name": "warp"}
    )
    monkeypatch.setattr(cli_module, "_enable_vpn_service", lambda config: False)
    monkeypatch.setattr(cli_module, "_ensure_strongswan_daemon", lambda config: None)
    monkeypatch.setattr(
        cli_module, "_start_oculi_services", lambda config: {"control_started": True}
    )
    monkeypatch.setattr(
        "wyrm.pairing.pair_oculi",
        lambda *a, **k: (_ for _ in ()).throw(
            AssertionError("must reuse existing pairing")
        ),
    )
    monkeypatch.setattr("wyrm.pairing.oculi_running", lambda uid=None: False)
    monkeypatch.setattr(
        vpn_module,
        "apply_all",
        lambda config: {
            "status": "applied",
            "vpn": {"status": "applied", "interface": "wg0"},
            "uplink": {"status": "applied", "name": "warp", "interface": "wyrmup0"},
        },
    )
    rc = cmd_vpn(
        SimpleNamespace(
            action="up",
            config=str(path),
            interface=None,
            l7=False,
            peer=None,
            public_key=None,
            uplink_profile=None,
            auth_file=None,
            refresh_warp=False,
            oculi=True,
            oculi_config=None,
            oculi_token_file=None,
            json=True,
        )
    )
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["oculi"]["paired"] is True
    assert data["oculi"]["port"] == 6669
    assert data["oculi"]["reused"] is True


def test_vpn_up_parser_accepts_oculi_flag():
    from wyrm_ids.cli import build_parser

    args = build_parser().parse_args(["vpn", "up", "--oculi", "--json"])
    assert args.action == "up"
    assert args.oculi is True
    assert args.json is True


def test_start_oculi_services_enables_control_and_strongswan_timers(
    tmp_path, monkeypatch
):
    from wyrm_vpn import cli as cli_module

    cfg = Config(
        state_dir=str(tmp_path / "state"),
        spool_dir=str(tmp_path / "spool"),
    )
    cfg.vpn.provider = "strongswan"
    calls = []

    class FakeProc:
        returncode = 0
        stdout = ""
        stderr = ""

    monkeypatch.setattr(cli_module.shutil, "which", lambda name: "/usr/bin/systemctl")
    monkeypatch.setattr(
        cli_module.subprocess,
        "run",
        lambda cmd, **kwargs: calls.append(list(cmd)) or FakeProc(),
    )
    result = cli_module._start_oculi_services(cfg)
    assert result["control_started"] is True
    joined = [" ".join(cmd) for cmd in calls]
    assert "systemctl enable --now wyrm-enforcer.service" in joined
    assert "systemctl enable wyrm-control.service" in joined
    assert "systemctl restart wyrm-control.service" in joined
    assert "systemctl enable --now wyrm-vpn-verify.timer" in joined
    assert "systemctl enable --now wyrm-vpn-secrets.timer" in joined

    calls.clear()
    cfg.vpn.provider = "wireguard"
    assert cli_module._start_oculi_services(cfg)["control_started"] is True
    assert "systemctl enable --now wyrm-vpn-verify.timer" in [
        " ".join(cmd) for cmd in calls
    ]
    assert "systemctl enable --now wyrm-vpn-secrets.timer" not in [
        " ".join(cmd) for cmd in calls
    ]


def test_oculi_mode_empty_server_issues_downlink_identity_on_profile_issue(
    tmp_path, monkeypatch, capsys
):
    from types import SimpleNamespace

    from wyrm_vpn import cli as cli_module
    from wyrm_vpn import ike_peers
    from wyrm_vpn import profiles as profiles_mod
    from wyrm_vpn import vpn as vpn_module
    from wyrm_vpn.cli import cmd_vpn

    path = tmp_path / "config.json"
    cfg = _unified_vpn_config(tmp_path, provider="strongswan")
    cfg.vpn.strongswan.config_dir = str(tmp_path / "swanctl")
    cfg.save(path)

    def fake_pair(config, config_path, *, oculi_config=None, oculi_token_file=None):
        config.control.enabled = True
        config.control.bind = "127.0.0.1"
        config.control.port = 6668
        config.control.token = "t" * 32
        return {
            "control_enabled": True,
            "bind": "127.0.0.1",
            "port": 6668,
            "oculi_config": "/tmp/oculi/server.json",
            "oculi_token_file": "/tmp/oculi/wyrm-control.token",
            "oculi_url": None,
            "oculi_user_uid": 1000,
        }

    monkeypatch.setattr(
        cli_module, "ensure_uplink_profile", lambda config, **kwargs: {"name": "warp"}
    )
    monkeypatch.setattr(cli_module, "_enable_vpn_service", lambda config: False)
    monkeypatch.setattr(cli_module, "_ensure_strongswan_daemon", lambda config: None)
    monkeypatch.setattr(
        cli_module, "_start_oculi_services", lambda config: {"control_started": True}
    )
    monkeypatch.setattr("wyrm.pairing.pair_oculi", fake_pair)
    monkeypatch.setattr("wyrm.pairing.oculi_running", lambda uid=None: False)
    monkeypatch.setattr(
        vpn_module,
        "apply_all",
        lambda config: {
            "status": "applied",
            "vpn": {"status": "applied", "provider": "strongswan", "connection": "wyrm"},
            "uplink": {"status": "applied", "name": "warp", "interface": "wyrmup0"},
        },
    )
    rc = cmd_vpn(
        SimpleNamespace(
            action="up",
            config=str(path),
            interface=None,
            l7=False,
            peer=None,
            public_key=None,
            uplink_profile=None,
            auth_file=None,
            refresh_warp=False,
            oculi=True,
            oculi_config=None,
            oculi_token_file=None,
            json=True,
        )
    )
    assert rc == 0
    saved = Config.load(path)
    assert saved.vpn.provider == "strongswan"
    peer_dir = tmp_path / "peers"
    assert not peer_dir.exists() or not list(peer_dir.glob("*.json"))

    payload, endpoint = profiles_mod.build_configured_profile(
        saved, "tablet", "ikev2-psk"
    )
    assert endpoint == "wyrm.test"
    assert b"tablet" in payload
    identity = ike_peers.load(saved)["tablet"]
    assert identity["id"] == "tablet"
    assert len(identity["secret"]) >= 20

    calls = []
    monkeypatch.setattr(ike_peers.os, "geteuid", lambda: 0)
    monkeypatch.setattr(ike_peers.shutil, "which", lambda name: "/usr/bin/swanctl")
    monkeypatch.setattr(
        ike_peers.subprocess,
        "run",
        lambda cmd, *a, **k: calls.append(list(cmd))
        or __import__("subprocess").CompletedProcess(cmd, 0, "", ""),
    )
    result = ike_peers.sync(saved)
    assert result["peers"] == 1
    assert any("--load-all" in cmd for cmd in calls)
    secrets = (
        tmp_path / "swanctl" / "wyrm-profile-secrets.conf"
    ).read_text(encoding="utf-8")
    assert "id = tablet" in secrets
    assert identity["secret"] in secrets


def test_vpn_up_uses_merged_service_without_double_apply(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    from wyrm_vpn import cli as cli_module
    from wyrm_vpn import engine as engine_mod
    from wyrm_vpn import vpn as vpn_module
    from wyrm_vpn.cli import cmd_vpn

    path = tmp_path / "config.json"
    _unified_vpn_config(tmp_path).save(path)
    monkeypatch.setattr(
        cli_module, "ensure_uplink_profile", lambda config, **kwargs: {"name": "warp"}
    )
    monkeypatch.setattr(cli_module, "_ensure_strongswan_daemon", lambda config: None)
    monkeypatch.setattr(cli_module, "_enable_vpn_service", lambda config: True)
    monkeypatch.setattr(
        vpn_module,
        "apply_all",
        lambda config: (_ for _ in ()).throw(
            AssertionError("service restart owns the single apply pass")
        ),
    )
    monkeypatch.setattr(
        engine_mod.UplinkEngine,
        "applied_result",
        lambda self: {
            "status": "applied",
            "kind": "wireguard",
            "name": "warp",
            "interface": "wyrmup0",
        },
    )
    monkeypatch.setattr(vpn_module, "server_public_key", lambda config: "SERVERKEY")
    monkeypatch.setattr(vpn_module, "print_peer_qr", lambda conf: True)
    rc = cmd_vpn(
        SimpleNamespace(
            action="up",
            config=str(path),
            interface=None,
            l7=False,
            peer=None,
            public_key=None,
            uplink_profile=None,
            auth_file=None,
            refresh_warp=False,
            json=True,
        )
    )
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["status"] == "applied"
    assert data["units_enabled"] is True
    assert data["service"] == "wyrm-vpn.service"
    assert data["uplink"]["interface"] == "wyrmup0"
    assert data["peer"]["name"] == "phone"


def test_vpn_apply_uses_unified_apply_and_reports_both(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    from wyrm_vpn import vpn as vpn_module
    from wyrm_vpn.cli import cmd_vpn

    path = tmp_path / "config.json"
    Config().save(path)
    called = {}

    def fake_apply_all(config):
        called["ran"] = True
        return {
            "status": "applied",
            "vpn": {
                "status": "applied",
                "engine": "wireguard",
                "interface": "wg0",
                "address": "10.8.0.1/24",
                "listen_port": 42069,
                "peers": 1,
            },
            "uplink": {
                "status": "applied",
                "kind": "wireguard",
                "name": "warp",
                "interface": "wyrmup0",
            },
        }

    monkeypatch.setattr(vpn_module, "apply_all", fake_apply_all)
    rc = cmd_vpn(SimpleNamespace(action="apply", config=str(path), json=True))
    assert rc == 0
    assert called["ran"] is True
    data = json.loads(capsys.readouterr().out)
    assert data["status"] == "applied"
    assert data["vpn"]["interface"] == "wg0"
    assert data["uplink"]["name"] == "warp"


def test_vpn_down_tears_down_both(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    from wyrm_vpn import cli as cli_module
    from wyrm_vpn import vpn as vpn_module
    from wyrm_vpn.cli import cmd_vpn

    path = tmp_path / "config.json"
    Config().save(path)
    called = {}

    def fake_down_all(config):
        called["ran"] = True
        return {
            "status": "down",
            "vpn": {"status": "down", "interface": "wg0"},
            "uplink": {"status": "down", "interface": "wyrmup0"},
        }

    monkeypatch.setattr(cli_module, "_stop_vpn_services", lambda: False)
    monkeypatch.setattr(vpn_module, "down_all", fake_down_all)
    rc = cmd_vpn(SimpleNamespace(action="down", config=str(path), json=True))
    assert rc == 0
    assert called["ran"] is True
    data = json.loads(capsys.readouterr().out)
    assert data["vpn"]["interface"] == "wg0"
    assert data["uplink"]["interface"] == "wyrmup0"


def test_vpn_down_stops_merged_service_instead_of_double_teardown(
    tmp_path, monkeypatch, capsys
):
    from types import SimpleNamespace

    from wyrm_vpn import cli as cli_module
    from wyrm_vpn import vpn as vpn_module
    from wyrm_vpn.cli import cmd_vpn

    path = tmp_path / "config.json"
    Config().save(path)
    monkeypatch.setattr(cli_module, "_stop_vpn_services", lambda: True)
    monkeypatch.setattr(
        vpn_module,
        "down_all",
        lambda config: (_ for _ in ()).throw(
            AssertionError("unit ExecStop owns teardown")
        ),
    )
    rc = cmd_vpn(SimpleNamespace(action="down", config=str(path), json=True))
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["status"] == "down"
    assert data["service"] == "wyrm-vpn.service"


def test_vpn_status_and_verify_include_uplink(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    from wyrm_vpn import vpn as vpn_module
    from wyrm_vpn.cli import cmd_vpn

    path = tmp_path / "config.json"
    Config().save(path)
    uplink_health = {
        "enabled": True,
        "state": "up",
        "kind": "wireguard",
        "name": "warp",
        "interface": "wyrmup0",
    }

    class FakeProvider:
        def status(self):
            return {
                "enabled": True,
                "provider": "wireguard",
                "engine": "wireguard",
                "interface": "wg0",
                "state": "down",
                "applied": False,
                "listening": False,
            }

    monkeypatch.setattr(vpn_module, "get_provider", lambda config: FakeProvider())
    monkeypatch.setattr(
        vpn_module, "collect_uplink_health", lambda config: uplink_health
    )
    assert cmd_vpn(SimpleNamespace(action="status", config=str(path), json=True)) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["uplink"] == uplink_health

    monkeypatch.setattr(
        vpn_module,
        "verify_vpn_live",
        lambda config: {
            "state": "up",
            "live_state": "up",
            "provider": "wireguard",
            "peer_count": 1,
            "connected_peer_count": 1,
            "sa_count": None,
            "checked_at": "2026-12-28T00:00:00Z",
            "error": None,
        },
    )
    written = {}
    monkeypatch.setattr(
        vpn_module,
        "write_vpn_live_state",
        lambda config, payload: written.update(payload),
    )
    assert (
        cmd_vpn(
            SimpleNamespace(
                action="verify", config=str(path), json=True, write_state=True
            )
        )
        == 0
    )
    verified = json.loads(capsys.readouterr().out)
    assert verified["uplink"] == uplink_health
    assert written["uplink"] == uplink_health


def test_vpn_enable_ikev2_one_shot(tmp_path, monkeypatch):
    import subprocess
    from types import SimpleNamespace

    from wyrm_vpn import cli as cli_module
    from wyrm_vpn.cli import cmd_vpn

    path = tmp_path / "config.json"
    cfg0 = Config()
    keyfile = tmp_path / "server.key"
    keyfile.write_text("KEY")
    import os as _os

    _os.chmod(keyfile, 0o600)
    cfg0.vpn.strongswan.private_key_file = str(keyfile)
    cfg0.vpn.endpoint_name = "sensor.test"
    cfg0.save(path)
    cert = tmp_path / "server.pem"
    cert.write_text("CERT")
    passfile = tmp_path / "eap-pass"
    passfile.write_text("pw\n")
    _os.chmod(passfile, 0o600)
    monkeypatch.setattr(cli_module, "is_root", lambda: True)
    monkeypatch.setattr(cli_module, "which", lambda name: None)  # no openssl/swanctl

    rc = cmd_vpn(
        SimpleNamespace(
            action="enable-ikev2",
            config=str(path),
            username="phone",
            cert=str(cert),
            password_file=str(passfile),
            psk=False,
            l7=False,
            no_start=True,
            qr=False,
            rotate=False,
        )
    )
    assert rc == 0
    cfg = Config.load(path)
    assert cfg.vpn.provider == "strongswan"
    assert cfg.vpn.enabled is True
    assert cfg.vpn.strongswan.eap_username == "phone"
    assert cfg.vpn.strongswan.eap_password_file == str(passfile)
    assert cfg.vpn.strongswan.certificate_file == str(cert)


def _ikev2_args(tmp_path, **overrides):
    cert = tmp_path / "server.pem"
    cert.write_text("CERT")
    passfile = tmp_path / "eap-pass"
    passfile.write_text("pw\n")
    import os as _os

    _os.chmod(passfile, 0o600)
    values = {
        "action": "enable-ikev2",
        "config": str(tmp_path / "config.json"),
        "username": "phone",
        "cert": str(cert),
        "password_file": str(passfile),
        "psk": False,
        "l7": False,
        "no_start": True,
        "qr": False,
        "rotate": False,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def _ikev2_seed_config(tmp_path):
    keyfile = tmp_path / "server.key"
    keyfile.write_text("KEY")
    import os as _os

    _os.chmod(keyfile, 0o600)
    cfg = Config()
    cfg.vpn.strongswan.private_key_file = str(keyfile)
    cfg.vpn.endpoint_name = "sensor.test"
    path = tmp_path / "config.json"
    cfg.save(path)
    return path


def test_vpn_enable_ikev2_pq_proposal_is_opt_in(tmp_path, monkeypatch, capsys):
    from wyrm_vpn import cli as cli_module
    from wyrm_vpn.cli import cmd_vpn

    _ikev2_seed_config(tmp_path)
    monkeypatch.setattr(cli_module, "is_root", lambda: True)
    monkeypatch.setattr(cli_module, "which", lambda name: None)

    rc = cmd_vpn(_ikev2_args(tmp_path, pq=True))
    assert rc == 0
    cfg = Config.load(tmp_path / "config.json")
    assert cfg.vpn.strongswan.ike_proposal == "aes256-sha256-x25519-ke1_mlkem768"
    assert cfg.vpn.strongswan.esp_proposal == "aes256-sha256-x25519-ke1_mlkem768"
    output = capsys.readouterr().out
    assert "strongSwan >= 6.0.2" in output
    assert "RFC 9370" in output


def test_vpn_enable_ikev2_without_pq_keeps_default_proposals(tmp_path, monkeypatch):
    from wyrm_vpn import cli as cli_module
    from wyrm_vpn.cli import cmd_vpn

    _ikev2_seed_config(tmp_path)
    monkeypatch.setattr(cli_module, "is_root", lambda: True)
    monkeypatch.setattr(cli_module, "which", lambda name: None)

    assert cmd_vpn(_ikev2_args(tmp_path, pq=False)) == 0
    cfg = Config.load(tmp_path / "config.json")
    assert cfg.vpn.strongswan.ike_proposal == "aes256-sha256-modp2048"
    assert cfg.vpn.strongswan.esp_proposal == "aes256-sha256-modp2048"


def test_vpn_enable_ikev2_pq_help_and_flag(capsys):
    from wyrm_ids.cli import build_parser

    parser = build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["vpn", "enable-ikev2", "--help"])
    help_text = capsys.readouterr().out
    assert "--pq" in help_text
    assert "ML-KEM" in help_text or "mlkem" in help_text.lower()

    args = parser.parse_args(["vpn", "enable-ikev2", "--pq"])
    assert args.pq is True
    args = parser.parse_args(["vpn", "enable-ikev2"])
    assert args.pq is False


def test_vpn_apply_prints_strongswan_result(monkeypatch, tmp_path, capsys):
    from types import SimpleNamespace

    from wyrm_vpn import vpn as vpn_module
    from wyrm_vpn.cli import cmd_vpn

    path = tmp_path / "config.json"
    cfg = Config()
    cfg.vpn.enabled = True
    cfg.save(path)

    class FakeStrongSwan:
        engine = "strongswan"

        def apply(self):
            return {
                "status": "applied",
                "provider": "strongswan",
                "connection": "wyrm",
                "eap": None,
                "psk": True,
            }

        def down(self):
            return {"status": "down", "provider": "strongswan", "connection": "wyrm"}

    monkeypatch.setattr(vpn_module, "get_provider", lambda config: FakeStrongSwan())

    rc = cmd_vpn(SimpleNamespace(action="apply", config=str(path), json=False))
    assert rc == 0
    out = capsys.readouterr().out
    assert "strongswan" in out and "psk" in out

    rc = cmd_vpn(SimpleNamespace(action="down", config=str(path), json=False))
    assert rc == 0
    out = capsys.readouterr().out
    assert "wyrm" in out


def test_write_swanctl_tool_config(tmp_path):
    from wyrm_vpn.cli import _write_swanctl_tool_config

    target = tmp_path / "strongswan.d" / "swanctl.conf"
    _write_swanctl_tool_config(target)
    assert target.exists()
    content = target.read_text()
    assert "swanctl {" in content
    assert "load = pem pkcs1 x509 revocation constraints pubkey openssl random" in content

    # A comment-only template (Debian's default) is replaced.
    template = tmp_path / "template" / "swanctl.conf"
    template.parent.mkdir()
    template.write_text(
        "swanctl {\n\n    # load =\n\n}\n"
    )
    _write_swanctl_tool_config(template)
    assert "load = pem" in template.read_text()

    # Operator-provided config with an active load line is never overwritten.
    operator = tmp_path / "operator" / "swanctl.conf"
    operator.parent.mkdir()
    operator.write_text(
        "swanctl {\n    load = pem\n}\n"
    )
    _write_swanctl_tool_config(operator)
    assert operator.read_text() == "swanctl {\n    load = pem\n}\n"


def test_qol_inspection_verbs_default_to_status():
    parser = build_parser()
    for verb in ("health", "vpn", "honeypot", "outbox", "nids", "mirror"):
        args = parser.parse_args([verb])
        assert args.command == verb
        assert args.action == "status"
    args = parser.parse_args(["config"])
    assert args.action == "show"
    args = parser.parse_args(["fleet"])
    assert args.action == "status"


def test_update_is_a_first_class_verb():
    parser = build_parser()
    args = parser.parse_args(["update", "--check"])
    assert args.command == "update"
    assert args.check is True
    args = parser.parse_args(["config-migrate", "--check"])
    assert args.command == "config-migrate"
    with pytest.raises(SystemExit):
        parser.parse_args(["upgrade"])


def test_control_defaults_to_enable():
    parser = build_parser()
    args = parser.parse_args(["control"])
    assert args.command == "control"
    assert args.action == "enable"


def test_vpn_short_verbs_issue_the_expected_profile_kind():
    from wyrm_ids.cli import build_parser

    parser = build_parser()
    args = parser.parse_args(["vpn", "android", "phone"])
    assert args.action == "android"
    assert args.name == "phone"
    args = parser.parse_args(["vpn", "ios", "phone"])
    assert args.action == "ios"
    args = parser.parse_args(["vpn", "wireguard", "phone"])
    assert args.action == "wireguard"


def test_broken_command_entry_point_does_not_brick_the_cli(monkeypatch, capsys):
    from wyrm import cli as cli_module

    class Broken:
        name = "vpn"
        value = "wyrm_vpn.cli:register"

        def load(self):
            raise ImportError("cannot import wyrm_vpn")

    class Good:
        name = "ids"
        value = "wyrm_ids.cli:register"

        def load(self):
            def register(sub):
                sub.add_parser("ids")

            return register

    monkeypatch.setattr(
        cli_module, "entry_points", lambda group: [Broken(), Good()]
    )
    parser = cli_module.build_parser()
    args = parser.parse_args(["ids"])
    assert args.command == "ids"
    assert "skipping command 'vpn'" in capsys.readouterr().err


def test_respond_explains_an_unwritable_state_dir(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    from wyrm_ids.cli import cmd_respond
    from wyrm.config import Config

    path = tmp_path / "config.json"
    Config(state_dir=str(tmp_path / "state")).save(path)
    monkeypatch.setattr("wyrm_ids.cli.os.access", lambda *args: False)
    rc = cmd_respond(
        SimpleNamespace(
            config=str(path),
            apply=False,
            verify_audit=False,
            pcap=None,
            since=None,
            limit=None,
            json=False,
        )
    )
    assert rc == 2
    assert "needs root or a writable state_dir" in capsys.readouterr().err


def test_wyrm_config_env_sets_the_default(monkeypatch):
    from wyrm.cli import build_parser

    monkeypatch.setenv("WYRM_CONFIG", "/tmp/custom-wyrm.json")
    args = build_parser().parse_args(["canary", "run"])
    assert args.config == "/tmp/custom-wyrm.json"


def test_detect_reports_an_unparsable_capture(monkeypatch, capsys):
    from types import SimpleNamespace
    from wyrm_ids import cli

    monkeypatch.setattr(cli, "_load_or_default", lambda args: cli.Config())
    monkeypatch.setattr(
        cli,
        "process_pcap_full",
        lambda *a, **k: {"alerts": [], "frames": 0, "truncated": None},
    )
    args = SimpleNamespace(config=None, pcap="empty.pcap", json=False)
    assert cli.cmd_detect(args) == 2
    assert "0 frames parsed" in capsys.readouterr().err


def test_detect_hints_when_rogue_detection_has_no_allowlist(monkeypatch, capsys):
    from types import SimpleNamespace
    from wyrm_ids import cli

    monkeypatch.setattr(cli, "_load_or_default", lambda args: cli.Config())
    monkeypatch.setattr(
        cli,
        "process_pcap_full",
        lambda *a, **k: {"alerts": [], "frames": 10, "truncated": None},
    )
    args = SimpleNamespace(config=None, pcap="capture.pcap", json=False)
    assert cli.cmd_detect(args) == 1
    assert "allowlist" in capsys.readouterr().err


def test_detect_warns_about_a_partial_capture(monkeypatch, capsys):
    from types import SimpleNamespace
    from wyrm_ids import cli

    monkeypatch.setattr(cli, "_load_or_default", lambda args: cli.Config())
    monkeypatch.setattr(
        cli,
        "process_pcap_full",
        lambda *a, **k: {
            "alerts": [],
            "frames": 4,
            "truncated": "truncated pcap record",
        },
    )
    args = SimpleNamespace(config=None, pcap="cut.pcap", json=False)
    assert cli.cmd_detect(args) == 1
    assert "partial capture" in capsys.readouterr().err


def test_init_reports_a_permission_error(monkeypatch, capsys, tmp_path):
    from types import SimpleNamespace
    from wyrm_ids import cli

    def denied(self, path):
        raise PermissionError(13, "Permission denied", str(path))

    monkeypatch.setattr(cli.Config, "save", denied)
    args = SimpleNamespace(
        output=str(tmp_path / "config.json"),
        config=None,
        force=True,
        interface="wlan1",
        channel=6,
        spool_dir=None,
        alert_file=None,
    )
    assert cli.cmd_init(args) == 2
    assert "sudo wyrm init" in capsys.readouterr().err


def test_replay_reports_a_permission_error(monkeypatch, capsys):
    from types import SimpleNamespace
    from wyrm_ids import cli

    monkeypatch.setattr(cli, "_load_or_default", lambda args: cli.Config())
    monkeypatch.setattr(cli, "process_pcap", lambda *a, **k: ["alert"])
    monkeypatch.setattr(
        cli,
        "append_alerts",
        lambda *a, **k: (_ for _ in ()).throw(
            PermissionError(13, "Permission denied", "/var/lib/wyrm/alerts")
        ),
    )
    monkeypatch.setattr(cli, "emit", lambda *a, **k: {})
    args = SimpleNamespace(config=None, pcap="capture.pcap", no_local=False, json=False)
    assert cli.cmd_replay(args) == 2
    assert "sudo wyrm replay" in capsys.readouterr().err
