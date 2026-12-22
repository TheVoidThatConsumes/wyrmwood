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


def test_vpn_up_is_one_command(tmp_path, monkeypatch):
    import subprocess
    from types import SimpleNamespace

    from wyrm_vpn import cli as cli_module
    from wyrm_vpn import vpn as vpn_module
    from wyrm_vpn.cli import cmd_vpn

    path = tmp_path / "config.json"
    Config().save(path)

    class FakeProvider:
        def __init__(self, config):
            self.config = config

        def add_peer(self, name, public_key=None):
            from wyrm_vpn.vpn import Peer

            return (
                Peer(
                    name=name,
                    public_key="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    allowed_ips=("10.8.0.2/32",),
                    created_at="2026-12-03T18:00:00Z",
                ),
                True,
            )

        def apply(self):
            return {
                "status": "applied",
                "interface": self.config.vpn.interface,
                "address": self.config.vpn.address,
                "listen_port": self.config.vpn.listen_port,
            }

    monkeypatch.setattr(vpn_module, "get_provider", lambda config: FakeProvider(config))
    monkeypatch.setattr(
        cli_module, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0, "", "")
    )
    monkeypatch.setattr(cli_module, "which", lambda name: f"/usr/bin/{name}")

    rc = cmd_vpn(
        SimpleNamespace(
            action="up",
            config=str(path),
            interface="wg0",
            l7=True,
            peer="phone",
            public_key=None,
            json=False,
        )
    )
    assert rc == 0
    cfg = Config.load(path)
    assert cfg.vpn.enabled is True
    assert cfg.vpn.interface == "wg0"
    assert cfg.vpn.suricata_interface == "wg0"  # --l7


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
    Config().save(path)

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
