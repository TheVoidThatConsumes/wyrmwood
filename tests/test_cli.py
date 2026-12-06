from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from wyrm.cli import cmd_config, cmd_replay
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
    from wyrm.cli import build_parser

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

    from wyrm.cli import cmd_mirror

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

    from wyrm.cli import cmd_vpn

    path = tmp_path / "config.json"
    Config().save(path)

    rc = cmd_vpn(
        SimpleNamespace(action="enable-l7", config=str(path), interface="wg0")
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


def test_vpn_up_is_one_command(tmp_path, monkeypatch):
    import subprocess
    from types import SimpleNamespace

    from wyrm import cli as cli_module
    from wyrm import vpn as vpn_module
    from wyrm.cli import cmd_vpn

    path = tmp_path / "config.json"
    Config().save(path)

    class FakeProvider:
        def __init__(self, config):
            self.config = config

        def add_peer(self, name, public_key=None):
            from wyrm.vpn import Peer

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

    from wyrm import cli as cli_module
    from wyrm.cli import cmd_vpn

    path = tmp_path / "config.json"
    cfg0 = Config()
    keyfile = tmp_path / "server.key"
    keyfile.write_text("KEY")
    import os as _os

    _os.chmod(keyfile, 0o600)
    cfg0.vpn.strongswan.private_key_file = str(keyfile)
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


def test_vpn_apply_prints_strongswan_result(monkeypatch, tmp_path, capsys):
    from types import SimpleNamespace

    from wyrm import vpn as vpn_module
    from wyrm.cli import cmd_vpn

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
    from wyrm.cli import _write_swanctl_tool_config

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
