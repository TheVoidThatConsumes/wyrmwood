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
