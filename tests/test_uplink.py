from __future__ import annotations

import base64
import json
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from wyrm.config import Config
from wyrm_vpn import store as uplink

PRIVATE = base64.b64encode(b"a" * 32).decode()
PUBLIC = base64.b64encode(b"b" * 32).decode()

SAMPLE = f"""[Interface]
PrivateKey = {PRIVATE}
Address = 10.9.0.2/32, fd00::2/128
DNS = 1.1.1.1
MTU = 1280

[Peer]
PublicKey = {PUBLIC}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = engage.example.net:2408
PersistentKeepalive = 25
"""


def _config(tmp_path) -> Config:
    return Config(
        state_dir=str(tmp_path / "state"),
        spool_dir=str(tmp_path / "spool"),
        alert_file=str(tmp_path / "alerts.jsonl"),
    )


def _store(tmp_path) -> uplink.UplinkStore:
    return uplink.UplinkStore(_config(tmp_path))


def test_valid_config_is_parsed_and_pinned(monkeypatch):
    monkeypatch.setattr(
        uplink.socket,
        "getaddrinfo",
        lambda *a, **k: [(2, 2, 17, "", ("192.0.2.10", 2408))],
    )
    parsed = uplink.parse_config(SAMPLE)
    assert parsed["private_key"] == PRIVATE
    assert parsed["public_key"] == PUBLIC
    assert parsed["resolved_endpoint"] == "192.0.2.10:2408"
    assert parsed["allowed_ips"] == ["0.0.0.0/0", "::/0"]
    assert parsed["addresses"] == ["10.9.0.2/32", "fd00::2/128"]
    assert parsed["mtu"] == 1280
    assert parsed["persistent_keepalive"] == 25


def test_literal_endpoint_is_not_resolved():
    text = SAMPLE.replace("engage.example.net:2408", "192.0.2.20:51820")
    parsed = uplink.parse_config(text)
    assert parsed["resolved_endpoint"] == "192.0.2.20:51820"


def test_unresolvable_endpoint_is_kept_unpinned():
    text = SAMPLE.replace("engage.example.net:2408", "does-not-exist.invalid:2408")
    parsed = uplink.parse_config(text)
    assert parsed["resolved_endpoint"] is None


@pytest.mark.parametrize(
    "snippet",
    [
        "PostUp = touch /tmp/pwned",
        "PreUp = id",
        "SaveConfig = true",
        "UnknownKey = 1",
        "Table = 1234",
    ],
)
def test_dangerous_or_unsupported_interface_keys_are_rejected(snippet):
    text = SAMPLE.replace("MTU = 1280", "MTU = 1280\n" + snippet)
    with pytest.raises(uplink.UplinkError):
        uplink.parse_config(text)


def test_multiple_peers_are_rejected():
    second = SAMPLE.split("[Peer]")[1]
    with pytest.raises(uplink.UplinkError, match="one \\[Peer\\]"):
        uplink.parse_config(SAMPLE + "[Peer]" + second)


@pytest.mark.parametrize(
    "old,new,message",
    [
        ("PrivateKey = " + PRIVATE, "PrivateKey = short", "base64"),
        ("PublicKey = " + PUBLIC, "PublicKey = short", "base64"),
        ("Address = 10.9.0.2/32", "Address = nope", "Address"),
        ("AllowedIPs = 0.0.0.0/0", "AllowedIPs = nope", "AllowedIPs"),
        ("Endpoint = engage.example.net:2408", "Endpoint = host", "Endpoint"),
        ("Endpoint = engage.example.net:2408", "Endpoint = :2408", "host"),
        ("MTU = 1280", "MTU = 10", "MTU"),
        ("PersistentKeepalive = 25", "PersistentKeepalive = x", "Keepalive"),
    ],
)
def test_invalid_values_are_rejected(old, new, message):
    with pytest.raises(uplink.UplinkError, match=message):
        uplink.parse_config(SAMPLE.replace(old, new))


def test_import_stores_key_separately_and_metadata_is_public(tmp_path, monkeypatch):
    monkeypatch.setattr(
        uplink.socket,
        "getaddrinfo",
        lambda *a, **k: [(2, 2, 17, "", ("192.0.2.10", 2408))],
    )
    store = _store(tmp_path)
    endpoint = store.import_config(SAMPLE, name="de-fra-1")
    assert endpoint.resolved_endpoint == "192.0.2.10:2408"
    key = store.keys / "de-fra-1.key"
    assert key.read_text().strip() == PRIVATE
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    assert stat.S_IMODE(store.index.stat().st_mode) == 0o600
    raw = store.index.read_text()
    assert PRIVATE not in raw
    assert "private_key" not in raw
    assert store.selected()["name"] == "de-fra-1"


def test_duplicate_and_unknown_names(tmp_path, monkeypatch):
    monkeypatch.setattr(uplink.socket, "getaddrinfo", lambda *a, **k: [])
    store = _store(tmp_path)
    store.import_config(SAMPLE, name="one")
    with pytest.raises(uplink.UplinkError, match="already exists"):
        store.import_config(SAMPLE, name="one")
    with pytest.raises(uplink.UplinkError, match="unknown uplink"):
        store.use("nope")


def test_remove_deletes_key_and_clears_selection(tmp_path, monkeypatch):
    monkeypatch.setattr(uplink.socket, "getaddrinfo", lambda *a, **k: [])
    store = _store(tmp_path)
    store.import_config(SAMPLE, name="one")
    assert store.remove("one") is True
    assert store.remove("one") is False
    assert not (store.keys / "one.key").exists()
    assert store.selected() is None


def test_cli_registers_uplink_commands():
    from wyrm.cli import build_parser

    parser = build_parser()
    assert parser.parse_args(["vpn", "uplink"]).action == "status"
    assert parser.parse_args(["vpn", "uplink", "list"]).action == "list"
    args = parser.parse_args(["vpn", "uplink", "import", "wg0.conf"])
    assert args.file == "wg0.conf"
    assert not hasattr(parser.parse_args(["vpn", "uplink", "import", "wg0.conf"]), "country")
    with pytest.raises(SystemExit):
        parser.parse_args(["uplink"])


def test_cli_import_and_list(tmp_path, monkeypatch, capsys):
    from wyrm_vpn.cli import cmd_uplink

    source = tmp_path / "de-fra.conf"
    source.write_text(SAMPLE)
    config_path = tmp_path / "config.json"
    _config(tmp_path).save(config_path)
    monkeypatch.setattr(uplink.socket, "getaddrinfo", lambda *a, **k: [])
    import wyrm.wireguard_runtime as wrt

    monkeypatch.setattr(
        wrt,
        "ensure_wireguard",
        lambda **k: {
            "available": True, "backend": "kernel", "wg": "/usr/bin/wg",
            "wireguard_go": None, "installed": [], "module_loaded": True,
        },
    )
    rc = cmd_uplink(
        SimpleNamespace(
            config=str(config_path), action="import", file=str(source),
            name=None, provider=None, json=False,
            auth_file=None,
        )
    )
    assert rc == 0
    assert "de-fra" in capsys.readouterr().out
    rc = cmd_uplink(
        SimpleNamespace(config=str(config_path), action="list", json=True)
    )
    assert rc == 0
    rows = json.loads(capsys.readouterr().out)
    assert rows[0]["name"] == "de-fra"


def test_uplink_config_defaults_and_validation():
    cfg = Config()
    assert cfg.uplink.enabled is False
    assert cfg.uplink.interface == "wyrmup0"
    assert cfg.uplink.fwmark == 0x574D
    assert cfg.uplink.route_table == 51820
    assert cfg.uplink.rule_priority == 1000
    assert cfg.uplink.handshake_timeout == 180
    assert cfg.uplink.nft_table == "wyrmuplink"
    assert cfg.uplink.kill_switch is False
    assert cfg.uplink.dns_policy == "unchanged"
    assert cfg.uplink.dns_servers == []
    loaded = Config.from_dict({"uplink": {"enabled": True, "route_table": 44444}})
    assert loaded.uplink.enabled is True
    assert loaded.uplink.route_table == 44444
    loaded = Config.from_dict(
        {
            "uplink": {
                "dns_policy": "tunnel",
                "dns_servers": ["1.1.1.1", "2606:4700:4700::1111"],
            }
        }
    )
    assert loaded.uplink.dns_policy == "tunnel"
    assert loaded.uplink.dns_servers == ["1.1.1.1", "2606:4700:4700::1111"]
    loaded.validate()
    for payload, match in (
        ({"interface": "bad iface"}, "uplink.interface"),
        ({"interface": "wlan1"}, "uplink.interface"),
        ({"fwmark": 0}, "uplink.fwmark"),
        ({"route_table": 255}, "uplink.route_table"),
        ({"rule_priority": 32000}, "uplink.rule_priority"),
        ({"handshake_timeout": 10}, "uplink.handshake_timeout"),
        ({"nft_table": "bad name"}, "uplink.nft_table"),
        ({"kill_switch": "yes"}, "uplink.kill_switch"),
        ({"dns_policy": "hijack"}, "uplink.dns_policy"),
        ({"dns_servers": "1.1.1.1"}, "uplink.dns_servers"),
        ({"dns_servers": ["dns.example.com"]}, "uplink.dns_servers"),
        ({"dns_servers": ["127.0.0.1"]}, "uplink.dns_servers"),
        ({"dns_servers": ["0.0.0.0"]}, "uplink.dns_servers"),
        ({"enabled": "yes"}, "uplink.enabled"),
    ):
        c = Config.from_dict({"uplink": payload})
        with pytest.raises(ValueError, match=match):
            c.validate()
    with pytest.raises(ValueError, match="uplink.unknown"):
        Config.from_dict({"uplink": {"unknown": 1}})


def test_render_config_emits_wg_setconf_keys_only():
    text = uplink.render_config(
        private_key=PRIVATE,
        public_key=PUBLIC,
        endpoint="engage.example.net:2408",
        allowed_ips=["0.0.0.0/0", "::/0"],
        fwmark=0x574D,
        listen_port=51820,
        persistent_keepalive=25,
    )
    assert "PrivateKey = " + PRIVATE in text
    assert "fwmark = 0x574d" in text.lower()
    assert "ListenPort = 51820" in text
    assert "PersistentKeepalive = 25" in text
    assert "Table" not in text
    assert "AllowedIPs = 0.0.0.0/0, ::/0" in text


def test_read_private_key_refuses_symlink_and_bad_mode(tmp_path, monkeypatch):
    monkeypatch.setattr(uplink.socket, "getaddrinfo", lambda *a, **k: [])
    store = _store(tmp_path)
    store.import_config(SAMPLE, name="one")
    key = store._key_path("one")
    key.chmod(0o644)
    with pytest.raises(uplink.UplinkError, match="permissions|group"):
        store.read_private_key("one")
    key.chmod(0o600)
    assert store.read_private_key("one") == PRIVATE
    other = tmp_path / "other.key"
    other.write_text(PRIVATE + "\n")
    key.unlink()
    key.symlink_to(other)
    with pytest.raises(uplink.UplinkError, match="regular|symlink"):
        store.read_private_key("one")


def test_cli_apply_down_verify_dispatch(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    from wyrm_vpn import engine as engine_mod
    from wyrm_vpn.cli import cmd_uplink

    config_path = tmp_path / "config.json"
    _config(tmp_path).save(config_path)
    results = {}

    monkeypatch.setattr(
        engine_mod.UplinkEngine,
        "apply",
        lambda self: results.setdefault(
            "apply", {"status": "applied", "kind": "wireguard", "name": "wg", "interface": "wyrmup0"}
        ),
    )
    monkeypatch.setattr(
        engine_mod.UplinkEngine,
        "down",
        lambda self: results.setdefault("down", {"status": "down", "name": "wg", "interface": "wyrmup0"}),
    )
    state = {"value": "up"}

    def fake_verify(self):
        return {"state": state["value"], "kind": "wireguard", "name": "wg", "interface": "wyrmup0"}

    monkeypatch.setattr(engine_mod.UplinkEngine, "verify", fake_verify)
    assert cmd_uplink(SimpleNamespace(config=str(config_path), action="apply", json=True)) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "applied"
    assert cmd_uplink(SimpleNamespace(config=str(config_path), action="down", json=True)) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "down"
    assert cmd_uplink(SimpleNamespace(config=str(config_path), action="verify", json=True)) == 0
    state["value"] = "degraded"
    assert cmd_uplink(SimpleNamespace(config=str(config_path), action="verify", json=True)) == 1


def test_cli_up_with_proton_wireguard_config(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    from wyrm_vpn import cli as cli_mod
    from wyrm_vpn import engine as engine_mod
    from wyrm_vpn.cli import cmd_uplink

    source = tmp_path / "proton.conf"
    source.write_text(SAMPLE)
    config_path = tmp_path / "config.json"
    _config(tmp_path).save(config_path)
    monkeypatch.setattr(uplink.socket, "getaddrinfo", lambda *a, **k: [])
    import wyrm.wireguard_runtime as wrt

    monkeypatch.setattr(
        wrt,
        "ensure_wireguard",
        lambda **k: {
            "available": True, "backend": "kernel", "wg": "/usr/bin/wg",
            "wireguard_go": None, "installed": [], "module_loaded": True,
        },
    )
    monkeypatch.setattr(cli_mod, "_euid", lambda: 0)
    monkeypatch.setattr(
        engine_mod.UplinkEngine,
        "apply",
        lambda self: {"status": "applied", "kind": "wireguard", "name": "proton", "interface": "wyrmup0"},
    )
    rc = cmd_uplink(
        SimpleNamespace(
            config=str(config_path), action="up", file=str(source),
            import_file=None, name=None, auth_file=None, json=False,
        )
    )
    assert rc == 0
    cfg = Config.load(config_path)
    assert cfg.uplink.enabled is True
    assert cfg.uplink is not None
    assert "applied" in capsys.readouterr().out


def test_cli_up_with_proton_wireguard_config_json(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    from wyrm_vpn import cli as cli_mod
    from wyrm_vpn import engine as engine_mod
    from wyrm_vpn.cli import cmd_uplink

    source = tmp_path / "proton.conf"
    source.write_text(SAMPLE)
    config_path = tmp_path / "config.json"
    _config(tmp_path).save(config_path)
    monkeypatch.setattr(uplink.socket, "getaddrinfo", lambda *a, **k: [])
    import wyrm.wireguard_runtime as wrt

    monkeypatch.setattr(
        wrt,
        "ensure_wireguard",
        lambda **k: {
            "available": True, "backend": "kernel", "wg": "/usr/bin/wg",
            "wireguard_go": None, "installed": [], "module_loaded": True,
        },
    )
    monkeypatch.setattr(cli_mod, "_euid", lambda: 0)
    applied = {}
    def fake_apply(self):
        applied["ran"] = True
        return {"status": "applied", "kind": "wireguard", "name": "proton", "interface": "wyrmup0"}
    monkeypatch.setattr(engine_mod.UplinkEngine, "apply", fake_apply)
    rc = cmd_uplink(
        SimpleNamespace(
            config=str(config_path), action="up", file=str(source),
            import_file=None, name=None, auth_file=None, json=True,
        )
    )
    assert rc == 0
    assert applied["ran"] is True
    assert json.loads(capsys.readouterr().out)["status"] == "applied"


def test_cli_up_without_file_provisions_warp(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    from wyrm_vpn import cli as cli_mod
    from wyrm_vpn import engine as engine_mod
    from wyrm_vpn.cli import cmd_uplink
    from wyrm_vpn import warp as warp_mod

    config_path = tmp_path / "config.json"
    _config(tmp_path).save(config_path)
    import wyrm.wireguard_runtime as wrt

    monkeypatch.setattr(
        wrt,
        "ensure_wireguard",
        lambda **k: {
            "available": True, "backend": "kernel", "wg": "/usr/bin/wg",
            "wireguard_go": None, "installed": [], "module_loaded": True,
        },
    )
    called = {}

    def fake_provision(store, *, name="warp", refresh=False):
        called["name"] = name
        store.import_config(SAMPLE, name=name, provider="cloudflare-warp")
        return store.selected()

    monkeypatch.setattr(warp_mod, "provision_warp", fake_provision)
    monkeypatch.setattr(cli_mod, "_euid", lambda: 0)
    monkeypatch.setattr(
        engine_mod.UplinkEngine,
        "apply",
        lambda self: {"status": "applied", "kind": "wireguard", "name": "warp", "interface": "wyrmup0"},
    )
    rc = cmd_uplink(
        SimpleNamespace(
            config=str(config_path), action="up", file=None,
            import_file=None, name=None, auth_file=None, json=False,
        )
    )
    assert rc == 0
    assert called["name"] == "warp"
    assert Config.load(config_path).uplink.enabled is True


def test_cli_status_permission_error_reports_root_only(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    from wyrm_vpn.cli import cmd_uplink
    from wyrm_vpn.store import UplinkStore

    config_path = tmp_path / "config.json"
    _config(tmp_path).save(config_path)
    monkeypatch.setattr(
        UplinkStore,
        "status",
        lambda self: (_ for _ in ()).throw(PermissionError(13, "Permission denied")),
    )
    rc = cmd_uplink(SimpleNamespace(config=str(config_path), action="status", json=False))
    assert rc == 2
    assert "root-only" in capsys.readouterr().err


def test_cli_up_reports_wireguard_runtime_error(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    from wyrm.wireguard_runtime import WireguardRuntimeError
    from wyrm_vpn import cli as cli_mod
    from wyrm_vpn.cli import cmd_uplink

    config_path = tmp_path / "config.json"
    _config(tmp_path).save(config_path)
    monkeypatch.setattr(cli_mod, "_euid", lambda: 0)
    import wyrm.wireguard_runtime as wrt

    monkeypatch.setattr(
        wrt,
        "ensure_wireguard",
        lambda **k: (_ for _ in ()).throw(WireguardRuntimeError("WireGuard runtime is unavailable")),
    )
    rc = cmd_uplink(
        SimpleNamespace(
            config=str(config_path), action="up", file=None,
            import_file=None, name=None, auth_file=None, json=False,
        )
    )
    assert rc == 2
    assert "unavailable" in capsys.readouterr().err


def test_preshared_key_is_stored_separately_and_rendered(tmp_path, monkeypatch):
    monkeypatch.setattr(uplink.socket, "getaddrinfo", lambda *a, **k: [])
    psk = base64.b64encode(b"c" * 32).decode()
    text = SAMPLE.replace("Endpoint =", f"PresharedKey = {psk}\nEndpoint =")
    store = _store(tmp_path)
    store.import_config(text, name="psk")
    assert psk not in store.index.read_text()
    assert store.read_private_key("psk") == PRIVATE
    assert store.read_keys("psk") == (PRIVATE, psk)
    rendered = uplink.render_config(
        private_key=PRIVATE,
        public_key=PUBLIC,
        endpoint="engage.example.net:2408",
        allowed_ips=["0.0.0.0/0"],
        fwmark=0x574D,
        preshared_key=psk,
    )
    assert f"PresharedKey = {psk}" in rendered


def test_secure_uplink_dir_rejects_symlink_and_writable_parent(tmp_path, monkeypatch):
    import os as _os

    monkeypatch.setattr(uplink.socket, "getaddrinfo", lambda *a, **k: [])
    cfg = _config(tmp_path)
    base = uplink.uplink_base(cfg)
    base.parent.mkdir(parents=True, exist_ok=True)
    target = tmp_path / "elsewhere"
    target.mkdir()
    base.symlink_to(target, target_is_directory=True)
    store = uplink.UplinkStore(cfg)
    with pytest.raises(uplink.UplinkError, match="symlink|real directory"):
        store.import_config(SAMPLE, name="one")
    base.unlink()

    cfg2 = Config(
        state_dir=str(tmp_path / "open-parent" / "state"),
        spool_dir=str(tmp_path / "spool"),
        alert_file=str(tmp_path / "a"),
    )
    (tmp_path / "open-parent").mkdir(mode=0o777)
    _os.chmod(tmp_path / "open-parent", 0o777)
    with pytest.raises(uplink.UplinkError, match="group/world writable"):
        uplink.UplinkStore(cfg2).import_config(SAMPLE, name="two")


def test_cli_reconcile_and_warp_actions(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    from wyrm_vpn import cli as cli_mod
    from wyrm_vpn import engine as engine_mod
    from wyrm_vpn import warp as warp_mod
    from wyrm_vpn.cli import cmd_uplink

    config_path = tmp_path / "config.json"
    _config(tmp_path).save(config_path)
    monkeypatch.setattr(engine_mod.UplinkEngine, "reconcile", lambda self: {"status": "ok", "state": "up"})
    assert cmd_uplink(SimpleNamespace(config=str(config_path), action="reconcile", json=True)) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "ok"

    monkeypatch.setattr(cli_mod, "_euid", lambda: 0)
    import wyrm.wireguard_runtime as wrt

    monkeypatch.setattr(wrt, "ensure_wireguard", lambda **k: {"available": True})
    def fake_provision(store, name="warp", refresh=False):
        store.import_config(SAMPLE, name=name, provider="cloudflare-warp")
        return {"name": name, "provider": "cloudflare-warp"}

    monkeypatch.setattr(warp_mod, "provision_warp", fake_provision)
    assert cmd_uplink(SimpleNamespace(config=str(config_path), action="warp", warp_action="refresh", name=None, json=True)) == 0
    assert json.loads(capsys.readouterr().out)["name"] == "warp"
    monkeypatch.setattr(warp_mod, "delete_warp", lambda store, name="warp": {"status": "deleted", "name": name})
    assert cmd_uplink(SimpleNamespace(config=str(config_path), action="warp", warp_action="delete", name=None, json=True)) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "deleted"


def test_ensure_uplink_profile_provisions_warp_by_default(tmp_path, monkeypatch):
    from wyrm_vpn import cli as cli_mod
    from wyrm_vpn import warp as warp_mod

    monkeypatch.setattr(uplink.socket, "getaddrinfo", lambda *a, **k: [])
    cfg = _config(tmp_path)
    import wyrm.wireguard_runtime as wrt

    monkeypatch.setattr(wrt, "ensure_wireguard", lambda **k: {"available": True})
    calls = {}

    def fake_provision(store, *, name="warp", refresh=False):
        calls.update(name=name, refresh=refresh)
        store.import_config(SAMPLE, name=name, provider="cloudflare-warp")
        return store.selected()

    monkeypatch.setattr(warp_mod, "provision_warp", fake_provision)
    result = cli_mod.ensure_uplink_profile(cfg)
    assert result["name"] == "warp"
    assert calls == {"name": "warp", "refresh": False}


def test_ensure_uplink_profile_reuses_selected_profile(tmp_path, monkeypatch):
    from wyrm_vpn import cli as cli_mod
    from wyrm_vpn import warp as warp_mod

    monkeypatch.setattr(uplink.socket, "getaddrinfo", lambda *a, **k: [])
    cfg = _config(tmp_path)
    store = uplink.UplinkStore(cfg)
    store.import_config(SAMPLE, name="existing")
    store.use("existing")
    monkeypatch.setattr(
        warp_mod,
        "provision_warp",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not provision WARP")),
    )
    result = cli_mod.ensure_uplink_profile(cfg)
    assert result["name"] == "existing"


def test_ensure_uplink_profile_refresh_warp_provisions_fresh(tmp_path, monkeypatch):
    from wyrm_vpn import cli as cli_mod
    from wyrm_vpn import warp as warp_mod

    monkeypatch.setattr(uplink.socket, "getaddrinfo", lambda *a, **k: [])
    cfg = _config(tmp_path)
    store = uplink.UplinkStore(cfg)
    store.import_config(SAMPLE, name="warp", provider="cloudflare-warp")
    store.use("warp")
    import wyrm.wireguard_runtime as wrt

    monkeypatch.setattr(wrt, "ensure_wireguard", lambda **k: {"available": True})
    calls = {}

    def fake_provision(store, *, name="warp", refresh=False):
        calls.update(name=name, refresh=refresh)
        return store.selected()

    monkeypatch.setattr(warp_mod, "provision_warp", fake_provision)
    result = cli_mod.ensure_uplink_profile(cfg, refresh_warp=True)
    assert result["name"] == "warp"
    assert calls == {"name": "warp", "refresh": True}


def test_ensure_uplink_profile_imports_explicit_profile(tmp_path, monkeypatch):
    from wyrm_vpn import cli as cli_mod
    from wyrm_vpn import warp as warp_mod

    monkeypatch.setattr(uplink.socket, "getaddrinfo", lambda *a, **k: [])
    cfg = _config(tmp_path)
    source = tmp_path / "explicit.conf"
    source.write_text(SAMPLE)
    import wyrm.wireguard_runtime as wrt

    monkeypatch.setattr(wrt, "ensure_wireguard", lambda **k: {"available": True})
    monkeypatch.setattr(
        warp_mod,
        "provision_warp",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not provision WARP")),
    )
    result = cli_mod.ensure_uplink_profile(cfg, profile_file=str(source))
    assert result["name"] == "explicit"
    assert uplink.UplinkStore(cfg).selected()["name"] == "explicit"
