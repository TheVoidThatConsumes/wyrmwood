from __future__ import annotations

import base64
import json
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from wyrm.config import Config
from wyrm_uplink import uplink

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
        "PresharedKey = " + PUBLIC,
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
    endpoint = store.import_config(SAMPLE, name="de-fra-1", country="de")
    assert endpoint.country == "DE"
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


def test_country_selection_is_sticky_and_sorted(tmp_path, monkeypatch):
    monkeypatch.setattr(uplink.socket, "getaddrinfo", lambda *a, **k: [])
    store = _store(tmp_path)
    store.import_config(SAMPLE, name="us-1", country="US")
    store.import_config(SAMPLE, name="de-1", country="DE")
    store.import_config(SAMPLE, name="de-2", country="DE")
    assert [row["name"] for row in store.list()] == ["de-1", "de-2", "us-1"]
    store.use("de-2")
    assert store.use_country("DE")["name"] == "de-2"   # stays if already in country
    assert store.use_country("US")["name"] == "us-1"
    assert store.use_country("DE")["name"] == "de-1"   # first of the country
    with pytest.raises(uplink.UplinkError, match="no uplink endpoint"):
        store.use_country("FR")


def test_remove_deletes_key_and_clears_selection(tmp_path, monkeypatch):
    monkeypatch.setattr(uplink.socket, "getaddrinfo", lambda *a, **k: [])
    store = _store(tmp_path)
    store.import_config(SAMPLE, name="one")
    assert store.remove("one") is True
    assert store.remove("one") is False
    assert not (store.keys / "one.key").exists()
    assert store.selected() is None


def test_status_counts_by_country(tmp_path, monkeypatch):
    monkeypatch.setattr(uplink.socket, "getaddrinfo", lambda *a, **k: [])
    store = _store(tmp_path)
    store.import_config(SAMPLE, name="de-1", country="DE")
    store.import_config(SAMPLE, name="us-1", country="US")
    data = store.status()
    assert data["counts_by_country"] == {"DE": 1, "US": 1}
    assert data["selected"]["name"] == "de-1"


def test_cli_registers_uplink_commands():
    from wyrm.cli import build_parser

    parser = build_parser()
    assert parser.parse_args(["uplink"]).action == "status"
    assert parser.parse_args(["uplink", "list"]).action == "list"
    args = parser.parse_args(["uplink", "import", "wg0.conf", "--country", "DE"])
    assert args.file == "wg0.conf" and args.country == "DE"


def test_cli_import_and_list(tmp_path, monkeypatch, capsys):
    from wyrm_uplink.cli import cmd_uplink

    source = tmp_path / "de-fra.conf"
    source.write_text(SAMPLE)
    config_path = tmp_path / "config.json"
    _config(tmp_path).save(config_path)
    monkeypatch.setattr(uplink.socket, "getaddrinfo", lambda *a, **k: [])
    rc = cmd_uplink(
        SimpleNamespace(
            config=str(config_path), action="import", file=str(source),
            name=None, country="DE", provider=None, json=False,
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
