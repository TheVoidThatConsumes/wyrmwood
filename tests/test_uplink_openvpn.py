from __future__ import annotations

import stat
from pathlib import Path

import pytest

from wyrm.config import Config
from wyrm_uplink.openvpn import OpenVpnStore, parse_ovpn, render_ovpn
from wyrm_uplink.uplink import UplinkError

OVPN = """client
dev tun
proto udp
remote 203.0.113.5 1194
resolv-retry infinite
nobind
persist-key
cipher AES-256-GCM
auth SHA512
auth-nocache
verb 3
remote-cert-tls server
tls-client
auth-user-pass
<ca>
-----BEGIN CERTIFICATE-----
AAAA
-----END CERTIFICATE-----
</ca>
"""


def test_parse_and_render_ovpn_strips_hooks(tmp_path):
    parsed = parse_ovpn(OVPN, tmp_path)
    auth = tmp_path / "auth.txt"
    auth.write_text("user\npass\n")
    auth.chmod(0o600)
    target = tmp_path / "out"
    cfg_path = render_ovpn(parsed, target_dir=target, interface="wyrmup0", auth_file=auth)
    text = cfg_path.read_text()
    assert "dev wyrmup0" in text
    assert "route-nopull" in text
    assert "pull-filter ignore \"route\"" in text
    assert "auth-user-pass " in text
    assert "<ca>" in text
    assert "script-security" not in text
    assert "up " not in text
    assert stat.S_IMODE(cfg_path.stat().st_mode) == 0o600
    assert stat.S_IMODE((target / "auth.txt").stat().st_mode) == 0o600


def test_parse_rejects_hooks_and_unknown(tmp_path):
    for line in (
        "up /tmp/x",
        "down /tmp/x",
        "plugin evil.so",
        "script-security 2",
        "management 127.0.0.1 7505",
        "log-append /tmp/x",
        "writable",
        "unknown-directive 1",
    ):
        with pytest.raises(UplinkError):
            parse_ovpn(OVPN + line + "\n", tmp_path)


def test_parse_rejects_traversal_and_bad_values(tmp_path):
    with pytest.raises(UplinkError):
        parse_ovpn(OVPN.replace("dev tun", "dev tap"), tmp_path)
    with pytest.raises(UplinkError):
        parse_ovpn(OVPN.replace("remote-cert-tls server", "remote-cert-tls client"), tmp_path)
    with pytest.raises(UplinkError):
        parse_ovpn(OVPN + "ca ../outside.pem\n", tmp_path)
    bad = tmp_path / "cert.pem"
    bad.write_text("x")
    link = tmp_path / "link.pem"
    link.symlink_to(bad)
    with pytest.raises(UplinkError):
        parse_ovpn(OVPN + "ca link.pem\n", tmp_path)


def test_openvpn_store_import_and_remove(tmp_path):
    cfg = Config(state_dir=str(tmp_path / "state"), spool_dir=str(tmp_path / "s"), alert_file=str(tmp_path / "a"))
    store = OpenVpnStore(cfg)
    auth = tmp_path / "auth.txt"
    auth.write_text("u\np\n")
    auth.chmod(0o600)
    rec = store.import_profile(OVPN, name="proton", base_dir=tmp_path, auth_file=auth, provider="protonvpn")
    assert rec["kind"] == "openvpn"
    assert rec["provider"] == "protonvpn"
    assert store.selected()["name"] == "proton"
    assert store.config_path(rec).is_file()
    with pytest.raises(UplinkError, match="already exists"):
        store.import_profile(OVPN, name="proton", base_dir=tmp_path, auth_file=auth)
    assert store.remove("proton") is True
    assert store.selected() is None
