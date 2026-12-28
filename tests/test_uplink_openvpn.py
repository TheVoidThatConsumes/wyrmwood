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


def test_parse_ovpn_imports_dhcp_dns_metadata_without_rendering(tmp_path):
    text = OVPN.replace("verb 3\n", "verb 3\ndhcp-option DNS 1.1.1.1 2606:4700:4700::1111\n")
    parsed = parse_ovpn(text, tmp_path)
    assert parsed["dns"] == ["1.1.1.1", "2606:4700:4700::1111"]
    assert not any(d[0] == "dhcp-option" for d in parsed["directives"])
    auth = tmp_path / "auth.txt"
    auth.write_text("user\npass\n")
    auth.chmod(0o600)
    rendered = render_ovpn(
        parsed, target_dir=tmp_path / "out", interface="wyrmup0", auth_file=auth
    ).read_text()
    assert not any(line.startswith("dhcp-option") for line in rendered.splitlines())
    cfg = Config(
        state_dir=str(tmp_path / "state"),
        spool_dir=str(tmp_path / "s"),
        alert_file=str(tmp_path / "a"),
    )
    store = OpenVpnStore(cfg)
    rec = store.import_profile(text, name="proton", base_dir=tmp_path, auth_file=auth)
    assert rec["dns"] == ["1.1.1.1", "2606:4700:4700::1111"]
    for bad in (
        "dhcp-option DOMAIN example.com",
        "dhcp-option DNS not-an-ip",
        "dhcp-option DNS 127.0.0.1",
    ):
        with pytest.raises(UplinkError):
            parse_ovpn(OVPN + bad + "\n", tmp_path)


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


def test_parser_requires_server_cert_policy_and_rejects_weak_crypto(tmp_path):
    with pytest.raises(UplinkError, match="remote-cert-tls"):
        parse_ovpn(OVPN.replace("remote-cert-tls server\n", ""), tmp_path)
    for old, new, message in (
        ("cipher AES-256-GCM", "cipher BF-CBC", "weak"),
        ("auth SHA512", "auth MD5", "weak"),
        ("auth SHA512", "auth SHA1", "weak"),
        ("remote-cert-tls server", "remote-cert-tls server\ntls-version-min 1.0", "1.2"),
    ):
        with pytest.raises(UplinkError, match=message):
            parse_ovpn(OVPN.replace(old, new), tmp_path)


def test_parser_rejects_duplicate_material_and_tls_crypt_v2_supported(tmp_path):
    text = OVPN.replace("</ca>", "</ca>\n<ca>\nX\n</ca>")
    with pytest.raises(UplinkError, match="both inline|duplicate"):
        parse_ovpn(text, tmp_path)
    v2 = OVPN.replace("<ca>", "tls-crypt-v2 client.key\n<ca>")
    (tmp_path / "client.key").write_text("key")
    parsed = parse_ovpn(v2, tmp_path)
    assert "tls-crypt-v2" in parsed["files"]


def test_verify_config_detects_tamper_and_traversal_and_auth_symlink(tmp_path):
    from wyrm_uplink.openvpn import OpenVpnStore

    cfg = Config(state_dir=str(tmp_path / "state"), spool_dir=str(tmp_path / "s"), alert_file=str(tmp_path / "a"))
    store = OpenVpnStore(cfg)
    auth = tmp_path / "auth.txt"
    auth.write_text("u\np\n")
    auth.chmod(0o600)
    rec = store.import_profile(OVPN, name="proton", base_dir=tmp_path, auth_file=auth)
    path = store.verify_config(rec)
    path.write_text(path.read_text() + "\n# tamper\n")
    with pytest.raises(UplinkError, match="integrity"):
        store.verify_config(rec)
    rec2 = dict(rec)
    rec2["config"] = "../escape.ovpn"
    with pytest.raises(UplinkError, match="escapes"):
        store.config_path(rec2)

    auth_link = tmp_path / "auth-link"
    auth_link.symlink_to(auth)
    with pytest.raises(UplinkError, match="regular|unavailable"):
        store.import_profile(OVPN, name="other", base_dir=tmp_path, auth_file=auth_link)


def test_file_based_ca_and_cert_are_accepted_and_confined(tmp_path):
    (tmp_path / "ca.crt").write_text("-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n")
    (tmp_path / "client.crt").write_text("cert")
    (tmp_path / "client.key").write_text("key")
    text = OVPN.split("<ca>")[0] + "ca ca.crt\ncert client.crt\nkey client.key\n"
    parsed = parse_ovpn(text, tmp_path)
    assert set(parsed["files"]) == {"ca", "cert", "key"}
    assert parsed["directives"]
