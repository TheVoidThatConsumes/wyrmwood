from __future__ import annotations

import hashlib
import plistlib
import ssl
import stat
from datetime import datetime, timedelta, timezone

import pytest

from wyrm_vpn import profiles
from wyrm_vpn.profiles import ProfileError, ProfileStore, ikev2_psk_mobileconfig

# Self-signed test CA (CN=Wyrmwood Test CA, not trusted anywhere).
TEST_CA_PEM = """\
-----BEGIN CERTIFICATE-----
MIIDGTCCAgGgAwIBAgIUaKmzHwDtN1TTCZ3eAsfjno7k/b8wDQYJKoZIhvcNAQEL
BQAwGzEZMBcGA1UEAwwQV3lybXdvb2QgVGVzdCBDQTAgFw0yNjEyMjExMjUyMjda
GA8yMTI2MTEyNzEyNTIyN1owGzEZMBcGA1UEAwwQV3lybXdvb2QgVGVzdCBDQTCC
ASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAI7otKtGQ0zOrWO8UsbCQkrk
7o9vr6Gm+CvZJSIl8hFGDQnauzyog5qLR3TmSqxIyIpf6ljG4LQTXUs4XQ6tZDQA
FvI4XuLTE2AfQdTtVoLU6YF8KPSBBuPKW16s2LhtWWOztGq0/Ygn6IbZ5CWOeigj
MF96oDkpDa72ttDqQHtb7gshmhhSZQSc4ZgTNgoPM6+rHJW7WO9O3X36MUhiGT2B
L6/XL3jTZFMlOq/MHfY1p6WI2rXN0n323dy6lX+Le3rLbU4Vt8awNr9tuw8CSqux
Ze5LpZQMPYyB72DrQwvFhDsVoGRNZxVgCtpNVbz4Btq8iCM7Ib6HDsmo/pL7Wo8C
AwEAAaNTMFEwHQYDVR0OBBYEFIX0JSH4njk7h3As9mTe+sl2g5XmMB8GA1UdIwQY
MBaAFIX0JSH4njk7h3As9mTe+sl2g5XmMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZI
hvcNAQELBQADggEBAF8VtWgpMaPRpaWuPcyApqdmAj1W+QzpRXPAtQtcuwI4+EFH
tXxb/lJ8GvGsjaeQzJEh2rXiWVByoq8tEE6eO/kTd6Nh2XHEvIm5IuePS0rMB17Q
g2+o1dYp+ikQV6Y+o/agPngtu6tPQOvmDClrPZ1dPvZtutIy/RsRfCoSK1H03U7J
cthpMedthwR4h66QJucOF90zj+ih6Q/qIKZCuR403Ggf4FbdXwGUd9Y27L/R+hz2
kEmcDox4Zigd7yXueO39WKPuol8HkKG60JhrWwh7Vw4JHoLc7R8zICx2Sf4IL73H
yRDKlzSV2BKMeXvgPJK8aah/KGpU+9RsRd2yz4M=
-----END CERTIFICATE-----
"""


def test_issue_consume_is_one_time_and_secret_free(tmp_path):
    store = ProfileStore(tmp_path / "profiles")
    profile = store.issue(
        name="tablet",
        kind="ikev2-psk",
        endpoint="sensor.lan",
        payload=b"secret payload",
        ttl_seconds=3600,
    )
    listed = store.list()
    assert listed[0]["id"] == profile.id
    assert "payload" not in listed[0]
    assert "secret" not in str(listed)
    artifact = store.artifact_path(profile.id)
    assert stat.S_IMODE(artifact.stat().st_mode) == 0o600
    assert store.consume(profile.id) == b"secret payload"
    with pytest.raises(ProfileError):
        store.consume(profile.id)
    assert not artifact.exists()


def test_profile_revision_is_not_a_hash_of_the_secret_payload(tmp_path):
    store = ProfileStore(tmp_path / "profiles")
    profile = store.issue(
        name="tablet",
        kind="ikev2-psk",
        endpoint="sensor.lan",
        payload=b"TOP-SECRET-PSK",
    )
    assert profile.revision != hashlib.sha256(b"TOP-SECRET-PSK").hexdigest()
    assert "TOP-SECRET" not in profile.revision


def test_revoke_removes_artifact_and_blocks_download(tmp_path):
    store = ProfileStore(tmp_path / "profiles")
    profile = store.issue(
        name="tablet",
        kind="ikev2-psk",
        endpoint="sensor.lan",
        payload=b"x",
    )
    store.revoke(profile.id)
    assert not store.artifact_path(profile.id).exists()
    with pytest.raises(ProfileError):
        store.consume(profile.id)


def test_expired_profile_cannot_be_consumed(tmp_path, monkeypatch):
    store = ProfileStore(tmp_path / "profiles")
    profile = store.issue(
        name="tablet",
        kind="ikev2-psk",
        endpoint="sensor.lan",
        payload=b"x",
        ttl_seconds=60,
    )
    future = datetime.now(timezone.utc) + timedelta(hours=2)
    monkeypatch.setattr(profiles, "_now", lambda: future)
    with pytest.raises(ProfileError):
        store.consume(profile.id)


def test_ikev2_mobileconfig_contains_endpoint_and_psk():
    payload = ikev2_psk_mobileconfig(
        endpoint="sensor.lan", psk="test-psk", name="tablet"
    )
    parsed = plistlib.loads(payload)
    assert parsed["PayloadType"] == "Configuration"
    content = parsed["PayloadContent"][0]
    assert content["VPNType"] == "IKEv2"
    assert content["IKEv2"]["RemoteAddress"] == "sensor.lan"
    assert content["IKEv2"]["AuthenticationMethod"] == "SharedSecret"
    assert content["IKEv2"]["SharedSecret"] == b"test-psk"


def test_ikev2_mobileconfig_embeds_ca_payload():
    payload = ikev2_psk_mobileconfig(
        endpoint="sensor.lan", psk="test-psk", name="tablet", ca_pem=TEST_CA_PEM
    )
    parsed = plistlib.loads(payload)
    contents = parsed["PayloadContent"]
    assert len(contents) == 2
    assert contents[0]["PayloadType"] == "com.apple.vpn.managed"
    ca = contents[1]
    assert ca["PayloadType"] == "com.apple.security.root"
    assert ca["PayloadContent"] == ssl.PEM_cert_to_DER_cert(TEST_CA_PEM)
    assert ca["PayloadCertificateFileName"] == "wyrmwood-ca.crt"


def test_ikev2_mobileconfig_without_ca_has_one_payload():
    payload = ikev2_psk_mobileconfig(
        endpoint="sensor.lan", psk="test-psk", name="tablet"
    )
    assert len(plistlib.loads(payload)["PayloadContent"]) == 1


def test_ikev2_mobileconfig_rejects_invalid_ca():
    with pytest.raises(ProfileError, match="invalid CA"):
        ikev2_psk_mobileconfig(
            endpoint="sensor.lan",
            psk="test-psk",
            name="tablet",
            ca_pem="not a certificate",
        )


def test_configured_profile_passes_configured_ca(tmp_path):
    from wyrm.config import Config

    ca_path = tmp_path / "ca.pem"
    ca_path.write_text(TEST_CA_PEM, encoding="utf-8")
    cfg = Config(
        state_dir=str(tmp_path / "state"),
        spool_dir=str(tmp_path / "spool"),
    )
    cfg.vpn.provider = "strongswan"
    cfg.vpn.endpoint_name = "sensor.lan"
    cfg.vpn.strongswan.ca_file = str(ca_path)
    payload, _ = profiles.build_configured_profile(cfg, "tablet", "ikev2-psk")
    contents = plistlib.loads(payload)["PayloadContent"]
    assert [c["PayloadType"] for c in contents] == [
        "com.apple.vpn.managed",
        "com.apple.security.root",
    ]
    assert contents[1]["PayloadContent"] == ssl.PEM_cert_to_DER_cert(TEST_CA_PEM)


def test_unknown_kind_and_empty_payload_rejected(tmp_path):
    store = ProfileStore(tmp_path / "profiles")
    with pytest.raises(ProfileError):
        store.issue(
            name="tablet", kind="bogus", endpoint="sensor.lan", payload=b"x"
        )
    with pytest.raises(ProfileError):
        store.issue(
            name="tablet", kind="ikev2-psk", endpoint="sensor.lan", payload=b""
        )


def test_cli_profile_issue_does_not_print_secret(tmp_path, monkeypatch, capsys):
    import json
    from types import SimpleNamespace

    from wyrm_vpn import cli as cli_module
    from wyrm.config import Config

    path = tmp_path / "config.json"
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.vpn.endpoint_name = "sensor.lan"
    cfg.vpn.provider = "strongswan"
    cfg.save(path)
    monkeypatch.setattr(cli_module, "is_root", lambda: True)
    monkeypatch.setattr(
        "wyrm_vpn.vpn.StrongSwanProvider._resolve_psk_secret",
        lambda self: "TOP-SECRET-PSK",
    )
    rc = cli_module.cmd_vpn(
        SimpleNamespace(
            action="profile",
            profile_action="issue",
            config=str(path),
            name="tablet",
            kind="ikev2-psk",
            ttl=3600,
        )
    )
    assert rc == 0
    output = capsys.readouterr().out
    assert "TOP-SECRET-PSK" not in output
    assert "sensor.lan" in output
    store = tmp_path / "state" / "vpn-profiles"
    assert (store / "profiles.json").is_file()
    assert list(store.glob("*.profile"))


def test_cli_profile_issue_uses_auto_mdns_endpoint(tmp_path, monkeypatch, capsys):
    from types import SimpleNamespace

    from wyrm_vpn import cli as cli_module
    from wyrm.config import Config

    path = tmp_path / "config.json"
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.vpn.provider = "strongswan"
    cfg.save(path)
    monkeypatch.setattr(cli_module, "is_root", lambda: True)
    monkeypatch.setattr(
        "wyrm_vpn.vpn.StrongSwanProvider._resolve_psk_secret",
        lambda self: "TOP-SECRET-PSK",
    )
    rc = cli_module.cmd_vpn(
        SimpleNamespace(
            action="profile",
            profile_action="issue",
            config=str(path),
            name="tablet",
            kind="ikev2-psk",
            ttl=3600,
        )
    )
    assert rc == 0
    output = capsys.readouterr().out
    assert ".local" in output
    assert "TOP-SECRET-PSK" not in output


def test_rotate_revokes_old_and_issues_new_artifact(tmp_path):
    store = ProfileStore(tmp_path / "profiles")
    old = store.issue(
        name="tablet",
        kind="ikev2-psk",
        endpoint="sensor.lan",
        payload=b"old",
    )
    new = store.rotate(old.id, b"new")
    assert new.id != old.id
    old_meta = next(p for p in store.list() if p["id"] == old.id)
    assert old_meta["revoked"] is True
    assert old_meta["rotated_to"] == new.id
    assert not store.artifact_path(old.id).exists()
    with pytest.raises(ProfileError):
        store.consume(old.id)
    assert store.consume(new.id) == b"new"


def _android_config(tmp_path):
    from wyrm.config import Config

    cfg = Config(
        state_dir=str(tmp_path / "state"),
        spool_dir=str(tmp_path / "spool"),
    )
    cfg.vpn.provider = "strongswan"
    cfg.vpn.enabled = True
    cfg.vpn.endpoint_name = "wyrm.local"
    cfg.vpn.strongswan.config_dir = str(tmp_path / "swanctl")
    return cfg


def test_android_psk_sheet_uses_lan_ip_and_profile_identity(tmp_path, monkeypatch):
    from wyrm_vpn import ike_peers
    from wyrm_vpn import vpn as vpn_mod

    monkeypatch.setattr(vpn_mod, "lan_ip", lambda: "192.168.1.215")
    cfg = _android_config(tmp_path)
    payload, endpoint = profiles.build_configured_profile(
        cfg, "tablet", "ikev2-psk-android"
    )
    text = payload.decode()
    assert endpoint == "192.168.1.215"
    assert "Server: 192.168.1.215" in text
    assert "IPsec identifier: tablet" in text
    assert "wyrm.local" not in text
    peer = ike_peers.load(cfg)["tablet"]
    assert f"PSK: {peer['secret']}" in text
    assert len(ike_peers.load(cfg)) == 1


def test_android_psk_reuses_existing_tablet_secret_without_rotation(
    tmp_path, monkeypatch
):
    from wyrm_vpn import ike_peers
    from wyrm_vpn import vpn as vpn_mod

    monkeypatch.setattr(vpn_mod, "lan_ip", lambda: "192.168.1.215")
    cfg = _android_config(tmp_path)
    for name, secret in (("tablet", "a" * 32), ("other", "b" * 32)):
        ike_peers.upsert(cfg, name, secret)
    first, _ = profiles.build_configured_profile(cfg, "tablet", "ikev2-psk-android")
    second, _ = profiles.build_configured_profile(cfg, "tablet", "ikev2-psk-android")
    peers = ike_peers.load(cfg)
    assert peers["tablet"]["secret"] == "a" * 32
    assert peers["other"]["secret"] == "b" * 32
    assert first == second
    assert b"PSK: " + b"a" * 32 in first
    rotated, _ = profiles.build_configured_profile(
        cfg, "tablet", "ikev2-psk-android", rotate_secret=True
    )
    assert ike_peers.load(cfg)["tablet"]["secret"] != "a" * 32
    assert rotated != first


def test_android_psk_requires_a_lan_address(tmp_path, monkeypatch):
    from wyrm_vpn import vpn as vpn_mod

    monkeypatch.setattr(vpn_mod, "lan_ip", lambda: None)
    cfg = _android_config(tmp_path)
    with pytest.raises(ProfileError, match="no LAN IPv4"):
        profiles.build_configured_profile(cfg, "tablet", "ikev2-psk-android")


def test_android_psk_is_text_and_not_an_apple_profile():
    from wyrm_ids import control

    assert control.CONTENT_TYPES["ikev2-psk-android"] == "text/plain; charset=utf-8"
    assert control.EXTENSIONS["ikev2-psk-android"] == ".txt"


def test_android_psk_uses_configured_endpoint_override(tmp_path, monkeypatch):
    from wyrm_vpn import vpn as vpn_mod

    monkeypatch.setattr(vpn_mod, "lan_ip", lambda: "192.168.1.215")
    cfg = _android_config(tmp_path)
    cfg.vpn.android_endpoint = "192.168.1.50"
    payload, endpoint = profiles.build_configured_profile(
        cfg, "tablet", "ikev2-psk-android"
    )
    assert endpoint == "192.168.1.50"
    assert "Server: 192.168.1.50" in payload.decode()


def test_android_psk_refuses_dot_local_endpoint(tmp_path, monkeypatch):
    from wyrm_vpn import vpn as vpn_mod

    monkeypatch.setattr(vpn_mod, "lan_ip", lambda: "192.168.1.215")
    cfg = _android_config(tmp_path)
    cfg.vpn.android_endpoint = "wyrm.local"
    with pytest.raises(ProfileError, match="cannot resolve"):
        profiles.build_configured_profile(cfg, "tablet", "ikev2-psk-android")


def _test_ca(tmp_path) -> "object":
    import subprocess

    cert = tmp_path / "ca.crt"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ed25519", "-nodes",
            "-keyout", str(tmp_path / "ca.key"), "-out", str(cert),
            "-days", "1", "-subj", "/CN=Wyrmwood Test CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
        ],
        check=True,
        capture_output=True,
    )
    return cert


def test_ikev2_mobileconfig_embeds_the_ca_as_der(tmp_path):
    import ssl

    pem = _test_ca(tmp_path).read_text()
    payload = ikev2_psk_mobileconfig(
        endpoint="sensor.lan", psk="test-psk", name="tablet", ca_pem=pem
    )
    contents = plistlib.loads(payload)["PayloadContent"]
    assert [item["PayloadType"] for item in contents] == [
        "com.apple.vpn.managed",
        "com.apple.security.root",
    ]
    assert contents[1]["PayloadContent"] == ssl.PEM_cert_to_DER_cert(pem)


def test_ikev2_mobileconfig_rejects_an_invalid_ca():
    with pytest.raises(ProfileError, match="invalid CA certificate"):
        ikev2_psk_mobileconfig(
            endpoint="sensor.lan", psk="test-psk", name="tablet", ca_pem="not a pem"
        )


def test_configured_ios_profile_embeds_the_configured_ca(tmp_path):
    import ssl
    from wyrm.config import Config

    ca = _test_ca(tmp_path)
    cfg = Config(
        state_dir=str(tmp_path / "state"), spool_dir=str(tmp_path / "spool")
    )
    cfg.vpn.provider = "strongswan"
    cfg.vpn.enabled = True
    cfg.vpn.endpoint_name = "wyrm.local"
    cfg.vpn.strongswan.config_dir = str(tmp_path / "swanctl")
    cfg.vpn.strongswan.ca_file = str(ca)
    payload, _ = profiles.build_configured_profile(cfg, "tablet", "ikev2-psk")
    contents = plistlib.loads(payload)["PayloadContent"]
    assert len(contents) == 2
    assert contents[1]["PayloadContent"] == ssl.PEM_cert_to_DER_cert(
        ca.read_text()
    )
