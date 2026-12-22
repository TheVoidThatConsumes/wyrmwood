from __future__ import annotations

import json
import stat
from types import SimpleNamespace

import pytest

from wyrm_ids import router


def test_default_router_host_is_the_default_gateway(monkeypatch):
    monkeypatch.setattr(
        router.subprocess,
        "run",
        lambda *a, **k: SimpleNamespace(
            returncode=0, stdout="default via 192.168.1.1 dev eth0\n", stderr=""
        ),
    )
    assert router.default_router_host() == "192.168.1.1"


def test_default_router_host_without_a_default_route(monkeypatch):
    monkeypatch.setattr(
        router.subprocess,
        "run",
        lambda *a, **k: SimpleNamespace(returncode=0, stdout="", stderr=""),
    )
    assert router.default_router_host() == ""


def test_remote_uses_root_and_reports_ssh_errors(monkeypatch):
    calls = []

    def ok(argv, **kwargs):
        calls.append(argv)
        return SimpleNamespace(returncode=0, stdout="token\n", stderr="")

    monkeypatch.setattr(router.subprocess, "run", ok)
    assert router.fetch_token("192.168.1.1") == "token"
    assert calls[0][-2] == "root@192.168.1.1"

    def refused(argv, **kwargs):
        return SimpleNamespace(
            returncode=255, stdout="", stderr="ssh: connect refused\n"
        )

    monkeypatch.setattr(router.subprocess, "run", refused)
    with pytest.raises(router.PairingError, match="connect refused"):
        router.fetch_token("192.168.1.1")


def test_fetch_token_refuses_an_empty_agent(monkeypatch):
    monkeypatch.setattr(
        router,
        "_remote",
        lambda host, command: "\n",
    )
    with pytest.raises(router.PairingError, match="install the router agent"):
        router.fetch_token("192.168.1.1")


def test_pair_wires_oculi_token_ca_and_actions(tmp_path, monkeypatch):
    oculi = tmp_path / "server.json"
    oculi.write_text(json.dumps({"wyrm": {"enabled": True}}), encoding="utf-8")
    monkeypatch.setattr(router, "fetch_token", lambda host: "secret-token")
    monkeypatch.setattr(
        router,
        "fetch_ca",
        lambda host: b"-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n",
    )
    seen = {}

    def capabilities(base_url, token, cafile):
        seen.update(base_url=base_url, token=token, cafile=cafile)
        return {"ok": True, "capabilities": ["block", "unblock"]}

    monkeypatch.setattr(router, "capabilities", capabilities)
    monkeypatch.setattr(router, "_owner", lambda path: (1234, 5678))

    result = router.pair("root@192.168.1.1", oculi_config=str(oculi))

    data = json.loads(oculi.read_text(encoding="utf-8"))
    wyrm = data["wyrm"]
    assert wyrm["enabled"] is True
    assert wyrm["actions_base_url"] == (
        "https://192.168.1.1/cgi-bin/wyrm-router/actions"
    )
    token_file = tmp_path / "wyrm-router.token"
    ca_file = tmp_path / "wyrm-router-ca.pem"
    assert wyrm["actions_token_file"] == str(token_file)
    assert wyrm["cafile"] == str(ca_file)
    assert token_file.read_text(encoding="utf-8") == "secret-token\n"
    assert stat.S_IMODE(token_file.stat().st_mode) == 0o600
    assert stat.S_IMODE(ca_file.stat().st_mode) == 0o644
    assert seen["token"] == "secret-token"
    assert result["capabilities"] == ["block", "unblock"]


def test_status_requires_pairing(tmp_path):
    oculi = tmp_path / "server.json"
    oculi.write_text("{}\n", encoding="utf-8")
    with pytest.raises(router.PairingError, match="not paired"):
        router.status(oculi_config=str(oculi))


def test_status_uses_the_stored_token_and_ca(tmp_path, monkeypatch):
    token = tmp_path / "router.token"
    token.write_text("stored-token\n", encoding="utf-8")
    ca = tmp_path / "router-ca.pem"
    ca.write_text("ca\n", encoding="utf-8")
    oculi = tmp_path / "server.json"
    oculi.write_text(
        json.dumps(
            {
                "wyrm": {
                    "actions_base_url": "https://192.168.1.1/cgi-bin/wyrm-router/actions",
                    "actions_token_file": str(token),
                    "cafile": str(ca),
                }
            }
        ),
        encoding="utf-8",
    )
    seen = {}

    def capabilities(base_url, token_value, cafile):
        seen.update(token=token_value, cafile=cafile)
        return {"ok": True, "capabilities": ["block"], "details": {}}

    monkeypatch.setattr(router, "capabilities", capabilities)
    result = router.status(oculi_config=str(oculi))
    assert result["capabilities"] == ["block"]
    assert seen["token"] == "stored-token"
    assert seen["cafile"] == ca


def test_url_host_resolves_an_ssh_alias(monkeypatch):
    monkeypatch.setattr(
        router.subprocess,
        "run",
        lambda *a, **k: SimpleNamespace(
            returncode=0, stdout="hostname 192.168.1.1\nuser root\n", stderr=""
        ),
    )
    assert router._url_host("root@quasar-eth") == "192.168.1.1"


def test_url_host_falls_back_to_the_name(monkeypatch):
    monkeypatch.setattr(
        router.subprocess,
        "run",
        lambda *a, **k: SimpleNamespace(returncode=255, stdout="", stderr=""),
    )
    assert router._url_host("192.168.1.1") == "192.168.1.1"


def test_fetch_ca_prefers_the_ca_and_falls_back_to_the_leaf(monkeypatch):
    commands = []

    def remote(host, command):
        commands.append(command)
        return "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n"

    monkeypatch.setattr(router, "_remote", remote)
    pem = router.fetch_ca("192.168.1.1")
    assert b"BEGIN CERTIFICATE" in pem
    assert "/etc/uhttpd-ca.crt" in commands[0]
    assert "/etc/uhttpd.crt" in commands[0]


@pytest.mark.parametrize(
    "host",
    [
        "-oProxyCommand=touch /tmp/pwned",
        "root@-oProxyCommand=touch /tmp/pwned",
        "-oProxyCommand=touch /tmp/pwned@x",
        "router name",
        "router;id",
        "router$(id)",
        "host=evil",
        "root@host/../../etc",
        "",
        "@192.168.1.1",
        "root@",
        "root@host@other",
    ],
)
def test_router_hosts_that_ssh_could_read_as_options_are_rejected(host):
    with pytest.raises(router.PairingError):
        router._target(host)


@pytest.mark.parametrize(
    "host,expected",
    [
        ("192.168.1.1", "root@192.168.1.1"),
        ("root@192.168.1.1", "root@192.168.1.1"),
        ("admin@router.lan", "admin@router.lan"),
        ("root@fe80::1%wlan0", "root@fe80::1%wlan0"),
        ("my_router", "root@my_router"),
        ("router+backup", "root@router+backup"),
        ("admin@my_router", "admin@my_router"),
    ],
)
def test_valid_router_hosts_are_accepted(host, expected):
    assert router._target(host) == expected


def test_ssh_argv_puts_the_option_terminator_before_the_target(monkeypatch):
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        return SimpleNamespace(returncode=0, stdout="token\n", stderr="")

    monkeypatch.setattr(router.subprocess, "run", run)
    router.fetch_token("192.168.1.1")
    assert calls[0][-2] == "root@192.168.1.1"
    assert "--" in calls[0]
    assert calls[0].index("--") < calls[0].index("root@192.168.1.1")


def test_url_host_puts_the_option_terminator_before_the_target(monkeypatch):
    calls = []

    def run(argv, **kwargs):
        calls.append(argv)
        return SimpleNamespace(returncode=0, stdout="hostname 192.168.1.1\n", stderr="")

    monkeypatch.setattr(router.subprocess, "run", run)
    assert router._url_host("root@quasar-eth") == "192.168.1.1"
    assert calls[0][:3] == ["ssh", "-G", "--"]
    assert calls[0][3] == "root@quasar-eth"


def test_capabilities_requires_https(tmp_path):
    with pytest.raises(router.PairingError, match="https"):
        router.capabilities(
            "http://192.168.1.1/cgi-bin/wyrm-router/actions",
            "token",
            tmp_path / "ca.pem",
        )


def test_capabilities_refuses_redirects(monkeypatch, tmp_path):
    seen = {}

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return b'{"ok": true}'

    class FakeOpener:
        def open(self, request, timeout=None):
            seen["auth"] = request.get_header("Authorization")
            return FakeResponse()

    def build_opener(*handlers):
        seen["handlers"] = handlers
        return FakeOpener()

    monkeypatch.setattr(
        router.ssl, "create_default_context", lambda **kwargs: object()
    )
    monkeypatch.setattr(router.urllib.request, "build_opener", build_opener)
    result = router.capabilities(
        "https://192.168.1.1/actions", "tok", tmp_path / "ca.pem"
    )
    assert result == {"ok": True}
    assert seen["auth"] == "Bearer tok"
    assert any(
        item is router._RefuseRedirects
        or isinstance(item, router._RefuseRedirects)
        for item in seen["handlers"]
    )


def test_redirect_handler_refuses_to_forward_the_request():
    handler = router._RefuseRedirects()
    request = router.urllib.request.Request("https://router/actions")
    with pytest.raises(router.urllib.error.HTTPError, match="redirect refused"):
        handler.redirect_request(
            request, None, 302, "Found", {}, "https://attacker.example/"
        )
