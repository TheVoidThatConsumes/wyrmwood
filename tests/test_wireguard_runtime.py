from __future__ import annotations

import subprocess

import pytest

from wyrm import wireguard_runtime as rt
from wyrm.wireguard_runtime import (
    WireguardRuntimeError,
    ensure_openvpn,
    ensure_wireguard,
)


def test_probe_existing_kernel_no_install(monkeypatch):
    monkeypatch.setattr(rt.os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        rt.shutil,
        "which",
        lambda name: f"/usr/bin/{name}" if name in {"wg", "ip"} else None,
    )
    monkeypatch.setattr(rt, "probe_kernel_wireguard", lambda: True)
    monkeypatch.setattr(rt, "_install_package", lambda p: (_ for _ in ()).throw(AssertionError("should not install")))
    result = ensure_wireguard(install=True)
    assert result["available"] is True
    assert result["backend"] == "kernel"
    assert result["installed"] == []


def test_install_package_noninteractive_commands(monkeypatch):
    monkeypatch.setattr(rt.shutil, "which", lambda name: "/usr/bin/apt-get" if name == "apt-get" else None)
    calls = []

    def fake_run(cmd, *, timeout=600, env=None):
        calls.append((cmd, env))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(rt, "_run", fake_run)
    actions = rt._install_package("wireguard-tools")
    assert actions == ["apt-get update -y", "apt-get install -y wireguard-tools"]
    assert calls[0][0] == ["apt-get", "update", "-y"]
    assert calls[1][0] == ["apt-get", "install", "-y", "wireguard-tools"]
    assert calls[0][1]["DEBIAN_FRONTEND"] == "noninteractive"


@pytest.mark.parametrize(
    "mgr,expected",
    [
        ("dnf", ["dnf install -y pkg"]),
        ("pacman", ["pacman -Sy --noconfirm pkg"]),
    ],
)
def test_install_package_other_managers(monkeypatch, mgr, expected):
    monkeypatch.setattr(rt.shutil, "which", lambda name: f"/usr/bin/{name}" if name == mgr else None)
    calls = []
    monkeypatch.setattr(
        rt,
        "_run",
        lambda cmd, **k: (calls.append(cmd), subprocess.CompletedProcess(cmd, 0, "", ""))[1],
    )
    assert rt._install_package("pkg") == expected
    assert calls[0][0] in {"dnf", "pacman"}


def test_installs_tools_loads_module_and_persists(monkeypatch, tmp_path):
    which = {"apt-get": "/usr/bin/apt-get"}
    state = {"probe": False, "module": False}
    mod_path = tmp_path / "wyrm-wireguard.conf"
    monkeypatch.setattr(rt, "MODULE_LOAD_PATH", mod_path)
    monkeypatch.setattr(rt.os, "geteuid", lambda: 0)
    monkeypatch.setattr(rt, "probe_kernel_wireguard", lambda: state["probe"])

    def fake_which(name):
        if name == "modprobe":
            return "/usr/sbin/modprobe"
        if name in which:
            return which[name]
        if name in {"wg", "ip"} and which.get("installed"):
            return f"/usr/bin/{name}"
        return None

    def fake_install(package):
        which["installed"] = True
        return [f"install {package}"]

    def fake_run(cmd, *, timeout=600, env=None):
        if cmd[0].endswith("modprobe"):
            state["module"] = True
            state["probe"] = True
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(rt.shutil, "which", fake_which)
    monkeypatch.setattr(rt, "_install_package", fake_install)
    monkeypatch.setattr(rt, "_run", fake_run)

    result = ensure_wireguard(install=True)
    assert result["backend"] == "kernel"
    assert result["module_loaded"] is True
    assert mod_path.read_text() == "wireguard\n"
    assert any("install wireguard-tools" in a for a in result["installed"])


def test_userspace_fallback(monkeypatch):
    state = {"go": False}
    monkeypatch.setattr(rt.os, "geteuid", lambda: 0)
    monkeypatch.setattr(rt, "probe_kernel_wireguard", lambda: False)

    def fake_which(name):
        if name in {"wg", "ip", "modprobe"}:
            return f"/usr/bin/{name}"
        if name == "wireguard-go" and state["go"]:
            return "/usr/bin/wireguard-go"
        if name == "dnf":
            return "/usr/bin/dnf"
        return None

    def fake_install(package):
        if package == "wireguard-go":
            state["go"] = True
        return [f"install {package}"]

    monkeypatch.setattr(rt.shutil, "which", fake_which)
    monkeypatch.setattr(rt, "_install_package", fake_install)
    monkeypatch.setattr(
        rt,
        "_run",
        lambda cmd, **k: subprocess.CompletedProcess(cmd, 1, "", "no module"),
    )
    result = ensure_wireguard(install=True)
    assert result["backend"] == "userspace"
    assert result["wireguard_go"] == "/usr/bin/wireguard-go"


def test_requires_root_and_fails_when_unavailable(monkeypatch):
    monkeypatch.setattr(rt.shutil, "which", lambda name: None)
    monkeypatch.setattr(rt.os, "geteuid", lambda: 1000)
    with pytest.raises(WireguardRuntimeError, match="root"):
        ensure_wireguard(install=True)
    monkeypatch.setattr(rt.os, "geteuid", lambda: 0)
    with pytest.raises(WireguardRuntimeError, match="unavailable"):
        ensure_wireguard(install=True)


def test_ensure_openvpn_installs_when_missing(monkeypatch):
    state = {"installed": False}
    monkeypatch.setattr(rt.shutil, "which", lambda name: "/usr/sbin/openvpn" if name == "openvpn" and state["installed"] else None)
    monkeypatch.setattr(rt.os, "geteuid", lambda: 0)

    def fake_install(package):
        if package == "openvpn":
            state["installed"] = True
        return [f"install {package}"]

    monkeypatch.setattr(rt, "_install_package", fake_install)
    assert ensure_openvpn(install=True) == "/usr/sbin/openvpn"
