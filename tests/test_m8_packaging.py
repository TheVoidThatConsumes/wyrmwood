from __future__ import annotations

import os
import re
import shutil
import subprocess
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "packaging" / "deb" / "manifest.txt"


def manifest_paths() -> list[str]:
    return [
        line.strip()
        for line in MANIFEST.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    ]


def test_packaging_manifest_paths_exist():
    paths = manifest_paths()
    assert paths
    missing = [path for path in paths if not (ROOT / path).exists()]
    assert not missing, f"missing packaging inputs: {missing}"


def test_packaging_version_is_consistent():
    project = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', project)
    assert match, "pyproject version missing"
    product_version = match.group(1)
    common = tomllib.loads(
        (ROOT / "packages" / "wyrm-common" / "pyproject.toml").read_text(encoding="utf-8")
    )
    common_version = common["project"]["version"]
    init = (ROOT / "packages" / "wyrm-common" / "src" / "wyrm" / "__init__.py").read_text(encoding="utf-8")
    # The product train version is separate from the installed wyrm-common
    # distribution version; both must match their own metadata.
    assert f'PRODUCT_VERSION = "{product_version}"' in init
    assert f'_FALLBACK_VERSION = "{common_version}"' in init
    assert "__version__ = _dist_version()" in init


def test_component_versions_match_the_product():
    root = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    version = root["project"]["version"]
    for package in ("wyrm-common", "wyrm-ids", "wyrm-vpn", "wyrm-pot"):
        metadata = tomllib.loads(
            (ROOT / "packages" / package / "pyproject.toml").read_text(encoding="utf-8")
        )
        # Components may patch independently; they must share the product
        # major.minor so the meta-package ranges stay coherent.
        assert (
            metadata["project"]["version"].split(".")[:2] == version.split(".")[:2]
        ), package
    # wyrmtap is versioned and released independently of the product.
    metadata = tomllib.loads(
        (ROOT / "packages" / "wyrmtap" / "pyproject.toml").read_text(encoding="utf-8")
    )
    assert metadata["project"]["name"] == "wyrmtap"


def test_packaging_manifest_has_no_secret_paths():
    paths = manifest_paths()
    forbidden = (".key", ".psk", "secret", "token", "credential")
    # These units *manage* secrets; they contain no secret material.
    allowed = {
        "packaging/wyrm-vpn-secrets.service",
        "packaging/wyrm-vpn-secrets.timer",
    }
    hits = [
        path
        for path in paths
        if path not in allowed
        and any(token in path.lower() for token in forbidden)
    ]
    assert not hits, f"secret-bearing paths in package manifest: {hits}"


def test_installer_uses_the_shared_interface_validator():
    installer = (ROOT / "packaging" / "install.sh").read_text(encoding="utf-8")
    assert "from wyrm.iface import valid_interface_name" in installer
    # The old installer-only rule allowed 32 characters; IFNAMSIZ is 16.
    assert "{1,32}" not in installer


def test_bandit_scans_shipped_source_only():
    text = (ROOT / ".bandit").read_text(encoding="utf-8")
    for generated in ("build", "dist", ".venv"):
        assert re.search(rf"(?m)^\s*-\s*{re.escape(generated)}$", text)


def test_dev_lock_covers_the_test_extra():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    extra = project["project"]["optional-dependencies"]["test"]
    names = {
        re.split(r"[<>=!~ ]", requirement, 1)[0].lower()
        for requirement in extra
    }
    lock = (ROOT / "requirements-dev.lock").read_text(encoding="utf-8").lower()
    assert not [name for name in names if f"{name}==" not in lock]


def test_installer_fallback_regex_matches_the_shared_pattern():
    from wyrm.iface import IFACE_PATTERN

    installer = (ROOT / "packaging" / "install.sh").read_text(encoding="utf-8")
    match = re.search(r"=~\s+(\S+)\s+\]\]", installer)
    assert match, "bash fallback regex missing"
    assert match.group(1) == IFACE_PATTERN


def _restricted_path(tmp_path: Path, *commands: str) -> str:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for command in commands:
        target = shutil.which(command)
        assert target, command
        (bin_dir / command).symlink_to(target)
    return str(bin_dir)


@pytest.mark.skipif(os.geteuid() == 0, reason="root would continue past the check")
def test_installer_without_python3_still_validates_the_interface(tmp_path):
    env = {
        "PATH": _restricted_path(tmp_path, "id", "dirname"),
        "HOME": str(tmp_path),
    }
    proc = subprocess.run(
        [shutil.which("bash"), str(ROOT / "packaging" / "install.sh"), "--interface", "wlan0"],
        capture_output=True,
        text=True,
        env=env,
    )
    # The bash fallback accepts wlan0; execution reaches the root check.
    assert proc.returncode == 1, proc.stderr
    assert "run as root" in proc.stderr
    assert "invalid interface name" not in proc.stderr


@pytest.mark.skipif(os.geteuid() == 0, reason="root would continue past the check")
def test_installer_without_python3_rejects_an_ifnamsiz_overflow(tmp_path):
    env = {
        "PATH": _restricted_path(tmp_path, "id", "dirname"),
        "HOME": str(tmp_path),
    }
    proc = subprocess.run(
        [
            shutil.which("bash"),
            str(ROOT / "packaging" / "install.sh"),
            "--interface",
            "a" * 16,
        ],
        capture_output=True,
        text=True,
        env=env,
    )
    assert proc.returncode == 2, proc.stderr
    assert "invalid interface name" in proc.stderr
