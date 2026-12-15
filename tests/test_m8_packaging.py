from __future__ import annotations

import re
from pathlib import Path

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
    version = match.group(1)
    init = (ROOT / "packages" / "wyrm-common" / "src" / "wyrm" / "__init__.py").read_text(encoding="utf-8")
    assert f'__version__ = "{version}"' in init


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
