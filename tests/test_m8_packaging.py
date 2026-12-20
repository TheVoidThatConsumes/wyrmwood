from __future__ import annotations

import re
import tomllib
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
