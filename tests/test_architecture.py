"""Package-graph charter tests.

These enforce the dependency rules in docs/ARCHITECTURE.md by walking imports:
an optional component must never import another component, and the common
package must stay free of detection, capture, VPN and honeypot code.
"""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

CASES = [
    # package directory, forbidden top-level imports
    (
        ROOT / "packages" / "wyrm-common" / "src" / "wyrm",
        {"wyrm_ids", "wyrm_vpn", "wyrm_pot", "wyrmtap", "wyrm_canary", "wyrm_uplink"},
    ),
    (
        ROOT / "packages" / "wyrm-vpn" / "src" / "wyrm_vpn",
        {"wyrm_ids", "wyrm_pot", "wyrmtap", "wyrm_uplink"},
    ),
    (
        ROOT / "packages" / "wyrm-pot" / "src" / "wyrm_pot",
        {"wyrm_ids", "wyrm_vpn", "wyrmtap", "wyrm_canary", "wyrm_uplink"},
    ),
    (
        ROOT / "packages" / "wyrm-uplink" / "src" / "wyrm_uplink",
        {"wyrm_ids", "wyrm_vpn", "wyrm_pot", "wyrmtap", "wyrm_canary"},
    ),
    (
        ROOT / "packages" / "wyrm-canary" / "src" / "wyrm_canary",
        {"wyrm_ids", "wyrm_vpn", "wyrm_pot", "wyrmtap"},
    ),
    (
        ROOT / "packages" / "wyrmtap" / "src" / "wyrmtap",
        {"wyrm", "wyrm_ids", "wyrm_vpn", "wyrm_pot", "wyrm_uplink"},
    ),
]


def _imported_roots(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level or not node.module:
                continue  # relative imports stay inside the package
            roots.add(node.module.split(".")[0])
    return roots


@pytest.mark.parametrize("package,forbidden", CASES, ids=lambda value: (
    value.name if isinstance(value, Path) else ""
))
def test_package_dependency_charter(package, forbidden):
    assert package.is_dir(), package
    violations = []
    for path in sorted(package.rglob("*.py")):
        hits = sorted(_imported_roots(path) & forbidden)
        if hits:
            violations.append(f"{path.relative_to(ROOT)} imports {', '.join(hits)}")
    assert not violations, "\n".join(violations)
