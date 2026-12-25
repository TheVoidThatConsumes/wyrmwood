#!/usr/bin/env python3
"""Classify a release tag and emit the PyPI projects to publish.

Two tag shapes are accepted:

  v<version>            product release   -> publish all eight distributions
  <project>-v<version>  component release -> publish that one project only
                          (e.g. wyrmtap-v0.1.4, wyrm-common-v0.4.1)

Output is a compact JSON array of {name, src} objects, consumed by the
publish job's matrix via fromJSON. Exits non-zero with a clear message on a
malformed tag or a tag/version mismatch.
"""
from __future__ import annotations

import json
import os
import re
import sys
import tomllib
from pathlib import Path

SRC = Path(__file__).resolve().parents[1]
TAG = os.environ["GITHUB_REF_NAME"]

KNOWN: dict[str, dict[str, str]] = {}
for project in [SRC / "pyproject.toml", *sorted((SRC / "packages").glob("*/pyproject.toml"))]:
    if not project.exists():
        continue
    meta = tomllib.loads(project.read_text())["project"]
    src = "." if project.parent == SRC else str(project.parent.relative_to(SRC))
    KNOWN[meta["name"]] = {"version": meta["version"], "src": src}


def fail(message: str) -> None:
    print(f"classify-release: {message}", file=sys.stderr)
    sys.exit(1)


def emit(names: list[str]) -> None:
    print(json.dumps(
        [{"name": n, "src": KNOWN[n]["src"]} for n in names],
        separators=(",", ":"),
    ))


if re.fullmatch(r"v[0-9].*", TAG):
    version = TAG[1:]
    if KNOWN["wyrmwood"]["version"] != version:
        fail(f"product tag {TAG!r} != wyrmwood version {KNOWN['wyrmwood']['version']!r}")
    emit(sorted(KNOWN))

elif (m := re.fullmatch(r"(.+)-v([0-9].*)", TAG)):
    name, version = m.group(1), m.group(2)
    if name not in KNOWN:
        fail(f"component tag names unknown project {name!r} (known: {', '.join(sorted(KNOWN))})")
    if KNOWN[name]["version"] != version:
        fail(f"component tag {TAG!r} != {name} version {KNOWN[name]['version']!r}")
    emit([name])

else:
    fail(f"unrecognised tag {TAG!r} (expected v<version> or <project>-v<version>)")
