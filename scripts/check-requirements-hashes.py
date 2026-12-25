#!/usr/bin/env python3
"""Verify requirements-hashes.txt is in sync with uv.lock.

The hash-pinned install file (used by install.sh / deploy-host.sh / the
Dockerfile online path) is generated from uv.lock. A dependency bump updates
uv.lock but not this file, so a drifted file would install stale versions or
fail the hash-checking install. This check regenerates the file and fails when
it differs from the committed copy.

Usage:
  python3 scripts/check-requirements-hashes.py [--write]
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / "requirements-hashes.txt"

HEADER = (
    "# Wyrm runtime dependencies with per-artifact hashes, generated from\n"
    "# uv.lock with: uv export --format requirements-txt --no-dev --no-editable\n"
    "# (workspace members are stripped; they are installed from the local\n"
    "# source tree). Install with: pip install --require-hashes -r <this file>\n"
    "#\n"
)

_PIN_RE = re.compile(r"^[A-Za-z0-9_.-]+==")


def regenerate() -> str:
    proc = subprocess.run(
        ["uv", "export", "--format", "requirements-txt", "--no-dev", "--no-editable"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        sys.exit(
            f"check-requirements-hashes: uv export failed: {proc.stderr.strip()}"
        )
    out: list[str] = []
    lines = proc.stdout.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if _PIN_RE.match(line):
            block = [line]
            i += 1
            while i < len(lines) and (
                lines[i].startswith("    --hash=") or lines[i].startswith("    # via")
            ):
                if lines[i].startswith("    --hash="):
                    block.append(lines[i])
                i += 1
            out.extend(block)
            out.append("")
        else:
            i += 1
    return HEADER + "\n".join(out).rstrip() + "\n"


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--write", action="store_true", help="rewrite the file in place"
    )
    args = parser.parse_args()
    want = regenerate()
    have = TARGET.read_text(encoding="utf-8") if TARGET.exists() else ""
    if want == have:
        print("check-requirements-hashes: in sync")
        return 0
    if args.write:
        TARGET.write_text(want, encoding="utf-8")
        print(f"check-requirements-hashes: wrote {TARGET}")
        return 0
    print(
        "check-requirements-hashes: requirements-hashes.txt is out of sync with "
        "uv.lock",
        file=sys.stderr,
    )
    print(
        "  regenerate with: uv export --format requirements-txt --no-dev "
        "--no-editable",
        file=sys.stderr,
    )
    print("  (or run: python3 scripts/check-requirements-hashes.py --write)",
          file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
