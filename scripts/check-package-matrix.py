#!/usr/bin/env python3
"""Check that each Wyrmwood distribution installs and works in isolation.

Builds wheels for the five workspace distributions plus the meta-package,
then creates a throwaway venv per case. Each case asserts the CLI commands it
owns work and that modules from packages that were not installed cannot be
imported. Third-party dependencies come from the configured pip index; the
Wyrmwood wheels resolve from the local wheel directory.

Usage:
  python3 scripts/check-package-matrix.py [--wheel-dir DIR] [--keep]
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

PROJECTS = {
    "wyrmtap": ROOT / "packages" / "wyrmtap",
    "wyrm-common": ROOT / "packages" / "wyrm-common",
    "wyrm-ids": ROOT / "packages" / "wyrm-ids",
    "wyrm-vpn": ROOT / "packages" / "wyrm-vpn",
    "wyrm-pot": ROOT / "packages" / "wyrm-pot",
    "wyrm-canary": ROOT / "packages" / "wyrm-canary",
    "wyrm-uplink": ROOT / "packages" / "wyrm-uplink",
    "wyrmwood": ROOT,
}

# name -> (requirements, [(expectation, argv)])
CASES = [
    (
        "common",
        ["wyrm-common"],
        [
            ("ok", ["wyrm", "--help"]),
            ("ok", ["wyrm", "--version"]),
            ("fail", ["python", "-c", "import wyrm_ids"]),
        ],
    ),
    (
        "vpn",
        ["wyrm-common", "wyrm-vpn"],
        [
            ("ok", ["wyrm", "vpn", "--help"]),
            ("fail", ["wyrm", "honeypot", "--help"]),
            ("fail", ["python", "-c", "import wyrm_ids"]),
            ("fail", ["python", "-c", "import wyrm_pot"]),
        ],
    ),
    (
        "canary",
        ["wyrm-common", "wyrm-canary"],
        [
            ("ok", ["wyrm", "canary", "--help"]),
            ("fail", ["wyrm", "vpn", "--help"]),
            ("fail", ["python", "-c", "import wyrm_ids"]),
        ],
    ),
    (
        "uplink",
        ["wyrm-common", "wyrm-uplink"],
        [
            ("ok", ["wyrm", "uplink", "--help"]),
            ("fail", ["wyrm", "vpn", "--help"]),
            ("fail", ["python", "-c", "import wyrm_ids"]),
        ],
    ),
    (
        "pot",
        ["wyrm-common", "wyrm-pot"],
        [
            ("ok", ["wyrm", "honeypot", "--help"]),
            ("fail", ["wyrm", "vpn", "--help"]),
            ("fail", ["python", "-c", "import wyrm_ids"]),
        ],
    ),
    (
        "ids",
        ["wyrm-common", "wyrmtap", "wyrm-ids"],
        [
            ("ok", ["wyrm", "detect", "--help"]),
            (
                "ok",
                [
                    "python",
                    "-c",
                    "import wyrm_ids.health, wyrm_ids.control, wyrm_ids.doctor",
                ],
            ),
            ("fail", ["wyrm", "vpn", "--help"]),
            ("fail", ["python", "-c", "import wyrm_vpn"]),
            ("fail", ["python", "-c", "import wyrm_pot"]),
        ],
    ),
    (
        "meta",
        ["wyrmwood"],
        [
            ("ok", ["wyrm", "--help"]),
            ("ok", ["wyrm", "vpn", "--help"]),
            ("ok", ["wyrm", "honeypot", "--help"]),
            ("ok", ["wyrm", "detect", "--help"]),
            ("ok", ["wyrmd", "--help"]),
        ],
    ),
]


def build_wheels(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    uv = shutil.which("uv")
    for name, project in PROJECTS.items():
        print(f"building {name}")
        with tempfile.TemporaryDirectory(prefix="wyrm-wheel-") as staging:
            target = project
            if name == "wyrmwood":
                # The checkout's build/ and egg-info/ may be root-owned from an
                # installer run; build the empty meta-package from a clean copy.
                target = Path(staging)
                for filename in ("pyproject.toml", "README.md", "README-pypi.md", "LICENSE", "NOTICE"):
                    shutil.copy2(project / filename, target / filename)
            if uv:
                command = [uv, "build", "--wheel", "--out-dir", str(out), str(target)]
            else:
                command = [
                    sys.executable,
                    "-m",
                    "pip",
                    "wheel",
                    "--no-deps",
                    "--wheel-dir",
                    str(out),
                    str(target),
                ]
            subprocess.run(
                command,
                check=True,
                stdout=subprocess.DEVNULL,
            )


def make_venv(path: Path) -> Path:
    venv.EnvBuilder(with_pip=True, clear=True).create(path)
    return path / ("Scripts" if os.name == "nt" else "bin")


def check_case(
    name: str,
    requirements: list[str],
    checks: list[tuple[str, list[str]]],
    wheels: Path,
    work: Path,
) -> None:
    print(f"== {name}: {', '.join(requirements)}")
    bindir = make_venv(work / name)
    subprocess.run(
        [
            str(bindir / "pip"),
            "install",
            "-q",
            "--find-links",
            str(wheels),
            *requirements,
        ],
        check=True,
    )
    for expectation, command in checks:
        if command[0] in ("wyrm", "wyrmd"):
            argv = [str(bindir / command[0]), *command[1:]]
        else:
            argv = [str(bindir / "python"), *command[1:]]
        result = subprocess.run(argv, capture_output=True, text=True)
        rendered = " ".join(command)
        if expectation == "ok" and result.returncode != 0:
            raise SystemExit(
                f"{name}: expected success: {rendered}\n{result.stderr[-2000:]}"
            )
        if expectation == "fail" and result.returncode == 0:
            raise SystemExit(f"{name}: expected failure: {rendered}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wheel-dir", default=None, help="reuse/build wheels here")
    parser.add_argument("--keep", action="store_true", help="keep the venvs")
    parser.add_argument(
        "--no-build",
        action="store_true",
        help="reuse wheels already present in --wheel-dir",
    )
    args = parser.parse_args()

    temporary = tempfile.mkdtemp(prefix="wyrm-matrix-")
    work = Path(temporary)
    wheels = Path(args.wheel_dir) if args.wheel_dir else work / "wheels"
    try:
        if not args.no_build:
            build_wheels(wheels)
        for name, requirements, checks in CASES:
            check_case(name, requirements, checks, wheels, work)
    finally:
        if args.keep:
            print(f"kept: {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)
    print("package matrix: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
