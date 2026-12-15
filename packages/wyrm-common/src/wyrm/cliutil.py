"""Shared helpers for the ``wyrm`` command plugins."""
from __future__ import annotations

import argparse
import sys

from .config import DEFAULT_CONFIG_PATH, Config


def add_config(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--config",
        default=argparse.SUPPRESS,
        help=f"config path (default: {DEFAULT_CONFIG_PATH})",
    )

def load_config(args) -> Config:
    return Config.load(getattr(args, "config", DEFAULT_CONFIG_PATH))


def load_config_or_default(args) -> Config:
    path = getattr(args, "config", DEFAULT_CONFIG_PATH)
    try:
        return Config.load(path)
    except FileNotFoundError:
        return Config()
    except PermissionError:
        print(
            f"wyrm: cannot read {path}: permission denied "
            "(run with sudo or pass --config)",
            file=sys.stderr,
        )
        raise SystemExit(2)


