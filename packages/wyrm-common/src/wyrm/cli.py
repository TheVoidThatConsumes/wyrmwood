"""The ``wyrm`` command dispatcher.

Subcommands are contributed by installed component packages through the
``wyrm.commands`` entry-point group, so this module never imports a component
directly. Each entry point is a callable ``register(subparsers)``.
"""
from __future__ import annotations

import argparse
import sys
from importlib.metadata import entry_points

from . import __version__
from .config import default_config_path


def _register_commands(subparsers) -> None:
    for entry in entry_points(group="wyrm.commands"):
        try:
            register = entry.load()
            register(subparsers)
        except Exception as exc:  # a broken add-on must not brick the CLI
            print(
                f"wyrm: skipping command {entry.name!r} ({entry.value}): {exc}",
                file=sys.stderr,
            )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wyrm",
        description="Monitor-mode 802.11 IDS: deauth, disassoc and beacon-flood detection.",
    )
    parser.add_argument("--config", default=default_config_path())
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    _register_commands(sub)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handler = getattr(args, "handler", None)
    if handler is None:
        parser.error(f"no handler for command {args.command!r}")
    try:
        return handler(args)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"wyrm: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
