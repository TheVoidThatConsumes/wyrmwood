"""Exhaustive command-surface verification.

Walks the argparse tree and asserts that every invocable command path:
- is reachable,
- has a handler,
- renders ``--help`` successfully.

This does not prove side effects; it proves no command is orphaned or broken
at the dispatch layer. Behavioural coverage lives in the per-command tests.
"""
from __future__ import annotations

import argparse

import pytest

from wyrm.cli import build_parser


def _subparsers(parser):
    return [
        action
        for action in parser._actions
        if isinstance(action, argparse._SubParsersAction)
    ]


def _walk(parser, path=(), inherited_handler=None):
    handler = parser._defaults.get("handler", inherited_handler)
    subs = _subparsers(parser)
    required = any(action.required for action in subs)
    if not subs or not required:
        yield path, handler
    for action in subs:
        for name, child in action.choices.items():
            yield from _walk(child, path + (name,), handler)


def _paths():
    return list(_walk(build_parser()))


def test_every_command_has_a_handler_and_unique_path():
    paths = _paths()
    assert len(paths) >= 50, len(paths)
    names = [path for path, _ in paths]
    assert len(names) == len(set(names))
    missing = [path for path, handler in paths if handler is None]
    assert not missing, missing


@pytest.mark.parametrize("path,handler", _paths(), ids=lambda value: (
    " ".join(value) if isinstance(value, tuple) else ""
))
def test_every_command_help_exits_zero(path, handler, capsys):
    parser = build_parser()
    with pytest.raises(SystemExit) as exc:
        parser.parse_args([*path, "--help"])
    assert exc.value.code == 0
    assert capsys.readouterr().out
