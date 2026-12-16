"""Canary subcommands for the ``wyrm`` command."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from wyrm.cliutil import add_config as _add_config, load_config as _load

from .canary import (
    ARTIFACT_DIR,
    CanaryError,
    TokenStore,
    artifact,
    serve,
    write_bait_file,
)


def register(sub) -> None:
    p = sub.add_parser(
        "canary", help="create and serve tripwire artifacts (URL, DNS, file)"
    )
    _add_config(p)
    p.set_defaults(handler=cmd_canary)
    csub = p.add_subparsers(dest="canary_action", required=True)
    for verb, help_text in (
        ("url", "create a unique URL tripwire"),
        ("dns", "create a unique DNS tripwire"),
        ("file", "write a bait file containing a URL tripwire"),
    ):
        item = csub.add_parser(verb, help=help_text)
        _add_config(item)
        item.add_argument("--note", default=None)
        item.add_argument("--json", action="store_true")
        if verb == "file":
            item.add_argument("--out", default=None, help="bait file path")
    listing = csub.add_parser("list", help="list canary tokens")
    _add_config(listing)
    listing.add_argument("--json", action="store_true")
    remove = csub.add_parser("rm", help="remove a canary token")
    _add_config(remove)
    remove.add_argument("id")
    run = csub.add_parser("run", help="serve the HTTP and DNS callbacks")
    _add_config(run)


def cmd_canary(args) -> int:
    config = _load(args)
    action = args.canary_action
    try:
        if action in {"url", "dns", "file"}:
            store = TokenStore(config)
            token = store.create(action, getattr(args, "note", None))
            value = artifact(token, config)
            if action == "file":
                output = (
                    Path(args.out)
                    if args.out
                    else Path(config.state_dir) / ARTIFACT_DIR / f"{token.id}.txt"
                )
                write_bait_file(token, config, output)
                payload = {"id": token.id, "kind": token.kind, "file": str(output), "url": value}
                if args.json:
                    print(json.dumps(payload, sort_keys=True))
                else:
                    print(f"{output}  ({value})")
            elif args.json:
                print(json.dumps({"id": token.id, "kind": token.kind, "artifact": value}, sort_keys=True))
            else:
                print(value)
            return 0
        if action == "list":
            rows = TokenStore(config).list()
            if args.json:
                print(json.dumps(rows, indent=2, sort_keys=True))
            elif not rows:
                print("no canary tokens")
            else:
                for row in rows:
                    print(f"{row['id']}  {row['kind']:<5} {row.get('note') or '-'}")
            return 0
        if action == "rm":
            removed = TokenStore(config).remove(args.id)
            print(f"removed {args.id}" if removed else f"unknown canary {args.id}")
            return 0 if removed else 2
        if action == "run":
            if not config.canary.enabled:
                print(
                    "wyrm: canary listener is disabled; set canary.enabled=true",
                    file=sys.stderr,
                )
                return 2
            try:
                serve(config)
            except KeyboardInterrupt:
                return 0
            return 0
    except CanaryError as exc:
        print(f"wyrm: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"wyrm: {exc}", file=sys.stderr)
        return 2
    return 2
