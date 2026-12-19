"""Uplink subcommands for the ``wyrm`` command."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from wyrm.cliutil import add_config as _add_config, load_config as _load

from .uplink import UplinkError, UplinkStore


def _default_name(stem: str) -> str:
    name = re.sub(r"[^A-Za-z0-9_.-]+", "-", stem).strip("-")
    return (name or "uplink")[:32]


def _row(endpoint: dict) -> str:
    return (
        f"{endpoint['name']:<20} {endpoint.get('country') or 'any':<4} "
        f"{endpoint.get('resolved_endpoint') or endpoint.get('endpoint')}"
    )


def register(sub) -> None:
    p = sub.add_parser(
        "uplink", help="manage outbound WireGuard uplink profiles"
    )
    _add_config(p)
    p.set_defaults(handler=cmd_uplink, action="status", json=False)
    usub = p.add_subparsers(dest="action")
    usub.default = "status"
    imp = usub.add_parser("import", help="import a WireGuard client config")
    _add_config(imp)
    imp.add_argument("file")
    imp.add_argument("--name", default=None)
    imp.add_argument("--country", default=None)
    imp.add_argument("--provider", default=None)
    imp.add_argument("--json", action="store_true")
    listing = usub.add_parser("list", help="list uplink profiles")
    _add_config(listing)
    listing.add_argument("--json", action="store_true")
    use = usub.add_parser("use", help="select an uplink profile")
    _add_config(use)
    use.add_argument("name")
    country = usub.add_parser("country", help="select a country")
    _add_config(country)
    country.add_argument("code")
    remove = usub.add_parser("rm", help="remove an uplink profile")
    _add_config(remove)
    remove.add_argument("name")
    status = usub.add_parser("status", help="show the selected uplink")
    _add_config(status)
    status.add_argument("--json", action="store_true")


def cmd_uplink(args) -> int:
    config = _load(args)
    store = UplinkStore(config)
    action = getattr(args, "action", "status") or "status"
    as_json = bool(getattr(args, "json", False))
    try:
        if action == "import":
            text = Path(args.file).read_text(encoding="utf-8")
            endpoint = store.import_config(
                text,
                name=args.name or _default_name(Path(args.file).stem),
                country=args.country,
                provider=args.provider,
            )
            if as_json:
                print(json.dumps(endpoint.public(), indent=2, sort_keys=True))
            else:
                print(_row(endpoint.public()))
            return 0
        if action == "list":
            rows = store.list()
            if as_json:
                print(json.dumps(rows, indent=2, sort_keys=True))
            elif not rows:
                print("no uplink profiles")
            else:
                for row in rows:
                    print(_row(row))
            return 0
        if action == "use":
            row = store.use(args.name)
            print(f"selected {row['name']}")
            return 0
        if action == "country":
            row = store.use_country(args.code)
            print(f"selected {row['name']} ({row.get('country')})")
            return 0
        if action == "rm":
            removed = store.remove(args.name)
            print(f"removed {args.name}" if removed else f"unknown uplink {args.name}")
            return 0 if removed else 2
        data = store.status()
        if as_json:
            print(json.dumps(data, indent=2, sort_keys=True))
            return 0
        selected = data["selected"]
        if selected:
            print(
                f"uplink: {selected['name']}  {selected.get('country') or 'any'}  "
                f"{selected.get('resolved_endpoint') or selected.get('endpoint')}"
            )
        else:
            print("uplink: none selected")
        if data["counts_by_country"]:
            print(
                "countries: "
                + ", ".join(
                    f"{key}={value}"
                    for key, value in data["counts_by_country"].items()
                )
            )
        for row in data["endpoints"]:
            marker = "*" if selected and row["name"] == selected["name"] else " "
            print(f"{marker} {_row(row)}")
        return 0
    except UplinkError as exc:
        print(f"wyrm: {exc}", file=sys.stderr)
        return 2
    except PermissionError:
        print(
            "wyrm: uplink state is root-only; run with sudo",
            file=sys.stderr,
        )
        return 2
    except OSError as exc:
        print(f"wyrm: {exc}", file=sys.stderr)
        return 2
