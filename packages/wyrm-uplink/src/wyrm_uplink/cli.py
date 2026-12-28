"""Uplink subcommands for the ``wyrm`` command."""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

from wyrm.cliutil import add_config as _add_config, load_config as _load

from .openvpn import OpenVpnStore
from .uplink import UplinkError, UplinkStore


def _euid() -> int:
    return os.geteuid()


def _default_name(stem: str) -> str:
    name = re.sub(r"[^A-Za-z0-9_.-]+", "-", stem).strip("-")
    return (name or "uplink")[:32]


def _row(endpoint: dict) -> str:
    return (
        f"{endpoint['name']:<20} "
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
    imp.add_argument("--provider", default=None)
    imp.add_argument("--auth-file", default=None, metavar="PATH")
    imp.add_argument("--json", action="store_true")
    up = usub.add_parser("up", help="one-shot: ensure runtime, import/use a profile, apply")
    _add_config(up)
    up.add_argument("file", nargs="?", default=None)
    up.add_argument("--import", dest="import_file", default=None, metavar="CONFIG_FILE")
    up.add_argument("--name", default=None)
    up.add_argument("--auth-file", default=None, metavar="PATH")
    up.add_argument("--refresh-warp", action="store_true", help="register a fresh WARP device")
    up.add_argument("--json", action="store_true")
    apply_p = usub.add_parser("apply", help="apply the selected uplink profile")
    _add_config(apply_p)
    apply_p.add_argument("--json", action="store_true")
    down_p = usub.add_parser("down", help="tear down the applied uplink")
    _add_config(down_p)
    down_p.add_argument("--json", action="store_true")
    verify_p = usub.add_parser("verify", help="probe live uplink state")
    _add_config(verify_p)
    verify_p.add_argument("--json", action="store_true")
    reconcile_p = usub.add_parser("reconcile", help="verify and re-apply the uplink if unhealthy")
    _add_config(reconcile_p)
    reconcile_p.add_argument("--json", action="store_true")
    listing = usub.add_parser("list", help="list uplink profiles")
    _add_config(listing)
    listing.add_argument("--json", action="store_true")
    use = usub.add_parser("use", help="select an uplink profile")
    _add_config(use)
    use.add_argument("name")
    remove = usub.add_parser("rm", help="remove an uplink profile")
    _add_config(remove)
    remove.add_argument("name")
    warp_p = usub.add_parser("warp", help="refresh or delete the Cloudflare WARP account")
    _add_config(warp_p)
    warp_p.add_argument("warp_action", choices=["refresh", "delete"])
    warp_p.add_argument("--json", action="store_true")
    status = usub.add_parser("status", help="show the selected uplink")
    _add_config(status)
    status.add_argument("--json", action="store_true")


def _detect_kind(path: Path, text: str) -> str:
    if path.suffix.lower() == ".ovpn":
        return "openvpn"
    if "[interface]" in text.lower() and "[peer]" in text.lower():
        return "wireguard"
    if "client" in text.lower() and "remote " in text.lower():
        return "openvpn"
    raise UplinkError("unrecognized config format (expected WireGuard .conf or OpenVPN .ovpn)")


def _import_file(config, store: UplinkStore, ovpn: OpenVpnStore, path: Path, *, name=None, auth_file=None, provider=None):
    text = path.read_text(encoding="utf-8")
    kind = _detect_kind(path, text)
    profile_name = name or _default_name(path.stem)
    if kind == "openvpn":
        from wyrm.wireguard_runtime import ensure_openvpn

        ensure_openvpn(install=True)
        record = ovpn.import_profile(
            text,
            name=profile_name,
            base_dir=path.parent,
            auth_file=auth_file,
            provider=provider,
        )
        ovpn.use(profile_name)
        store.clear_selected()
        return "openvpn", record
    from wyrm.wireguard_runtime import ensure_wireguard

    ensure_wireguard(install=True)
    endpoint = store.import_config(
        text,
        name=profile_name,
        provider=provider,
    )
    store.use(profile_name)
    ovpn.clear_selected()
    return "wireguard", endpoint.public()


def _enable_uplink_service() -> bool:
    """Enable and restart the systemd uplink owner for one apply pass."""
    import shutil
    import subprocess

    unit = Path("/etc/systemd/system/wyrm-uplink.service")
    if not shutil.which("systemctl") or not unit.exists():
        return False

    def run(cmd: list[str], timeout: int) -> int:
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise UplinkError(f"{' '.join(cmd)} failed: {type(exc).__name__}") from exc
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip().splitlines()
            tail = detail[-1][:200] if detail else f"exit {proc.returncode}"
            raise UplinkError(f"{' '.join(cmd)} failed: {tail}")
        return proc.returncode

    run(
        [
            "systemctl",
            "enable",
            "wyrm-uplink.service",
            "wyrm-uplink-watch.timer",
        ],
        timeout=30,
    )
    # Restart (not `enable --now`) guarantees a single apply pass, including
    # when switching profiles while the service is already active.
    run(["systemctl", "restart", "wyrm-uplink.service"], timeout=150)
    run(["systemctl", "start", "wyrm-uplink-watch.timer"], timeout=30)
    return True


def cmd_uplink(args) -> int:
    config = _load(args)
    store = UplinkStore(config)
    action = getattr(args, "action", "status") or "status"
    as_json = bool(getattr(args, "json", False))
    try:
        if action == "import":
            path = Path(args.file)
            text = path.read_text(encoding="utf-8")
            kind = _detect_kind(path, text)
            name = args.name or _default_name(path.stem)
            if kind == "openvpn":
                ovpn = OpenVpnStore(config)
                from wyrm.wireguard_runtime import ensure_openvpn

                ensure_openvpn(install=True)
                record = ovpn.import_profile(
                    text,
                    name=name,
                    base_dir=path.parent,
                    auth_file=getattr(args, "auth_file", None),
                    provider=getattr(args, "provider", None),
                )
                ovpn.use(name)
                store.clear_selected()
                if as_json:
                    print(json.dumps(record, indent=2, sort_keys=True))
                else:
                    print(f"{record['name']:<20} openvpn {record['remote']}")
                return 0
            from wyrm.wireguard_runtime import ensure_wireguard

            ensure_wireguard(install=True)
            endpoint = store.import_config(
                text,
                name=name,
                provider=getattr(args, "provider", None),
            )
            store.use(name)
            OpenVpnStore(config).clear_selected()
            if as_json:
                print(json.dumps(endpoint.public(), indent=2, sort_keys=True))
            else:
                print(_row(endpoint.public()))
            return 0
        if action == "up":
            if _euid() != 0:
                print("wyrm: uplink up requires root", file=sys.stderr)
                return 2
            from .engine import UplinkEngine

            ovpn = OpenVpnStore(config)
            file_arg = getattr(args, "import_file", None) or getattr(args, "file", None)
            if file_arg:
                path = Path(file_arg)
                _import_file(
                    config,
                    store,
                    ovpn,
                    path,
                    name=getattr(args, "name", None),
                    auth_file=getattr(args, "auth_file", None),
                )
            elif getattr(args, "refresh_warp", False) or (
                store.selected() is None and ovpn.selected() is None
            ):
                from .warp import provision_warp
                from wyrm.wireguard_runtime import ensure_wireguard

                ensure_wireguard(install=True)
                provider = getattr(args, "name", None) or "warp"
                print(
                    "wyrm: provisioning Cloudflare WARP via its unofficial client API "
                    "(best-effort free egress; traffic exits via Cloudflare and this is "
                    "not an anonymity service; host DNS is unchanged)",
                    file=sys.stderr,
                )
                provision_warp(
                    store,
                    name=provider,
                    refresh=bool(getattr(args, "refresh_warp", False)),
                )
                store.use(provider)
                ovpn.clear_selected()
            config.uplink.enabled = True
            config.save(args.config)
            engine = UplinkEngine(config)
            if _enable_uplink_service():
                result = engine.applied_result()
            else:
                result = engine.apply()
            if as_json:
                print(json.dumps(result, indent=2, sort_keys=True))
            else:
                print(
                    f"uplink: applied {result.get('kind', 'wireguard')} {result.get('name')} "
                    f"on {result.get('interface')}"
                )
            return 0
        if action == "reconcile":
            from .engine import UplinkEngine

            result = UplinkEngine(config).reconcile()
            if as_json:
                print(json.dumps(result, indent=2, sort_keys=True))
            else:
                print(f"uplink reconcile: {result.get('status')}")
            return 0 if result.get("status") in {"ok", "reconciled", "disabled"} else 1
        if action in {"apply", "down", "verify"}:
            from .engine import UplinkEngine

            engine = UplinkEngine(config)
            if action == "apply":
                result = engine.apply()
                if as_json:
                    print(json.dumps(result, indent=2, sort_keys=True))
                else:
                    print(
                        f"uplink: applied {result.get('kind', 'wireguard')} {result.get('name')} "
                        f"on {result.get('interface')}"
                    )
                return 0
            if action == "down":
                result = engine.down()
                if as_json:
                    print(json.dumps(result, indent=2, sort_keys=True))
                else:
                    print(f"uplink: {result.get('status')}")
                return 0
            result = engine.verify()
            if as_json:
                print(json.dumps(result, indent=2, sort_keys=True))
            else:
                print(f"uplink verify: {result.get('state')}")
            return 0 if result.get("state") == "up" else 1
        if action == "warp":
            from .warp import delete_warp, provision_warp
            from wyrm.wireguard_runtime import ensure_wireguard

            if args.warp_action == "delete":
                result = delete_warp(store, name=getattr(args, "name", None) or "warp")
            else:
                ensure_wireguard(install=True)
                print(
                    "wyrm: registering a fresh Cloudflare WARP device via its unofficial "
                    "client API (best-effort free egress; not an anonymity service; host "
                    "DNS is unchanged)",
                    file=sys.stderr,
                )
                result = provision_warp(
                    store,
                    name=getattr(args, "name", None) or "warp",
                    refresh=True,
                )
                store.use(result["name"])
            if as_json:
                print(json.dumps(result, indent=2, sort_keys=True))
            else:
                print(
                    f"warp: {args.warp_action} {result.get('name', 'warp')}"
                )
            return 0
        if action == "list":
            rows = store.list()
            ovpn_rows = OpenVpnStore(config).list()
            if as_json:
                print(json.dumps(rows + ovpn_rows, indent=2, sort_keys=True))
            elif not rows and not ovpn_rows:
                print("no uplink profiles")
            else:
                for row in rows:
                    print(_row(row))
                for row in ovpn_rows:
                    print(f"{row['name']:<20} openvpn {row.get('remote')}")
            return 0
        if action == "use":
            ovpn = OpenVpnStore(config)
            if ovpn.selected() is not None and ovpn.selected().get("name") == args.name:
                row = ovpn.use(args.name)
                store.clear_selected()
            else:
                try:
                    row = store.use(args.name)
                    ovpn.clear_selected()
                except UplinkError:
                    row = ovpn.use(args.name)
                    store.clear_selected()
            print(f"selected {row['name']}")
            return 0
        if action == "rm":
            removed = store.remove(args.name) or OpenVpnStore(config).remove(args.name)
            print(f"removed {args.name}" if removed else f"unknown uplink {args.name}")
            return 0 if removed else 2
        data = store.status()
        ovpn_profiles = OpenVpnStore(config).list()
        data["openvpn_profiles"] = ovpn_profiles
        if as_json:
            if config.uplink.enabled:
                from .engine import UplinkEngine

                data["live"] = UplinkEngine(config).verify()
            print(json.dumps(data, indent=2, sort_keys=True))
            return 0
        selected = data["selected"]
        ovpn_sel = OpenVpnStore(config).selected()
        if selected:
            print(
                f"uplink: {selected['name']}  "
                f"{selected.get('resolved_endpoint') or selected.get('endpoint')}"
            )
        elif ovpn_sel:
            print(f"uplink: {ovpn_sel['name']}  openvpn  {ovpn_sel.get('remote')}")
        else:
            print("uplink: none selected")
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
    except Exception as exc:
        if exc.__class__.__name__ == "WireguardRuntimeError":
            print(f"wyrm: {exc}", file=sys.stderr)
            return 2
        raise
