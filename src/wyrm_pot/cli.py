"""Honeypot subcommands for the ``wyrm`` command."""
from __future__ import annotations

import json
import sys

from wyrm.cliutil import add_config as _add_config, load_config as _load
from wyrm.util import run


def register(sub) -> None:
    p = sub.add_parser("honeypot", help="inspect or run passive honeypot listeners")
    _add_config(p)
    hsub = p.add_subparsers(dest="action", required=False)
    p.set_defaults(action="status", json=False)
    p.set_defaults(handler=cmd_honeypot)
    hstatus = hsub.add_parser("status")
    _add_config(hstatus)
    hstatus.add_argument("--json", action="store_true")
    hrun = hsub.add_parser("run")
    _add_config(hrun)
    henable = hsub.add_parser(
        "enable", help="enable the host profile after explicit confirmation"
    )
    _add_config(henable)
    henable.add_argument("--confirm-host", action="store_true")
    henable.add_argument(
        "--yes", action="store_true", help="skip the typed confirmation prompt"
    )
    henable.add_argument(
        "--no-start",
        action="store_true",
        help="write config only; do not enable/start wyrm-honeypot.service",
    )
    hdisable = hsub.add_parser("disable", help="disable honeypot listeners")
    _add_config(hdisable)
    hdisable.add_argument(
        "--no-stop",
        action="store_true",
        help="write config only; do not disable/stop wyrm-honeypot.service",
    )



def _honeypot_enable(args) -> int:
    from wyrm.config import HoneypotListenerConfig

    config = _load(args)
    hp = config.honeypot
    if not args.confirm_host:
        print(
            "wyrm: host deployment requires: "
            "wyrm honeypot enable --confirm-host",
            file=sys.stderr,
        )
        return 2
    if not hp.listeners:
        hp.listeners = [
            HoneypotListenerConfig(
                name="ssh-loopback",
                service="ssh",
                bind="127.0.0.1",
                port=2222,
                protocol="tcp",
            ),
            HoneypotListenerConfig(
                name="generic-loopback",
                service="generic-tcp",
                bind="127.0.0.1",
                port=2323,
                protocol="tcp",
            ),
        ]
    if not hp.allowed_bind_addresses:
        hp.allowed_bind_addresses = ["127.0.0.1"]
    if not hp.allowed_ports:
        hp.allowed_ports = sorted({listener.port for listener in hp.listeners})
    if not args.yes:
        try:
            answer = input("Type 'enable honeypot' to confirm host deployment: ")
        except EOFError:
            answer = ""
        if answer.strip() != "enable honeypot":
            print("wyrm: confirmation did not match; honeypot remains disabled")
            return 1
    hp.deployment_profile = "host"
    hp.host_deployment_confirmed = True
    hp.enabled = True
    config.save(args.config)
    if args.no_start:
        print(
            "wyrm: honeypot enabled; start it with "
            "systemctl enable --now wyrm-honeypot.service"
        )
        return 0
    proc = run(["systemctl", "enable", "--now", "wyrm-honeypot.service"], timeout=30)
    if proc.returncode == 0:
        print("wyrm: honeypot enabled and started")
        return 0
    print(
        "wyrm: honeypot enabled, but service start failed; run: "
        "sudo systemctl enable --now wyrm-honeypot.service",
        file=sys.stderr,
    )
    return 1


def _honeypot_disable(args) -> int:
    config = _load(args)
    config.honeypot.enabled = False
    config.honeypot.host_deployment_confirmed = False
    config.save(args.config)
    if args.no_stop:
        print(
            "wyrm: honeypot disabled; stop it with "
            "systemctl disable --now wyrm-honeypot.service"
        )
        return 0
    proc = run(["systemctl", "disable", "--now", "wyrm-honeypot.service"], timeout=30)
    if proc.returncode == 0:
        print("wyrm: honeypot disabled and stopped")
        return 0
    print(
        "wyrm: honeypot disabled, but service stop failed; run: "
        "sudo systemctl disable --now wyrm-honeypot.service",
        file=sys.stderr,
    )
    return 1


def cmd_honeypot(args) -> int:
    from wyrm_pot.honeypot import collect_honeypot_health, run_honeypot

    if args.action == "enable":
        return _honeypot_enable(args)
    if args.action == "disable":
        return _honeypot_disable(args)

    config = _load(args)
    if args.action == "status":
        data = collect_honeypot_health(config)
        if args.json:
            print(json.dumps(data, indent=2, sort_keys=True))
        elif data is None:
            print("honeypot: disabled (honeypot.enabled=false)")
        else:
            print(
                f"honeypot: {data.get('state')} "
                f"({len(data.get('listeners', []))} listener(s), "
                f"{data.get('events', 0)} event(s))"
            )
        return 0
    if args.action == "run":
        return run_honeypot(config)
    print(f"wyrm: unknown honeypot action: {args.action}", file=sys.stderr)
    return 2


