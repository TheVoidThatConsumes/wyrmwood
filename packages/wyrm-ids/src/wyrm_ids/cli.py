from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import socket
import subprocess
import threading
import sys
import tempfile
import time
from dataclasses import replace
from pathlib import Path

from wyrm import __version__
from wyrm.alerts import append_alerts, load_alerts
from wyrm.cliutil import (
    add_config as _add_config,
    load_config as _load,
    load_config_or_default as _load_or_default,
)
from wyrm.config import DEFAULT_CONFIG_PATH, Config
from .detector import Alert, process_pcap, process_pcap_full
from .doctor import format_checks, run_doctor
from .outbox import Outbox
from .report import build_csv, build_markdown
from .sinks import emit
from .system import capture_exec, ensure_monitor, format_status, retention, service_action, status
from wyrm.util import is_root, now_iso, safe_text, which
from .watchdog import run_watchdog



def register(sub) -> None:
    """Add the IDS subcommands to the shared ``wyrm`` parser."""
    from wyrm.events import register_publisher

    from .outbox import publish_events

    register_publisher(publish_events)
    existing = set(sub.choices)

    p = sub.add_parser("init", help="write a config file")
    _add_config(p)
    p.add_argument("--interface", default="wlan1")
    p.add_argument("--channel", type=int, default=6)
    p.add_argument("--spool-dir", default=None)
    p.add_argument("--alert-file", default=None)
    p.add_argument("--output", default=None)
    p.add_argument("--force", action="store_true")

    p = sub.add_parser(
        "install",
        help="one-command install + first-run wizard (same-LAN, offline-first)",
    )
    _add_config(p)
    p.add_argument("--interface", default="wlan1", help="monitor interface (default: wlan1)")
    p.add_argument("--channel", type=int, default=6, help="monitor channel (default: 6)")
    p.add_argument(
        "--vpn",
        choices=["none", "wireguard", "strongswan"],
        default="none",
        help="optional LAN-only VPN (default: none; no public relay)",
    )
    p.add_argument(
        "--siem",
        choices=["none", "local", "remote"],
        default="none",
        help="none/local keep alerts on this appliance; remote wires Oculi",
    )
    p.add_argument(
        "--oculi-url",
        default=None,
        help="Oculi base URL (required with --siem remote)",
    )
    p.add_argument(
        "--token-file",
        default=None,
        help="file containing the Oculi bearer token (required with "
        "--siem remote); the token is never printed or placed in argv",
    )
    p.add_argument(
        "--non-interactive",
        action="store_true",
        help="never prompt; fully scriptable (existing configs still need --yes)",
    )
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="print the planned actions and change nothing",
    )
    p.add_argument(
        "--yes",
        action="store_true",
        help="replace an existing config without asking",
    )

    p = sub.add_parser("doctor", help="check the sensor end to end")
    _add_config(p)
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("ensure-monitor", help="put the interface into monitor mode")
    _add_config(p)

    p = sub.add_parser("capture", help="supervise tcpdump on one or more interfaces")
    _add_config(p)

    p = sub.add_parser("watchdog", help="process new pcaps and write alerts")
    _add_config(p)
    p.add_argument("--once", action="store_true")
    p.add_argument("--interval", type=float, default=2.0)

    p = sub.add_parser(
        "detect",
        help="run the detector on an existing pcap",
        description=(
            "Run the detector on an existing pcap. Exit codes: 0 when alerts "
            "were found, 1 when none were found, 2 on error (including a "
            "capture with no parsable frames)."
        ),
    )
    _add_config(p)
    p.add_argument("pcap")
    p.add_argument("--json", action="store_true")
    p.add_argument(
        "--learn-aps",
        action="store_true",
        help="learn the authorized AP/SSID allowlists from beacons in the "
        "capture instead of detecting",
    )
    p.add_argument(
        "--write",
        action="store_true",
        help="with --learn-aps, merge the learned allowlists into the config",
    )

    p = sub.add_parser(
        "respond",
        help="opt-in active response with dry-run, allowlist and rate limits",
    )
    _add_config(p)
    p.add_argument("--pcap", default=None)
    p.add_argument("--since", default=None)
    p.add_argument("--limit", type=int, default=None)
    p.add_argument("--apply", action="store_true", help="actually install blocks")
    p.add_argument(
        "--verify-audit",
        action="store_true",
        help="verify the response audit hash chain and exit",
    )
    p.add_argument(
        "--unblock",
        default=None,
        metavar="MAC",
        help="remove a single active-response block for this MAC",
    )
    p.add_argument(
        "--flush",
        action="store_true",
        help="remove every active-response block and exit",
    )
    p.add_argument("--json", action="store_true")

    p = sub.add_parser(
        "audit",
        help="emit Gossamer Suite finding envelopes (scan, pcap or recent alerts)",
        description=(
            "Emit one Gossamer Suite finding envelope. Exit codes: 0 when the "
            "gate is clean (no HIGH+ and no non-scored coverage gap), 1 when a "
            "HIGH+ finding or a coverage gap is present, 2 on a usage error or "
            "a config error without --json (with --json a config error still "
            "yields an envelope and exit 1)."
        ),
    )
    _add_config(p)
    p.add_argument("--pcap", default=None, help="audit an existing pcap")
    p.add_argument("--since", default=None, help="audit recent alerts, e.g. 24h")
    p.add_argument("--limit", type=int, default=None)
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("enforcer", help="inspect the root enforcement helper")
    _add_config(p)
    esub = p.add_subparsers(dest="action", required=False)
    p.set_defaults(action="verify", json=False)
    everify = esub.add_parser(
        "verify", help="verify the HMAC-chained enforcer audit log"
    )
    _add_config(everify)
    everify.add_argument(
        "--key",
        default=None,
        metavar="PATH",
        help="explicit audit key (default: the TPM-unsealed runtime key, else "
        "/etc/wyrm/enforcer-audit.key)",
    )
    everify.add_argument("--json", action="store_true")

    p = sub.add_parser("alerts", help="query the alert log")
    _add_config(p)
    p.add_argument("--since", default=None, help="e.g. 1h, 24h, 7d")
    p.add_argument("--type", default=None)
    p.add_argument("--severity", default=None)
    p.add_argument("--source", default=None, help="wyrm-ids (accepts legacy wyrm)")
    p.add_argument("--limit", type=int, default=50)
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("report", help="build a Markdown or CSV report")
    _add_config(p)
    p.add_argument("--since", default=None)
    p.add_argument("--source", default=None)
    p.add_argument("--format", choices=["markdown", "csv"], default="markdown")
    p.add_argument("--redact-macs", action="store_true")
    p.add_argument("--output", default=None)

    p = sub.add_parser("status", help="show sensor status")
    _add_config(p)
    p.add_argument("--json", action="store_true")

    for action in ("start", "stop", "restart"):
        p = sub.add_parser(action, help=f"{action} capture + detector services")
        _add_config(p)

    p = sub.add_parser("retention", help="delete old pcaps and alerts")
    _add_config(p)

    p = sub.add_parser("health", help="inspect or emit a wyrm-health heartbeat")
    _add_config(p)
    hsub = p.add_subparsers(dest="action", required=False)
    p.set_defaults(action="status", json=False)
    hstatus = hsub.add_parser("status")
    _add_config(hstatus)
    hstatus.add_argument("--json", action="store_true")
    hemit = hsub.add_parser("emit")
    _add_config(hemit)
    hemit.add_argument("--json", action="store_true")

    p = sub.add_parser("capabilities", help="report platform capture/scan capability")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("scan", help="scan-only AP inventory and rogue/evil-twin checks")
    _add_config(p)
    p.add_argument("--interface", default=None)
    p.add_argument("--json", action="store_true")
    p.add_argument("--loop", action="store_true")
    p.add_argument("--interval", type=float, default=60.0)

    pfleet = sub.add_parser(
        "fleet", help="signed fleet config-agent (Oculi owns fleet state)"
    )
    pfleet.add_argument("action", nargs="?", default="status", choices=["status", "sync"])
    _add_config(pfleet)

    p = sub.add_parser("outbox", help="inspect or run the Oculi delivery outbox")
    _add_config(p)
    osub = p.add_subparsers(dest="action", required=False)
    p.set_defaults(action="status", json=False)
    ostatus = osub.add_parser("status")
    _add_config(ostatus)
    ostatus.add_argument("--json", action="store_true")
    orun = osub.add_parser("run")
    _add_config(orun)
    orun.add_argument("--once", action="store_true")
    orun.add_argument("--force", action="store_true")
    orun.add_argument("--interval", type=float, default=2.0)
    orun.add_argument("--batch-size", type=int, default=10,
                      help="events per poll (default 10; rate stays below Oculi's limiter)")

    p = sub.add_parser("nids", help="tail Suricata/Zeek logs into the Oculi outbox")
    _add_config(p)
    nsub = p.add_subparsers(dest="action", required=False)
    p.set_defaults(action="status", json=False)
    nstatus = nsub.add_parser("status", help="show source counts, log ages and offset lag")
    _add_config(nstatus)
    nstatus.add_argument("--json", action="store_true")
    nrun = nsub.add_parser("run", help="tail logs once or continuously")
    _add_config(nrun)
    nrun.add_argument("--once", action="store_true")
    nrun.add_argument("--interval", type=float, default=2.0)
    nenable = nsub.add_parser("enable", help="enable NIDS log tailing")
    _add_config(nenable)
    nenable.add_argument(
        "--source",
        choices=("vpn", "mirror"),
        default=None,
        help="wire a plaintext chokepoint preset (VPN tunnel or AP mirror): "
        "resolves the Suricata EVE path and enables flow metadata",
    )
    nenable.add_argument(
        "--suricata-eve",
        action="append",
        default=None,
        metavar="PATH",
        help="Suricata eve.json path (repeatable; overrides a --source default)",
    )
    nenable.add_argument(
        "--zeek-log-dir",
        default=None,
        metavar="DIR",
        help="Zeek log directory (LogAscii::use_json=T)",
    )
    nenable.add_argument(
        "--include-flows",
        action="store_true",
        help="also ingest flow/dns/tls/http observations",
    )
    nenable.add_argument("--max-events-per-pass", type=int, default=None)
    ndisable = nsub.add_parser("disable", help="disable NIDS log tailing")
    _add_config(ndisable)

    p = sub.add_parser("replay", help="process a pcap into local alerts + configured sinks")
    _add_config(p)
    p.add_argument("pcap")
    p.add_argument("--no-local", action="store_true", help="do not append to alerts.jsonl")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("config", help="show or change config values")
    _add_config(p)
    csub = p.add_subparsers(dest="action", required=False)
    p.set_defaults(action="show", json=False, show_secrets=False)
    cshow = csub.add_parser("show")
    cshow.add_argument("--json", action="store_true")
    cshow.add_argument(
        "--show-secrets",
        action="store_true",
        help="print secret values (tokens/keys) instead of ***",
    )
    cset = csub.add_parser("set")
    cset.add_argument("key")
    cset.add_argument("value")
    coculi = csub.add_parser("oculi")
    coculi.add_argument("--url", required=True)
    coculi.add_argument("--token-file", default=None, help="read the token from a file")
    coculi.add_argument("--token-stdin", action="store_true", help="read the token from stdin")
    coculi.add_argument("--host", default=None)
    coculi.add_argument("--source", choices=["wyrm-ids", "wyrm"], default="wyrm-ids")
    coculi.add_argument("--ca", default=None)
    coculi.add_argument("--verify-tls", dest="verify_tls", action="store_true", default=True)
    coculi.add_argument("--no-verify-tls", dest="verify_tls", action="store_false")
    cret = csub.add_parser("retention")
    cret.add_argument("--pcap-days", type=int, required=True)
    cret.add_argument("--alert-days", type=int, default=None)

    p = sub.add_parser("location", help="multi-sensor trilateration (export/solve)")
    _add_config(p)
    lsub = p.add_subparsers(dest="action", required=True)
    lexport = lsub.add_parser("export", help="export this sensor's signal observations")
    _add_config(lexport)
    lexport.add_argument("--output", default=None)
    lsolve = lsub.add_parser("solve", help="trilaterate targets from sensor exports")
    _add_config(lsolve)
    lsolve.add_argument("--obs", nargs="+", required=True, help="location export JSON files")
    lsolve.add_argument("--json", action="store_true")
    lgps = lsub.add_parser("gps", help="query gpsd for a position fix")
    _add_config(lgps)
    lgps.add_argument("--host", default="127.0.0.1")
    lgps.add_argument("--port", type=int, default=2947)

    p = sub.add_parser("devices", help="inspect the device-timeline store")
    _add_config(p)
    p.add_argument("--json", action="store_true")
    p.add_argument("--mac", default=None, help="show one device by MAC")
    p.add_argument("--emit", action="store_true",
                   help="enqueue the full inventory to Oculi")

    p = sub.add_parser("mirror", help="AP mirror-port / SPAN capture (full L7)")
    _add_config(p)
    msub = p.add_subparsers(dest="action", required=False)
    p.set_defaults(action="status", json=False)
    mstatus = msub.add_parser("status", help="show mirror capture status")
    _add_config(mstatus)
    mstatus.add_argument("--json", action="store_true")
    mcapture = msub.add_parser("capture", help="run the mirror capture loop")
    _add_config(mcapture)
    mcheck = msub.add_parser("check", help="verify the mirror feed")
    _add_config(mcheck)
    mcheck.add_argument("--json", action="store_true")
    menable = msub.add_parser("enable", help="one-shot: enable mirror capture")
    _add_config(menable)
    menable.add_argument("--interface", required=True)
    mdisable = msub.add_parser("disable", help="disable mirror capture")
    _add_config(mdisable)

    p = sub.add_parser(
        "control",
        help="enable the local control API and pair Oculi",
    )
    _add_config(p)
    csub = p.add_subparsers(dest="action", required=False)
    p.set_defaults(
        action="enable", oculi_config=None, oculi_token_file=None, json=False
    )
    cenable = csub.add_parser("enable")
    _add_config(cenable)
    cenable.add_argument("--oculi-config", default=None, metavar="PATH")
    cenable.add_argument("--oculi-token-file", default=None, metavar="PATH")
    cenable.add_argument("--json", action="store_true")
    cserve = csub.add_parser(
        "serve",
        help="run the control API in the foreground (wyrm-control.service)",
    )
    _add_config(cserve)

    p = sub.add_parser(
        "router",
        help="pair Oculi with the OpenWrt router enforcer over SSH",
    )
    rsub = p.add_subparsers(dest="action", required=False)
    p.set_defaults(
        action="status",
        host=None,
        oculi_config=None,
        token_file=None,
        ca_file=None,
        json=False,
    )
    rpair = rsub.add_parser("pair")
    rpair.add_argument(
        "--host",
        default=None,
        metavar="[USER@]HOST",
        help="router SSH target (default: the default gateway)",
    )
    rpair.add_argument("--oculi-config", default=None, metavar="PATH")
    rpair.add_argument("--token-file", default=None, metavar="PATH")
    rpair.add_argument("--ca-file", default=None, metavar="PATH")
    rpair.add_argument("--json", action="store_true")
    rstatus = rsub.add_parser("status")
    rstatus.add_argument("--oculi-config", default=None, metavar="PATH")
    rstatus.add_argument("--json", action="store_true")

    p = sub.add_parser("update", help="install the newest signed release")
    p.add_argument("--check", action="store_true", help="check for an update and exit")
    p.add_argument("--dry-run", action="store_true", help="verify without installing")
    p.add_argument(
        "--release", default=None, metavar="PATH",
        help="advanced: explicit signed release tarball",
    )
    p.add_argument("--pubkey", default=None, metavar="PATH", help=argparse.SUPPRESS)

    p = sub.add_parser(
        "config-migrate",
        help="migrate the config schema (not a software update)",
    )
    _add_config(p)
    p.add_argument(
        "--check",
        "--dry-run",
        action="store_true",
        dest="check",
        help="show what would change without writing",
    )
    p.add_argument("--rollback", default=None, metavar="BACKUP")

    p = sub.add_parser("test", help="verify the detector on a pcap or a live own-AP deauth")
    _add_config(p)
    p.add_argument("--pcap", default=None)
    p.add_argument("--interface", default=None)
    p.add_argument("--bssid", default=None)
    p.add_argument("--i-own-this-ap", action="store_true")
    p.add_argument("--timeout", type=int, default=20)

    for name in set(sub.choices) - existing:
        sub.choices[name].set_defaults(handler=dispatch)


def _print_alerts(alerts: list[Alert], as_json: bool = False) -> None:
    if as_json:
        for alert in alerts:
            print(json.dumps(alert.to_dict(), sort_keys=True))
        return
    if not alerts:
        print("no alerts")
        return
    print(f"{'TIME':20} {'TYPE':18} {'SEV':8} {'SRC':18} {'BSSID':18} {'COUNT':>5}")
    for a in alerts:
        print(
            f"{a.timestamp[:19]:20} {a.type:18} {a.severity:8} "
            f"{(a.src_mac or '-'):18} {(a.bssid or '-'):18} {a.count:5}"
        )


def _alert_table(rows: list[dict]) -> None:
    if not rows:
        print("no alerts")
        return
    print(f"{'TIME':20} {'TYPE':18} {'SEV':8} {'SRC':18} {'BSSID':18} {'COUNT':>5}")
    for r in rows:
        print(
            f"{str(r.get('timestamp',''))[:19]:20} {str(r.get('type','')):18} "
            f"{str(r.get('severity','')):8} {str(r.get('src_mac') or '-'):18} "
            f"{str(r.get('bssid') or '-'):18} {str(r.get('count', '')):>5}"
        )


def cmd_init(args) -> int:
    output = Path(args.output or args.config)
    if output.exists() and not args.force:
        print(f"wyrm: {output} exists; use --force to overwrite")
        return 1
    config = Config(interface=args.interface, channel=args.channel)
    if args.spool_dir:
        config.spool_dir = args.spool_dir
    if args.alert_file:
        config.alert_file = args.alert_file
    try:
        path = config.save(output)
    except OSError as exc:
        print(f"wyrm: cannot write {output}: {exc.strerror or exc}", file=sys.stderr)
        print(f"      run: sudo wyrm init --output {output}", file=sys.stderr)
        return 2
    print(f"wyrm: wrote {path}")
    return 0


def cmd_doctor(args) -> int:
    if sys.platform != "linux":
        from .doctor import Check
        from wyrm.platform import probe

        cap = probe()
        config_path = getattr(args, "config", DEFAULT_CONFIG_PATH)
        checks = [
            Check("platform", "PASS", f"{cap.os_name} ({cap.tier})"),
            Check(
                "scan",
                "PASS" if cap.scan_mode else "FAIL",
                "OS WLAN scan is available" if cap.scan_mode else "no scan backend",
                "install iw / use a supported adapter" if not cap.scan_mode else "",
            ),
            Check(
                "capture",
                "PASS" if cap.monitor_mode else "WARN",
                f"backend={cap.capture_backend}",
                "full monitor needs a supported adapter; base mode is scan-only",
            ),
            Check(
                "config",
                "PASS" if Path(config_path).exists() else "WARN",
                config_path,
                "run `wyrm init` to write a config",
            ),
        ]
        if args.json:
            print(json.dumps([c.__dict__ for c in checks], indent=2))
        else:
            print(format_checks(checks))
        return 1 if any(c.status == "FAIL" for c in checks) else 0
    config = _load(args)
    checks = run_doctor(config, args.config)
    if args.json:
        print(json.dumps([c.__dict__ for c in checks], indent=2))
    else:
        print(format_checks(checks))
    return 1 if any(c.status == "FAIL" for c in checks) else 0


def cmd_capabilities(args) -> int:
    from wyrm.platform import probe

    cap = probe()
    if args.json:
        print(json.dumps(cap.to_dict(), indent=2, sort_keys=True))
        return 0
    print(f"os:        {cap.os_name}")
    print(f"adapter:   {cap.adapter or '-'} ({cap.adapter_type or '-'})")
    print(f"tier:      {cap.tier}")
    print(f"monitor:   {'yes' if cap.monitor_mode else 'no'}")
    print(f"scan:      {'yes' if cap.scan_mode else 'no'}")
    print(f"capture:   {cap.capture_backend}")
    print(f"service:   {cap.service_manager}")
    for note in cap.notes:
        print(f"note:      {note}")
    for adapter in cap.supported_adapters:
        print(f"adapter:   {adapter}")
    return 0


def cmd_scan(args) -> int:
    from wyrm.platform import ScanError
    from .scan import deliver, deliver_health, format_text, scan_health_event, scan_once

    config = _load_or_default(args)
    seen: dict[tuple[str, str | None, str | None], float] = {}
    cooldown = 3600.0
    interval = max(5.0, args.interval)
    failures = 0
    while True:
        cycle_start = now_iso()
        try:
            result = scan_once(config, interface=args.interface)
        except ScanError as exc:
            failures += 1
            print(f"wyrm: {exc}", file=sys.stderr)
            deliver_health(
                scan_health_event(
                    None,
                    config,
                    error=str(exc),
                    consecutive_failures=failures,
                    interval_start=cycle_start,
                    heartbeat_interval_s=int(interval),
                ),
                config,
            )
            if not args.loop:
                return 2
            time.sleep(interval)
            continue
        failures = 0
        deliver_health(
            scan_health_event(
                result,
                config,
                interval_start=cycle_start,
                heartbeat_interval_s=int(interval),
            ),
            config,
        )

        now = time.monotonic()
        seen = {key: when for key, when in seen.items() if now - when < cooldown}
        fresh = []
        for alert in result.alerts:
            key = (alert.type, alert.bssid, alert.ssid)
            if now - seen.get(key, -cooldown) < cooldown:
                continue
            seen[key] = now
            fresh.append(alert)
        result.alerts = fresh

        if args.json:
            print(json.dumps(result.to_dict(), indent=2, sort_keys=True, default=str))
        else:
            print(format_text(result))
        if fresh:
            delivered = deliver(fresh, config)
            if not args.json:
                print(f"delivered: {delivered}")
        if not args.loop:
            return 0
        time.sleep(interval)


def cmd_detect(args) -> int:
    if getattr(args, "learn_aps", False):
        from .detector import learn_authorized_aps

        learned = learn_authorized_aps(args.pcap)
        print(json.dumps(learned, indent=2, sort_keys=True))
        if args.write:
            from wyrm.config import default_config_path

            path = getattr(args, "config", None) or default_config_path()
            config = _load_or_default(args)
            detection = config.detection
            detection.rogue_ssid_allowlist = sorted(
                set(detection.rogue_ssid_allowlist)
                | set(learned["rogue_ssid_allowlist"])
            )
            detection.rogue_ap_allowlist = sorted(
                set(detection.rogue_ap_allowlist)
                | set(learned["rogue_ap_allowlist"])
            )
            saved = config.save(path)
            print(f"wyrm: merged allowlists into {saved}", file=sys.stderr)
        return 0
    config = _load_or_default(args)
    result = process_pcap_full(
        args.pcap,
        config.detection,
        default_channel=config.channel,
        state_dir=config.state_dir,
        persist_state=False,
    )
    alerts = result["alerts"]
    _print_alerts(alerts, as_json=args.json)
    if not result["frames"]:
        print(
            "wyrm: 0 frames parsed; unsupported linktype or header-only capture",
            file=sys.stderr,
        )
        return 2
    if result.get("truncated"):
        print(
            f"wyrm: partial capture ({result['truncated']}); "
            "alerts cover the readable frames",
            file=sys.stderr,
        )
    if (
        not config.detection.rogue_ap_allowlist
        and not config.detection.rogue_ssid_allowlist
    ):
        print(
            "wyrm: no rogue-AP/evil-twin allowlist configured; those checks "
            "are skipped (set detection.rogue_ssid_allowlist or "
            "detection.rogue_ap_allowlist)",
            file=sys.stderr,
        )
    return 0 if alerts else 1


def cmd_audit(args) -> int:
    from . import audit as audit_mod
    from wyrm.config import default_config_path

    path = getattr(args, "config", default_config_path())
    try:
        try:
            config = Config.load(path)
        except FileNotFoundError:
            config = Config()
    except (OSError, ValueError) as exc:
        # An unreadable (or unparseable) config must not silently fall back to
        # defaults. In --json mode the suite contract still gets a parseable
        # envelope.
        reason = f"config unreadable: {exc}"
        if not args.json:
            print(
                f"wyrm: {reason} (run with sudo or pass --config)",
                file=sys.stderr,
            )
            return 2
        report = audit_mod.envelope(
            [audit_mod.coverage_gap(reason)],
            warnings=[reason],
        )
        print(json.dumps(report, indent=2, sort_keys=True))
        return 1
    findings, warnings = audit_mod.collect(
        config, pcap=args.pcap, since=args.since, limit=args.limit
    )
    report = audit_mod.envelope(findings, warnings=warnings)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        counts = report["summary"]
        print(
            f"wyrmwood audit: {counts['total']} finding(s) "
            f"(HIGH+ {counts['CRITICAL'] + counts['HIGH']}, "
            f"non-scored {counts['non_scored_count']})"
        )
        for row in findings:
            print(f"  {row['severity']:<8} {row['id']}  {row['title']}")
        for warning in warnings:
            print(f"warning: {warning}")
    return 0 if audit_mod.gate_passed(report) else 1


def cmd_respond(args) -> int:
    from .respond import flush_blocklist, respond, unblock, verify_audit_chain

    config = _load(args)
    state_dir = Path(config.state_dir)
    writable = (
        os.access(state_dir, os.W_OK)
        if state_dir.exists()
        else os.access(state_dir.parent, os.W_OK)
    )
    if not writable:
        print(
            "wyrm: respond needs root or a writable state_dir "
            "(try sudo, or set state_dir in the config)",
            file=sys.stderr,
        )
        return 2
    if args.flush:
        result = flush_blocklist()
        if args.json:
            print(json.dumps(result, sort_keys=True))
        else:
            print(f"blocklist: {result['status']}")
        return 0
    if args.unblock:
        result = unblock(args.unblock)
        if args.json:
            print(json.dumps(result, sort_keys=True))
        else:
            print(f"{result['target']}: {result['status']}")
        return 0
    if args.verify_audit:
        result = verify_audit_chain(
            Path(config.state_dir) / "response-audit.jsonl"
        )
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        elif result["ok"]:
            print(
                f"audit chain OK: {result['checked']} row(s), "
                f"legacy {result['legacy']}"
            )
        else:
            print(
                f"audit chain BROKEN at row {result.get('broken_at')}: "
                f"{result.get('error')}",
                file=sys.stderr,
            )
        return 0 if result["ok"] else 1
    if args.apply and not config.response.enabled:
        print(
            "wyrm: --apply requires response.enabled=true in the config",
            file=sys.stderr,
        )
        return 2
    if args.pcap:
        alerts = process_pcap(
            args.pcap,
            config.detection,
            default_channel=config.channel,
            state_dir=config.state_dir,
        )
    elif args.since:
        from wyrm.alerts import load_alerts

        alerts = load_alerts(config.alert_file, since=args.since, limit=args.limit)
    else:
        from .scan import scan_once

        alerts = scan_once(config, interface=config.interface).alerts
    entries = [
        respond(alert, config, apply_override=args.apply) for alert in alerts
    ]
    if args.json:
        print(json.dumps(entries, indent=2, sort_keys=True))
    else:
        for entry in entries:
            print(
                f"{entry['result']:<8} {entry['alert_type'] or '-':<18} "
                f"{entry['target'] or '-':<18} {entry['reason']}"
            )
        if not entries:
            print("no alerts")
    return 1 if any(entry["result"] == "error" for entry in entries) else 0


def cmd_enforcer(args) -> int:
    from .enforcer import (
        AUDIT_KEY_PATH,
        RUNTIME_AUDIT_KEY_PATH,
        verify_audit_chain,
    )

    config = _load(args)
    audit_path = Path(config.state_dir) / "enforcer-audit.jsonl"

    def _readable(path: Path) -> bool:
        # Path.is_file() raises on an untraversable parent in Python 3.12, so
        # treat any OSError as "not readable".
        try:
            return path.is_file()
        except OSError:
            return False

    if args.key is not None:
        key_path = Path(args.key)
    elif _readable(RUNTIME_AUDIT_KEY_PATH):
        key_path = RUNTIME_AUDIT_KEY_PATH
    else:
        key_path = AUDIT_KEY_PATH

    try:
        result = verify_audit_chain(audit_path, key_path)
    except OSError as exc:
        result = {"ok": False, "error": str(exc), "checked": 0}

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    elif result["ok"]:
        print(f"enforcer audit chain OK: {result['checked']} row(s)")
    else:
        print(
            f"enforcer audit chain BROKEN at row {result.get('broken_at')}: "
            f"{result.get('error')}",
            file=sys.stderr,
        )
    return 0 if result["ok"] else 1


def cmd_alerts(args) -> int:
    if args.limit is not None and args.limit < 1:
        print("wyrm: --limit must be >= 1", file=sys.stderr)
        return 2
    config = _load(args)
    rows = load_alerts(
        config.alert_file,
        since=args.since,
        type_=args.type,
        min_severity=args.severity,
        source=args.source,
        limit=args.limit,
    )
    if args.json:
        for row in rows:
            print(json.dumps(row, sort_keys=True))
    else:
        _alert_table(rows)
    return 0


def cmd_report(args) -> int:
    config = _load(args)
    rows = load_alerts(config.alert_file, since=args.since, source=args.source)
    # A per-report random salt makes --redact-macs non-invertible: the same
    # MAC maps to the same pseudonym within one report, but without the salt
    # (which is discarded) the digest cannot be reversed or confirmed.
    salt = secrets.token_hex(16) if args.redact_macs else ""
    if args.format == "csv":
        text = build_csv(rows, redact=args.redact_macs, salt=salt)
    else:
        text = build_markdown(rows, redact=args.redact_macs, salt=salt)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"wyrm: wrote {args.output}")
    else:
        print(text)
    return 0


def cmd_status(args) -> int:
    if sys.platform != "linux":
        from wyrm.platform import probe

        cap = probe()
        if args.json:
            print(
                json.dumps(
                    {"version": __version__, "platform": cap.to_dict(), "mode": "base"},
                    indent=2,
                    sort_keys=True,
                )
            )
            return 0
        print(f"wyrm {__version__} — base mode on {cap.os_name}")
        print(f"adapter: {cap.adapter or '-'}  tier: {cap.tier}")
        print(f"monitor: {'yes' if cap.monitor_mode else 'no'}  scan: {'yes' if cap.scan_mode else 'no'}")
        print("next: wyrm capabilities  /  wyrm scan --json")
        return 0
    config = _load(args)
    data = status(config)
    if args.json:
        print(json.dumps(data, indent=2, default=str))
        return 0
    from .health import collect_health
    from wyrm.ui import ansi_enabled, render_dashboard

    if ansi_enabled():
        health = collect_health(config)
        print(
            render_dashboard(
                data,
                health,
                version=__version__,
                host=socket.gethostname(),
            )
        )
    else:
        print(format_status(data))
    return 0


def cmd_retention(args) -> int:
    config = _load(args)
    result = retention(config)
    outbox = result["outbox"]
    watcher = result["watcher"]
    print(
        f"removed {result['pcaps_removed']} pcap/done file(s), "
        f"{result['mirror_pcaps_removed']} mirror pcap(s), "
        f"{result['alerts_removed']} alert(s)"
    )
    print(
        f"outbox: removed {outbox['delivered_removed']} delivered, "
        f"{outbox['dead_removed']} dead/blocked, {outbox['capped_removed']} over cap; "
        f"{outbox['remaining_terminal']} terminal rows remain"
    )
    print(
        f"watcher: removed {watcher['removed']} stale state entries; "
        f"{watcher['remaining']} remain"
    )
    devices = result["devices"]
    print(
        f"devices: removed {devices['removed']} stale timeline entries; "
        f"{devices['remaining']} remain"
    )
    return 0


def cmd_replay(args) -> int:
    config = _load_or_default(args)
    alerts = process_pcap(
        args.pcap,
        config.detection,
        default_channel=config.channel,
        state_dir=config.state_dir,
    )
    try:
        if alerts and not args.no_local:
            append_alerts(alerts, config.alert_file)
        sink_results = emit(alerts, config)
        queued = 0
        if config.outputs.oculi_url:
            outbox = Outbox.from_config(config)
            try:
                queued = outbox.enqueue(alerts, config, replay=True)
            finally:
                outbox.close()
    except OSError as exc:
        print(f"wyrm: cannot write replay output: {exc.strerror or exc}", file=sys.stderr)
        print("      run: sudo wyrm replay ...", file=sys.stderr)
        return 2
    _print_alerts(alerts, as_json=args.json)
    if sink_results:
        print(f"sinks: {sink_results}")
    if queued:
        print(f"outbox_queued: {queued}")
    return 0 if alerts else 1


def cmd_health(args) -> int:
    from .health import collect_health, emit_health

    config = _load(args)
    if args.action == "status":
        result = collect_health(config)
        if getattr(args, "json", False):
            print(json.dumps(result, indent=2, sort_keys=True, default=str))
        else:
            for path, value in _flatten(result):
                print(f"{path} = {value}")
        return 0
    if args.action == "emit":
        result = emit_health(config)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result.get("status") in {"queued", "disabled"} else 1
    print(f"wyrm: unknown health action: {args.action}", file=sys.stderr)
    return 2


def cmd_fleet(args) -> int:
    from .fleet import FleetAgent, fleet_status

    config = _load(args)
    if args.action == "status":
        print(json.dumps(fleet_status(config), indent=2, sort_keys=True))
        return 0
    if not config.fleet.enabled:
        print("wyrm: fleet.enabled=false", file=sys.stderr)
        return 2
    status = FleetAgent(config).sync_once()
    print(json.dumps(status, indent=2, sort_keys=True))
    return 0 if not status.get("last_error") else 2


def cmd_outbox(args) -> int:
    config = _load(args)
    outbox = Outbox.from_config(config)
    try:
        if args.action == "status":
            stats = outbox.stats()
            if args.json:
                print(json.dumps(stats, indent=2, sort_keys=True))
            else:
                print(
                    f"outbox: {stats['pending']} pending, {stats['inflight']} inflight, "
                    f"{stats['accepted']} accepted, {stats['duplicate']} duplicate, "
                    f"{stats['dead']} dead, {stats['blocked']} blocked"
                )
                if stats["oldest_pending_age_s"] is not None:
                    print(f"oldest pending: {stats['oldest_pending_age_s']}s")
                if stats["last_error"]:
                    print(f"last error: {stats['last_error']}")
            return 0
        if args.action == "run":
            if args.once:
                result = outbox.run_once(config, force=args.force)
                print(json.dumps(result or {"status": "idle"}, sort_keys=True))
                return 0
            return outbox.run_forever(
                config, interval=args.interval,
                batch_size=getattr(args, "batch_size", 10))
        print(f"wyrm: unknown outbox action: {args.action}", file=sys.stderr)
        return 2
    finally:
        outbox.close()


def cmd_nids(args) -> int:
    from .nids import nids_status, run_nids

    config = _load(args)
    if args.action == "status":
        data = nids_status(config)
        if getattr(args, "json", False):
            print(json.dumps(data, indent=2, sort_keys=True))
        elif not data["enabled"]:
            print("nids: disabled (nids.enabled=false)")
        else:
            counts = data["source_counts"]
            print(
                f"nids: enabled ({counts['suricata']} Suricata path(s), "
                f"{counts['zeek']} Zeek log(s))"
            )
            print(
                f"log age: youngest={data['youngest_log_age_s']}s "
                f"oldest={data['oldest_log_age_s']}s"
            )
            print(
                f"offsets lag: {data['offsets_lag_bytes']} bytes, "
                f"malformed lines: {data['malformed_lines']}"
            )
        return 0

    if args.action == "enable":
        source = getattr(args, "source", None)
        eve_paths = getattr(args, "suricata_eve", None)
        if source:
            from .nids import resolve_source_preset

            try:
                config.nids.suricata_eve_paths = resolve_source_preset(
                    config, source, explicit_eve_paths=eve_paths
                )
            except ValueError as exc:
                print(f"wyrm: {exc}", file=sys.stderr)
                return 2
        elif eve_paths is not None:
            config.nids.suricata_eve_paths = list(eve_paths)
        zeek_dir = getattr(args, "zeek_log_dir", None)
        if zeek_dir is not None:
            config.nids.zeek_log_dir = zeek_dir
        if getattr(args, "include_flows", False):
            config.nids.include_flows = True
        max_events = getattr(args, "max_events_per_pass", None)
        if max_events is not None:
            config.nids.max_events_per_pass = max_events
        if not config.nids.suricata_eve_paths and not config.nids.zeek_log_dir.strip():
            print(
                "wyrm: nids enable requires a source: "
                "--source vpn|mirror, --suricata-eve PATH or --zeek-log-dir DIR",
                file=sys.stderr,
            )
            return 2
        config.nids.enabled = True
        try:
            config.save(args.config)
        except ValueError as exc:
            print(f"wyrm: {exc}", file=sys.stderr)
            return 2
        label = f"source {source}, " if source else ""
        flows = ", flows on" if config.nids.include_flows else ""
        print(
            "wyrm: NIDS tailing enabled "
            f"({label}{len(config.nids.suricata_eve_paths)} Suricata path(s), "
            f"{'1' if config.nids.zeek_log_dir else '0'} Zeek log dir{flows}); "
            "wyrmd supervises the producer (restart wyrmd if running)"
        )
        for path in config.nids.suricata_eve_paths:
            print(f"  tailing: {path}")
        if not config.outputs.oculi_url:
            print(
                "wyrm: warning: outputs.oculi_url is not set; NIDS events "
                "stay in the local outbox until Oculi is configured",
                file=sys.stderr,
            )
        return 0

    if args.action == "disable":
        config.nids.enabled = False
        config.save(args.config)
        print(
            "wyrm: NIDS tailing disabled "
            "(restart wyrmd to stop the producer: sudo systemctl restart wyrmd.service)"
        )
        return 0

    if args.action == "run":
        once = getattr(args, "once", False)
        queued = run_nids(
            config,
            once=once,
            interval=getattr(args, "interval", 2.0),
        )
        if once:
            stats = nids_status(config)
            print(
                json.dumps(
                    {"queued": queued, "sources": stats["source_counts"]},
                    sort_keys=True,
                )
            )
        return 0

    print(f"wyrm: unknown nids action: {args.action}", file=sys.stderr)
    return 2


def _redacted_config(data: dict, show_secrets: bool = False) -> dict:
    out = json.loads(json.dumps(data))
    if show_secrets:
        return out
    outputs = out.get("outputs") or {}
    for key in ("oculi_token", "elastic_api_key", "webhook_url"):
        if outputs.get(key):
            # Redaction placeholders, never secrets.
            outputs[key] = "***"  # nosec B105
    control = out.get("control") or {}
    if control.get("token"):
        control["token"] = "***"  # nosec B105
    fleet = out.get("fleet") or {}
    if fleet.get("token"):
        fleet["token"] = "***"  # nosec B105
    return out


def _flatten(data: dict, prefix: str = "") -> list[tuple[str, object]]:
    """Flatten a nested dict into dotted ``path = value`` pairs."""
    items: list[tuple[str, object]] = []
    for key, value in data.items():
        path = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(value, dict):
            items.extend(_flatten(value, path))
        elif isinstance(value, list):
            items.append((path, json.dumps(value)))
        else:
            items.append((path, value))
    return items


def cmd_config(args) -> int:
    config = _load(args)
    data = config.to_dict()
    needs_json = None

    if args.action == "show":
        redacted = _redacted_config(data, getattr(args, "show_secrets", False))
        if getattr(args, "json", False):
            print(json.dumps(redacted, indent=2, sort_keys=True))
        else:
            for path, value in _flatten(redacted):
                print(f"{path} = {value}")
        return 0

    if args.action == "set":
        keys = args.key.split(".")
        node = data
        for key in keys[:-1]:
            if not isinstance(node.get(key), dict):
                print(f"wyrm: unknown config path: {args.key}", file=sys.stderr)
                return 2
            node = node[key]
        leaf = keys[-1]
        if leaf not in node:
            print(f"wyrm: unknown config key: {args.key}", file=sys.stderr)
            return 2
        old_value = node.get(leaf)
        try:
            value = json.loads(args.value)
        except json.JSONDecodeError:
            value = args.value
        # A plain string for a list/dict field is the common mistake; say how
        # to pass it even when the value happens to be valid JSON elsewhere.
        if isinstance(old_value, (list, dict)) and not isinstance(value, (list, dict)):
            needs_json = args.key
        node[leaf] = value
        shown = (
            "***"
            if any(part in leaf.lower() for part in ("token", "key", "secret", "password", "webhook_url"))
            else repr(value)
        )
        changed = f"{args.key}={shown}"
    elif args.action == "oculi":
        token = None
        if args.token_file:
            try:
                token = Path(args.token_file).read_text(encoding="utf-8").strip()
            except OSError as exc:
                print(f"wyrm: cannot read token file: {exc}", file=sys.stderr)
                return 2
            try:
                mode = os.stat(args.token_file).st_mode
            except OSError:
                mode = 0
            if mode & 0o077:
                print(
                    "wyrm: warning: token file is group/other readable; "
                    "chmod 0600 it",
                    file=sys.stderr,
                )
        elif args.token_stdin:
            token = sys.stdin.readline().strip()
        if not token and sys.stdin.isatty():
            import getpass

            token = getpass.getpass("Oculi token: ").strip()
        if not token:
            print(
                "wyrm: no token provided; use --token-stdin or --token-file",
                file=sys.stderr,
            )
            return 2
        outputs = data["outputs"]
        outputs["oculi_url"] = args.url
        outputs["oculi_token"] = token
        outputs["oculi_source"] = args.source
        outputs["oculi_verify_tls"] = bool(args.verify_tls)
        outputs["oculi_ca"] = args.ca
        if args.ca:
            try:
                outputs["oculi_ca_sha256"] = hashlib.sha256(Path(args.ca).read_bytes()).hexdigest()
            except OSError as exc:
                print(f"wyrm: cannot read CA: {exc}", file=sys.stderr)
                return 2
        else:
            outputs["oculi_ca_sha256"] = None
        outputs["oculi_host"] = args.host
        changed = f"oculi_url={args.url} source={args.source}"
    elif args.action == "retention":
        data["retention"]["pcap_days"] = args.pcap_days
        if args.alert_days is not None:
            data["retention"]["alert_days"] = args.alert_days
        changed = f"retention.pcap_days={args.pcap_days}"
    else:
        print(f"wyrm: unknown config action: {args.action}", file=sys.stderr)
        return 2

    try:
        new_config = Config.from_dict(data)
        path = new_config.save(args.config)
    except ValueError as exc:
        hint = (
            f" (hint: {needs_json} takes a JSON value, e.g. "
            f"wyrm config set {needs_json} '[\"aa:bb:cc:dd:ee:ff\"]')"
            if needs_json
            else ""
        )
        print(f"wyrm: {exc}{hint}", file=sys.stderr)
        return 2
    print(f"wyrm: updated {path} ({changed})")
    return 0


def cmd_location(args) -> int:
    from pathlib import Path

    from .location import export_location, sensors_from_config, solve_locations

    config = _load(args)
    if args.action == "export":
        output = args.output
        payload = export_location(config, output=output)
        path = output or str(Path(config.state_dir) / "location-export.json")
        print(
            json.dumps(
                {
                    "path": path,
                    "sensor": payload["sensor"],
                    "observations": len(payload["observations"]),
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0
    if args.action == "solve":
        exports = []
        for path in args.obs:
            try:
                data = json.loads(Path(path).read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                print(f"wyrm: cannot read {path}: {exc}", file=sys.stderr)
                return 2
            exports.append(data)
        anchors = sensors_from_config(config)
        results = solve_locations(
            exports,
            sensors=anchors,
            p0=config.location.p0_dbm,
            n=config.location.path_loss_n,
        )
        if args.json:
            print(
                json.dumps(
                    {"anchors": sorted(anchors), "targets": results},
                    indent=2,
                    sort_keys=True,
                )
            )
            return 0
        if not anchors:
            print(
                "wyrm: no location.sensors with coordinates configured; "
                "anchors are required to solve",
                file=sys.stderr,
            )
            return 2
        print(f"{'BSSID':18} {'X':>8} {'Y':>8} {'ANCHORS':>7}  SSIDS")
        for entry in results.values():
            located = entry["located"]
            print(
                f"{entry['bssid']:18} "
                f"{entry['x'] if located else '-':>8} "
                f"{entry['y'] if located else '-':>8} "
                f"{entry['anchors']:>7}  {safe_text(','.join(entry['ssids'])) or '-'}"
            )
        return 0
    if args.action == "gps":
        from .location import query_gpsd

        result = query_gpsd(host=args.host, port=args.port)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result.get("class") == "TPV" else 1
    print(f"wyrm: unknown location action: {args.action}", file=sys.stderr)
    return 2


def cmd_devices(args) -> int:
    from .devices import DeviceStore, build_device_events, device_store_path

    config = _load(args)
    if args.emit:
        if not config.outputs.oculi_url:
            print("wyrm: Oculi is not configured", file=sys.stderr)
            return 2
        events = build_device_events(config)
        from .outbox import Outbox
        outbox = Outbox.from_config(config)
        try:
            queued = outbox.enqueue_events(events, config)
        finally:
            outbox.close()
        if events:
            store = DeviceStore(device_store_path(config))
            store.mark_emitted(
                {event["entities"]["mac"] for event in events}, now_iso()
            )
            store.save()
        print(json.dumps({"devices": len(events), "queued": queued},
                         sort_keys=True))
        return 0
    store = DeviceStore(device_store_path(config))
    devices = store.devices
    if args.mac:
        entry = devices.get(args.mac.lower())
        if entry is None:
            print(f"wyrm: no device {args.mac}", file=sys.stderr)
            return 1
        devices = {args.mac.lower(): entry}
    if args.json:
        payload = {
            mac: {
                "ssids": sorted(entry["ssids"]),
                "channels": sorted(entry["channels"]),
                "vendor": entry.get("vendor"),
                "pmf": entry.get("pmf"),
                "kind": entry.get("kind"),
                "first_seen": entry.get("first_seen"),
                "last_seen": entry.get("last_seen"),
                "beacon_fingerprint": entry.get("beacon_fingerprint"),
                "rsn_digest": entry.get("rsn_digest"),
                "signal_mean_dbm": entry.get("signal_mean_dbm"),
                "counters": entry.get("counters") or {},
            }
            for mac, entry in sorted(devices.items())
        }
        print(json.dumps(payload, indent=2, sort_keys=True))
        return 0
    if not devices:
        print("no devices tracked yet")
        return 0
    print(f"{'MAC':18} {'KIND':8} {'VENDOR':14} {'SSIDS':24} {'FRAMES':>7}  LAST SEEN")
    for mac, entry in sorted(devices.items()):
        counters = entry.get("counters") or {}
        print(
            f"{mac:18} {entry.get('kind', '?'):8} {entry.get('vendor') or '-':14} "
            f"{safe_text(','.join(sorted(entry['ssids']))) or '-':24} {counters.get('frames', 0):>7}  "
            f"{entry.get('last_seen') or '-'}"
        )
    return 0


def cmd_mirror(args) -> int:
    from .system import mirror_capture_exec, mirror_status

    if args.action == "enable":
        config = _load(args)
        config.mirror.enabled = True
        config.mirror.interface = args.interface
        config.save(args.config)
        print(
            f"wyrm: mirror capture enabled on {args.interface}; "
            "restart the supervisor: sudo systemctl restart wyrmd.service"
        )
        print(
            "  next: sudo wyrm nids enable --source mirror  "
            "# ship Suricata EVE events from the mirror NIC"
        )
        return 0
    if args.action == "disable":
        config = _load(args)
        config.mirror.enabled = False
        config.save(args.config)
        print(
            "wyrm: mirror capture disabled; "
            "restart the supervisor: sudo systemctl restart wyrmd.service"
        )
        return 0

    config = _load(args)
    if args.action == "capture":
        return mirror_capture_exec(config)
    data = mirror_status(config)
    if args.action == "status":
        if args.json:
            print(json.dumps(data, indent=2, sort_keys=True))
        else:
            if not data["enabled"]:
                print("mirror: disabled (mirror.enabled=false)")
            else:
                print(
                    f"mirror: {data['interface']} "
                    f"{'present' if data['present'] else 'MISSING'}"
                    + (", promisc" if data["promisc"] else ", NOT PROMISC")
                )
                print(
                    f"pcaps={data['pcaps']} bytes={data['bytes'] / 1024 / 1024:.1f} MiB "
                    f"newest_age_s={data['newest_age_s']} "
                    f"drops={data['drops_kernel_total'] + data['drops_interface_total']} "
                    f"restarts={data['restarts']}"
                )
        return 0
    # check
    healthy = bool(
        data["enabled"]
        and data["present"]
        and data["promisc"]
        and data["newest_age_s"] is not None
        and data["newest_age_s"] <= max(config.mirror.rotate_seconds * 2, 120)
    )
    verdict = "OK" if healthy else "FAIL"
    if args.json:
        print(json.dumps({**data, "verdict": verdict}, indent=2, sort_keys=True))
    else:
        print(f"mirror check: {verdict}")
        for key in ("interface", "present", "promisc", "newest_age_s"):
            print(f"  {key}: {data[key]}")
    return 0 if healthy else 1


def cmd_router(args) -> int:
    from .router import PairingError, pair, status

    try:
        if args.action == "pair":
            result = pair(
                args.host,
                oculi_config=args.oculi_config,
                token_file=args.token_file,
                ca_file=args.ca_file,
            )
        else:
            result = status(oculi_config=args.oculi_config)
    except PairingError as exc:
        print(f"wyrm: {exc}", file=sys.stderr)
        return 2
    if getattr(args, "json", False):
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    if args.action == "pair":
        print(f"router: {result['host']} ({result['base_url']})")
        print(f"Oculi config: {result['oculi_config']}")
        print(f"Router token: {result['token_file']} (0600)")
        print(f"Router CA: {result['cafile']}")
        print(f"capabilities: {', '.join(result['capabilities']) or 'none'}")
        print("Oculi: restart required to load the new token and CA")
    else:
        print(f"router: {result['base_url']}")
        print(f"capabilities: {', '.join(result['capabilities']) or 'none'}")
        for name, detail in sorted(result.get("details", {}).items()):
            state = "supported" if detail.get("supported") else "unsupported"
            reason = detail.get("reason")
            print(f"  {name}: {state}{f' ({reason})' if reason else ''}")
    return 0


def cmd_control(args) -> int:
    if getattr(args, "action", "enable") == "serve":
        from .control import ControlServer

        config = _load(args)
        server = ControlServer(config)
        server.start()
        print(f"wyrm: control API listening on {server.url}", flush=True)
        stop = threading.Event()
        try:
            while True:
                stop.wait(3600)
        except KeyboardInterrupt:
            pass
        finally:
            server.stop()
        return 0

    from wyrm.pairing import PairingError, oculi_running, pair_oculi

    if not is_root():
        print(
            "wyrm: control pairing needs root; run: sudo wyrm control",
            file=sys.stderr,
        )
        return 2
    config = _load(args)
    try:
        result = pair_oculi(
            config,
            args.config,
            oculi_config=getattr(args, "oculi_config", None),
            oculi_token_file=getattr(args, "oculi_token_file", None),
        )
    except PairingError as exc:
        print(f"wyrm: {exc}", file=sys.stderr)
        return 2
    try:
        subprocess.run(
            ["systemctl", "enable", "--now", "wyrm-enforcer.service"],
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(
            ["systemctl", "enable", "wyrm-control.service"],
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(
            ["systemctl", "restart", "wyrm-control.service"],
            check=True,
            capture_output=True,
            text=True,
        )
        result["control_started"] = True
    except (OSError, subprocess.CalledProcessError) as exc:
        result["control_started"] = False
        result["error"] = f"control service start failed: {exc}"
        if getattr(args, "json", False):
            print(json.dumps(result, indent=2, sort_keys=True))
        else:
            print("wyrm: control API configured, but wyrm-control did not start", file=sys.stderr)
        return 1
    result["oculi_restart_required"] = oculi_running(
        result.get("oculi_user_uid")
    )
    if getattr(args, "json", False):
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"control API: enabled on 127.0.0.1:{result['port']}")
        print(f"Oculi config: {result['oculi_config']}")
        print(f"Oculi token file: {result['oculi_token_file']} (0600)")
        print("wyrm-enforcer + wyrm-control (wyrm-control.service): started")
        if result["oculi_restart_required"]:
            print("Oculi: restart required to load the new token")
    return 0


def cmd_update(args) -> int:
    from wyrm.update import UpdateError, run_update

    try:
        return run_update(
            explicit=Path(args.release) if args.release else None,
            pubkey=Path(args.pubkey) if args.pubkey else None,
            check_only=args.check,
            dry_run=args.dry_run,
        )
    except UpdateError as exc:
        print(f"wyrm: {exc}", file=sys.stderr)
        return 2


def cmd_upgrade(args) -> int:
    from wyrm.upgrade import rollback_config, upgrade_config

    if args.rollback:
        result = rollback_config(args.config, args.rollback)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    result = upgrade_config(args.config, check=args.check)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def cmd_test(args) -> int:
    if args.pcap:
        config = _load_or_default(args)
        alerts = process_pcap(
            args.pcap,
            config.detection,
            default_channel=config.channel,
            state_dir=config.state_dir,
        )
        _print_alerts(alerts)
        if not alerts:
            print("FAIL: no alerts from pcap", file=sys.stderr)
            return 1
        print(f"PASS: {len(alerts)} alert(s) from pcap")
        return 0

    if not args.i_own_this_ap:
        print(
            "wyrm: refusing to send deauth frames without --i-own-this-ap.\n"
            "Only test an AP you own or have written permission to test.",
            file=sys.stderr,
        )
        return 2
    if not args.bssid:
        print("wyrm: --bssid is required for a live test", file=sys.stderr)
        return 2
    if not is_root():
        print("wyrm: live test requires root (monitor mode + raw frames)", file=sys.stderr)
        return 2

    config = _load(args)
    if args.interface:
        config.interface = args.interface
    if ensure_monitor(config) != 0:
        return 1

    tcpdump = which("tcpdump")
    aireplay = which("aireplay-ng")
    if not tcpdump or not aireplay:
        print("wyrm: tcpdump and aireplay-ng are required", file=sys.stderr)
        return 2

    tmpdir = Path(tempfile.mkdtemp(prefix="wyrm-test-"))
    pcap = tmpdir / "deauth-test.pcap"
    cap = subprocess.Popen(
        [tcpdump, "-i", config.interface, "-y", "IEEE802_11_RADIO", "-w", str(pcap)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        time.sleep(2)
        try:
            subprocess.run(
                [aireplay, "--deauth", "1", "-a", args.bssid, config.interface],
                capture_output=True,
                text=True,
                timeout=max(5, args.timeout),
            )
        except subprocess.TimeoutExpired:
            print("wyrm: aireplay-ng timed out", file=sys.stderr)
        time.sleep(3)
    finally:
        cap.terminate()
        try:
            cap.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cap.kill()

    if not pcap.exists() or pcap.stat().st_size == 0:
        print("FAIL: capture is empty (monitor mode or channel problem)", file=sys.stderr)
        return 1

    # A real own-AP test sends one deauth frame. Enable single-frame visibility
    # for the test so PASS means "the sensor saw the frame", not "it saw 10".
    alerts = process_pcap(
        str(pcap),
        replace(config.detection, emit_single=True),
        default_channel=config.channel,
        state_dir=config.state_dir,
    )
    _print_alerts(alerts)
    deauth = [a for a in alerts if a.type in {"DEAUTH", "DEAUTH_FLOOD"}]
    if deauth:
        print(f"PASS: {len(deauth)} deauth alert(s); evidence={pcap}")
        return 0
    print(f"FAIL: capture has no deauth alert; evidence={pcap}", file=sys.stderr)
    return 1


def dispatch(args) -> int:
    if sys.platform != "linux" and args.command in {
        "ensure-monitor",
        "capture",
        "watchdog",
        "start",
        "stop",
        "restart",
        "vpn",
        "honeypot",
        "mirror",
        "location",
    }:
        print(
            "wyrm: this command needs the Linux sensor; use `wyrm scan` / "
            "`wyrm capabilities` locally or point the console at a remote sensor.",
            file=sys.stderr,
        )
        return 2
    if args.command == "install":
        from wyrm.wizard import run_install

        return run_install(args, dry_run=bool(args.dry_run))
    if args.command == "init":
        return cmd_init(args)
    if args.command == "doctor":
        return cmd_doctor(args)
    if args.command == "capabilities":
        return cmd_capabilities(args)
    if args.command == "scan":
        return cmd_scan(args)
    if args.command == "ensure-monitor":
        return ensure_monitor(_load(args))
    if args.command == "capture":
        return capture_exec(_load(args))
    if args.command == "watchdog":
        return run_watchdog(_load(args), interval=args.interval, once=args.once)
    if args.command == "detect":
        return cmd_detect(args)
    if args.command == "audit":
        return cmd_audit(args)
    if args.command == "respond":
        return cmd_respond(args)
    if args.command == "enforcer":
        return cmd_enforcer(args)
    if args.command == "alerts":
        return cmd_alerts(args)
    if args.command == "report":
        return cmd_report(args)
    if args.command == "status":
        return cmd_status(args)
    if args.command in {"start", "stop", "restart"}:
        return service_action(args.command)
    if args.command == "retention":
        return cmd_retention(args)
    if args.command == "replay":
        return cmd_replay(args)
    if args.command == "config":
        return cmd_config(args)
    if args.command == "outbox":
        return cmd_outbox(args)
    if args.command == "nids":
        return cmd_nids(args)
    if args.command == "health":
        return cmd_health(args)
    if args.command == "fleet":
        return cmd_fleet(args)
    if args.command == "location":
        return cmd_location(args)
    if args.command == "devices":
        return cmd_devices(args)
    if args.command == "mirror":
        return cmd_mirror(args)
    if args.command == "config-migrate":
        return cmd_upgrade(args)
    if args.command == "control":
        return cmd_control(args)
    if args.command == "router":
        return cmd_router(args)
    if args.command == "update":
        return cmd_update(args)
    if args.command == "test":
        return cmd_test(args)
    print(f"wyrm: unknown command {args.command}", file=sys.stderr)
    return 2


def build_parser() -> argparse.ArgumentParser:
    """Compatibility wrapper around the shared dispatcher parser."""
    from wyrm.cli import build_parser as _build_parser

    return _build_parser()


def main(argv: list[str] | None = None) -> int:
    from wyrm.cli import main as _main

    return _main(argv)


if __name__ == "__main__":
    raise SystemExit(main())
