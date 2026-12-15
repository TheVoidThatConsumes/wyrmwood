from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import replace
from pathlib import Path

from . import __version__
from .alerts import append_alerts, load_alerts
from .config import DEFAULT_CONFIG_PATH, Config
from .detector import Alert, process_pcap
from .doctor import format_checks, run_doctor
from .outbox import Outbox
from .report import build_csv, build_markdown
from .sinks import emit
from .system import (
    capture_exec,
    ensure_monitor,
    format_status,
    retention,
    service_action,
    status,
)
from .util import is_root, now_iso, run, safe_text, which
from .watchdog import run_watchdog


def _add_config(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--config",
        default=argparse.SUPPRESS,
        help=f"config path (default: {DEFAULT_CONFIG_PATH})",
    )


def _write_swanctl_tool_config(path: Path | None = None) -> None:
    """Silence swanctl's default plugin-list noise.

    swanctl's compiled default plugin list includes modules Debian ships
    statically/elsewhere, so every invocation prints 'failed to load
    plugin...' lines before working. Debian ships
    /etc/strongswan.d/swanctl.conf as a comment-only template; a per-tool
    load list fixes it. Operator-provided config (an active load line) is
    never touched.
    """
    import re

    target = path or Path("/etc/strongswan.d/swanctl.conf")
    if target.exists():
        try:
            text = target.read_text(encoding="utf-8")
        except OSError:
            return
        if re.search(r"^\s*load\s*=", text, re.MULTILINE):
            return  # explicitly configured; leave it alone
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            "swanctl {\n"
            "    load = pem pkcs1 x509 revocation constraints pubkey openssl random\n"
            "}\n",
            encoding="utf-8",
        )
        os.chmod(target, 0o644)
    except OSError:
        pass


def _make_wyrm_readable_dir(path: Path) -> None:
    """0750 root:wyrm: the wyrm service user must be able to stat secret
    files inside during config validation (0700 root breaks every wyrm
    process)."""
    try:
        import grp

        os.chown(path, 0, grp.getgrnam("wyrm").gr_gid)
    except (KeyError, PermissionError, OSError) as exc:
        print(
            f"wyrm: cannot make {path} group-readable by wyrm: {exc}",
            file=sys.stderr,
        )
        raise
    # Group-writable dir for the wyrm service; not world-accessible.
    try:
        os.chmod(path, 0o750)  # nosec B103
    except OSError as exc:
        print(f"wyrm: cannot set permissions on {path}: {exc}", file=sys.stderr)
        raise


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wyrm",
        description="Monitor-mode 802.11 IDS: deauth, disassoc and beacon-flood detection.",
    )
    parser.add_argument("--config", default=DEFAULT_CONFIG_PATH)
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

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
        help="none/local keep alerts on this appliance; remote wires Ocelli",
    )
    p.add_argument(
        "--ocelli-url",
        default=None,
        help="Ocelli base URL (required with --siem remote)",
    )
    p.add_argument(
        "--token-file",
        default=None,
        help="file containing the Ocelli bearer token (required with "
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

    p = sub.add_parser("detect", help="run the detector on an existing pcap")
    _add_config(p)
    p.add_argument("pcap")
    p.add_argument("--json", action="store_true")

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
    p.add_argument("--json", action="store_true")

    p = sub.add_parser(
        "audit",
        help="emit Gossamer Suite finding envelopes (scan, pcap or recent alerts)",
    )
    _add_config(p)
    p.add_argument("--pcap", default=None, help="audit an existing pcap")
    p.add_argument("--since", default=None, help="audit recent alerts, e.g. 24h")
    p.add_argument("--limit", type=int, default=None)
    p.add_argument("--json", action="store_true")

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
        "fleet", help="signed fleet config-agent (Ocelli owns fleet state)"
    )
    pfleet.add_argument("action", nargs="?", default="status", choices=["status", "sync"])
    _add_config(pfleet)

    p = sub.add_parser("vpn", help="manage the optional WireGuard VPN (disabled by default)")
    _add_config(p)
    vsub = p.add_subparsers(dest="action", required=False)
    p.set_defaults(action="status", json=False)
    vstatus = vsub.add_parser("status")
    _add_config(vstatus)
    vstatus.add_argument("--json", action="store_true")
    vverify = vsub.add_parser("verify", help="probe live VPN liveness")
    _add_config(vverify)
    vverify.add_argument("--write-state", action="store_true", help=argparse.SUPPRESS)
    vverify.add_argument("--json", action="store_true")
    vsync = vsub.add_parser(
        "secrets-sync", help="sync per-device IKEv2 secrets (root timer)"
    )
    _add_config(vsync)
    vsync.add_argument("--json", action="store_true")
    vrecover = vsub.add_parser(
        "recover",
        help="clear an unusable sealed global PSK and start per-device PSK mode",
    )
    _add_config(vrecover)
    vrecover.add_argument("--json", action="store_true")
    vadd = vsub.add_parser("add-peer")
    _add_config(vadd)
    vadd.add_argument("--name", required=True)
    vadd.add_argument(
        "--allowed-ips",
        default=None,
        help="comma-separated allowed IPs/CIDRs; default: next free address",
    )
    vadd.add_argument(
        "--public-key",
        default=None,
        help="client-generated WireGuard public key (no private key is "
        "created or stored on this host)",
    )
    vadd.add_argument(
        "--no-psk",
        action="store_true",
        help="do not generate a post-quantum hardening pre-shared key "
        "(default: generate a 256-bit PSK and embed it in the peer config/QR)",
    )
    vadd.add_argument("--json", action="store_true")
    vlist = vsub.add_parser("list")
    _add_config(vlist)
    vlist.add_argument("--include-revoked", action="store_true")
    vlist.add_argument("--json", action="store_true")
    vrev = vsub.add_parser("revoke")
    _add_config(vrev)
    vrev.add_argument("--name", required=True)
    vrev.add_argument("--json", action="store_true")
    vapply = vsub.add_parser("apply", help="create/update the interface when vpn.enabled=true")
    _add_config(vapply)
    vapply.add_argument("--json", action="store_true")
    vdown = vsub.add_parser("down", help="remove the WireGuard interface")
    _add_config(vdown)
    vdown.add_argument("--json", action="store_true")
    vwatch = vsub.add_parser("watch", help="emit WireGuard handshake transitions")
    _add_config(vwatch)
    vwatch.add_argument("--interval", type=float, default=15.0)
    vwatch.add_argument("--once", action="store_true")
    vwatch.add_argument("--json", action="store_true")
    vl7 = vsub.add_parser(
        "enable-l7", help="one-shot: enable the VPN-concentrator L7 path"
    )
    _add_config(vl7)
    vl7.add_argument("--interface", default="wg0")
    vd7 = vsub.add_parser("disable-l7", help="disable the VPN-concentrator L7 path")
    _add_config(vd7)
    vup = vsub.add_parser(
        "up",
        help="one-shot: enable config, create a peer, apply the tunnel, "
        "and start the units",
    )
    _add_config(vup)
    vup.add_argument("--interface", default=None)
    vup.add_argument(
        "--l7", action="store_true", help="also set vpn.suricata_interface"
    )
    vup.add_argument("--peer", default=None, help="create this peer (auto-allocated address)")
    vup.add_argument(
        "--public-key",
        default=None,
        help="use this client-generated public key for --peer "
        "(no private key is stored on this host)",
    )
    vup.add_argument("--json", action="store_true")
    # QOL short verbs: `wyrm vpn android phone` is the happy path; the
    # explicit `profile issue --kind ...` form remains for compatibility.
    for verb, kind, help_text in (
        ("android", "ikev2-psk-android", "issue an Android IKEv2 setup sheet"),
        ("ios", "ikev2-psk", "issue an Apple IKEv2 mobileconfig"),
        ("wireguard", "wireguard", "issue a WireGuard client config"),
    ):
        vshort = vsub.add_parser(verb, help=help_text)
        _add_config(vshort)
        vshort.add_argument("name")
        vshort.add_argument("--ttl", type=int, default=86400)
    vprof = vsub.add_parser(
        "profile",
        help="issue/list/revoke one-time client VPN profiles",
    )
    psub = vprof.add_subparsers(dest="profile_action", required=True)
    pi = psub.add_parser("issue")
    _add_config(pi)
    pi.add_argument("--name", required=True)
    pi.add_argument(
        "--kind",
        choices=("ikev2-psk", "ikev2-psk-android", "wireguard"),
        default="ikev2-psk",
        help="profile artifact type (default: ikev2-psk mobileconfig)",
    )
    pi.add_argument(
        "--ttl",
        type=int,
        default=86400,
        help="seconds before the one-time artifact expires (default 86400)",
    )
    pl = psub.add_parser("list")
    _add_config(pl)
    pr = psub.add_parser("revoke")
    _add_config(pr)
    pr.add_argument("--id", required=True)
    prot = psub.add_parser("rotate")
    _add_config(prot)
    prot.add_argument("--id", required=True)
    prot.add_argument(
        "--ttl",
        type=int,
        default=86400,
        help="seconds before the new one-time artifact expires (default 86400)",
    )
    veap = vsub.add_parser(
        "enable-ikev2",
        help="one-shot: built-in phone VPN (IKEv2/EAP) — no app on the phone",
    )
    _add_config(veap)
    veap.add_argument(
        "--username", default=None, help="the phone's login name (EAP mode)"
    )
    veap.add_argument(
        "--cert", default=None, help="server certificate (self-signed generated if omitted)"
    )
    veap.add_argument(
        "--password-file",
        default=None,
        help="EAP password file (a strong random one is generated if omitted)",
    )
    veap.add_argument(
        "--psk",
        action="store_true",
        help="PSK mode instead of EAP: no certificates, no username/password "
        "— the built-in client needs only server address + PSK",
    )
    veap.add_argument(
        "--psk-file",
        default=None,
        help="PSK file location (default: <strongswan-config-dir>/../private/wyrm.psk)",
    )
    veap.add_argument(
        "--l7",
        action="store_true",
        help="also point Suricata at the route-based xfrmi42 netdev "
        "(route-based mode is the default)",
    )
    veap.add_argument(
        "--no-start",
        action="store_true",
        help="configure only; do not enable/start wyrm-vpn.service",
    )
    veap.add_argument(
        "--endpoint",
        default=None,
        help="stable DNS name clients dial (overrides vpn.endpoint_name/"
        "vpn.public_endpoint)",
    )
    veap.add_argument(
        "--pq",
        action="store_true",
        help="use the post-quantum proposal aes256-sha256-x25519-ke1_mlkem768 "
        "(requires strongSwan >= 6.0.2 with OpenSSL 3.5+ and RFC 9370 clients; "
        "phones' native IKEv2 clients do not support it yet)",
    )
    veap.add_argument(
        "--rotate",
        "--force",
        dest="rotate",
        action="store_true",
        help="overwrite an existing PSK/password (breaks existing clients)",
    )
    veap.add_argument(
        "--qr",
        action="store_true",
        help="also write a scannable QR PNG next to the setup file",
    )
    veap.add_argument(
        "--no-seal",
        action="store_true",
        help="keep the PSK in a 0600 plaintext file instead of sealing it with systemd-creds",
    )
    veap.add_argument(
        "--seal-pcrs",
        default="0+7",
        help="TPM2 PCRs to seal against (default: 0+7; firmware/Secure Boot state)",
    )
    veap.add_argument(
        "--install",
        action="store_true",
        help="install strongSwan (swanctl) via the system package manager if missing",
    )
    vqr = vsub.add_parser(
        "qr",
        help="print a scannable WireGuard QR for a peer — the app configures itself",
    )
    _add_config(vqr)
    vqr.add_argument("--peer", required=True)
    vqr.add_argument("--full-tunnel", action="store_true")
    vqr.add_argument("--endpoint", default=None, help="override host:port (default: LAN IP:51820)")

    p = sub.add_parser("honeypot", help="inspect or run passive honeypot listeners")
    _add_config(p)
    hsub = p.add_subparsers(dest="action", required=False)
    p.set_defaults(action="status", json=False)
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

    p = sub.add_parser("outbox", help="inspect or run the Ocelli delivery outbox")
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
                      help="events per poll (default 10; rate stays below Ocelli's limiter)")

    p = sub.add_parser("nids", help="tail Suricata/Zeek logs into the Ocelli outbox")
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
        "--suricata-eve",
        action="append",
        default=None,
        metavar="PATH",
        help="Suricata eve.json path (repeatable)",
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
    cocelli = csub.add_parser("ocelli")
    cocelli.add_argument("--url", required=True)
    cocelli.add_argument("--token-file", default=None, help="read the token from a file")
    cocelli.add_argument("--token-stdin", action="store_true", help="read the token from stdin")
    cocelli.add_argument("--host", default=None)
    cocelli.add_argument("--source", choices=["wyrm-ids", "wyrm"], default="wyrm-ids")
    cocelli.add_argument("--ca", default=None)
    cocelli.add_argument("--verify-tls", dest="verify_tls", action="store_true", default=True)
    cocelli.add_argument("--no-verify-tls", dest="verify_tls", action="store_false")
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
                   help="enqueue the full inventory to Ocelli")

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
        help="enable the local control API and pair Ocelli",
    )
    _add_config(p)
    csub = p.add_subparsers(dest="action", required=False)
    p.set_defaults(
        action="enable", ocelli_config=None, ocelli_token_file=None, json=False
    )
    cenable = csub.add_parser("enable")
    _add_config(cenable)
    cenable.add_argument("--ocelli-config", default=None, metavar="PATH")
    cenable.add_argument("--ocelli-token-file", default=None, metavar="PATH")
    cenable.add_argument("--json", action="store_true")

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
    p.add_argument("--check", action="store_true")
    p.add_argument("--rollback", default=None, metavar="BACKUP")

    p = sub.add_parser("test", help="verify the detector on a pcap or a live own-AP deauth")
    _add_config(p)
    p.add_argument("--pcap", default=None)
    p.add_argument("--interface", default=None)
    p.add_argument("--bssid", default=None)
    p.add_argument("--i-own-this-ap", action="store_true")
    p.add_argument("--timeout", type=int, default=20)

    return parser


def _load(args) -> Config:
    return Config.load(getattr(args, "config", DEFAULT_CONFIG_PATH))


def _load_or_default(args) -> Config:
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
    path = config.save(output)
    print(f"wyrm: wrote {path}")
    return 0


def cmd_doctor(args) -> int:
    if sys.platform != "linux":
        from .doctor import Check
        from .platform import probe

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
    from .platform import probe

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
    from .platform import ScanError
    from .scan import (
        deliver,
        deliver_health,
        format_text,
        scan_health_event,
        scan_once,
    )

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
    config = _load_or_default(args)
    alerts = process_pcap(
        args.pcap,
        config.detection,
        default_channel=config.channel,
        state_dir=config.state_dir,
    )
    _print_alerts(alerts, as_json=args.json)
    return 0 if alerts else 1


def cmd_audit(args) -> int:
    from . import audit as audit_mod

    config = _load_or_default(args)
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
    from .respond import respond, verify_audit_chain

    config = _load(args)
    if args.verify_audit:
        from pathlib import Path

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
        from .alerts import load_alerts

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
    if args.format == "csv":
        text = build_csv(rows, redact=args.redact_macs)
    else:
        text = build_markdown(rows, redact=args.redact_macs)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"wyrm: wrote {args.output}")
    else:
        print(text)
    return 0


def cmd_status(args) -> int:
    if sys.platform != "linux":
        from .platform import probe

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
        print("next: wyrm capabilities  /  wyrm scan --once --json")
        return 0
    config = _load(args)
    data = status(config)
    if args.json:
        print(json.dumps(data, indent=2, default=str))
        return 0
    from .health import collect_health
    from .ui import ansi_enabled, render_dashboard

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
    if alerts and not args.no_local:
        append_alerts(alerts, config.alert_file)
    sink_results = emit(alerts, config)
    queued = 0
    if config.outputs.ocelli_url:
        outbox = Outbox.from_config(config)
        try:
            queued = outbox.enqueue(alerts, config, replay=True)
        finally:
            outbox.close()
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
        print(json.dumps(result, indent=2, sort_keys=True, default=str))
        return 0
    if args.action == "emit":
        result = emit_health(config)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result.get("status") in {"queued", "disabled"} else 1
    print(f"wyrm: unknown health action: {args.action}", file=sys.stderr)
    return 2


def _queue_vpn_event(
    config: Config,
    event: str,
    *,
    peer: str | None = None,
    public_key: str | None = None,
    reason: str | None = None,
) -> dict:
    from .contracts import vpn_event

    if not config.outputs.ocelli_url:
        return {"status": "disabled", "reason": "no Ocelli URL"}
    payload = vpn_event(
        host=config.outputs.ocelli_host or socket.gethostname(),
        timestamp=now_iso(),
        event=event,
        interface=config.vpn.interface,
        peer=peer,
        public_key=public_key,
        reason=reason,
        sensor_id=config.outputs.sensor_id,
    )
    outbox = Outbox.from_config(config)
    try:
        queued = outbox.enqueue_events([payload], config)
    finally:
        outbox.close()
    return {"status": "queued", "id": payload["id"], "queued": queued}


def _report_event_failure(event: dict | None) -> None:
    if event and event.get("status") == "error":
        print(f"wyrm: warning: VPN event not queued: {event.get('reason')}", file=sys.stderr)


def _start_vpn_service() -> bool:
    """Start the VPN unit; start strongSwan only when it is not running.

    Does not enable strongswan.service at boot (the installer --with-ikev2
    flag does that); this avoids hijacking an operator's unrelated
    strongSwan configuration.
    """
    if not which("systemctl"):
        return False
    active = run(["systemctl", "is-active", "strongswan.service"], timeout=15)
    if active.returncode != 0:
        start = run(["systemctl", "start", "strongswan.service"], timeout=30)
        if start.returncode != 0:
            print(
                "wyrm: strongSwan could not be started; install it first "
                "(installer flag --with-ikev2)",
                file=sys.stderr,
            )
            return False
        print(
            "wyrm: started strongswan (not enabled at boot; the installer "
            "--with-ikev2 flag enables it)"
        )
    proc = run(["systemctl", "enable", "--now", "wyrm-vpn.service"], timeout=120)
    return proc.returncode == 0


def _install_strongswan() -> bool:
    """Install strongSwan (swanctl) via the distro package manager.

    Mirrors the installer's --with-ikev2 packages so `vpn enable-ikev2
    --install` is one command. Returns True when swanctl is available
    afterwards.
    """
    if not is_root():
        print("wyrm: installing strongSwan requires root", file=sys.stderr)
        return False
    if which("apt-get"):
        cmds = [
            ["apt-get", "update", "-y"],
            ["apt-get", "install", "-y", "strongswan-swanctl", "charon-systemd"],
        ]
    elif which("dnf"):
        cmds = [["dnf", "install", "-y", "strongswan"]]
    elif which("pacman"):
        cmds = [["pacman", "-Sy", "--noconfirm", "strongswan"]]
    else:
        print("wyrm: no supported package manager found", file=sys.stderr)
        return False
    for cmd in cmds:
        print(f"wyrm: running {' '.join(cmd)}")
        proc = run(cmd, timeout=600)
        if proc.returncode != 0:
            print(f"wyrm: package command failed: {' '.join(cmd)}", file=sys.stderr)
            return False
    return which("swanctl") is not None


def _write_private_file(path: Path, data: bytes, uid: int | None) -> None:
    """Create/overwrite a 0600 file without following symlinks."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        if uid is not None:
            os.fchown(fd, uid, -1)
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def _write_vpn_setup(content: str, qr: bool) -> Path | None:
    """Write the phone-enrollment file (0600) to a runtime tmpfs path.

    The raw PSK/password is never printed; callers print only the returned
    path. The file is opened O_NOFOLLOW and written through the descriptor so
    a user-controlled runtime directory cannot race a symlink.
    """
    uid_env = os.environ.get("SUDO_UID")
    candidates: list[tuple[Path, int | None]] = []
    if uid_env and uid_env.isdigit():
        candidates.append((Path(f"/run/user/{uid_env}"), int(uid_env)))
    candidates.append((Path("/run"), None))
    for base, uid in candidates:
        try:
            if uid is not None:
                base.mkdir(mode=0o700, parents=True, exist_ok=True)
            path = base / "wyrm-vpn-setup.txt"
            _write_private_file(path, content.encode("utf-8"), uid)
            if qr:
                try:
                    import io

                    import qrcode

                    buffer = io.BytesIO()
                    qrcode.make(content).save(buffer, format="PNG")
                    _write_private_file(
                        base / "wyrm-vpn-setup.png", buffer.getvalue(), uid
                    )
                except Exception as exc:
                    print(
                        f"wyrm: QR generation failed: {exc}", file=sys.stderr
                    )
            return path
        except OSError:
            continue
    return None
def cmd_vpn_profile(args) -> int:
    from pathlib import Path

    from .profiles import ProfileError, ProfileStore, build_configured_profile

    if not is_root():
        print("wyrm: vpn profile requires root", file=sys.stderr)
        return 2
    config = _load(args)
    store = ProfileStore(Path(config.state_dir) / "vpn-profiles")
    if args.profile_action == "list":
        print(json.dumps(store.list(), indent=2, sort_keys=True))
        return 0
    if args.profile_action == "revoke":
        entry = next(
            (item for item in store.list() if item.get("id") == args.id),
            None,
        )
        try:
            store.revoke(args.id)
        except ProfileError as exc:
            print(f"wyrm: {exc}", file=sys.stderr)
            return 2
        if entry and entry.get("name"):
            from . import ike_peers

            try:
                ike_peers.remove(config, str(entry["name"]))
            except OSError:
                pass
        print(f"profile {args.id} revoked")
        return 0
    if args.profile_action == "rotate":
        old = next(
            (entry for entry in store.list() if entry.get("id") == args.id),
            None,
        )
        if old is None:
            print(f"wyrm: unknown profile {args.id}", file=sys.stderr)
            return 2
        try:
            payload, _endpoint = build_configured_profile(
                config,
                str(old["name"]),
                str(old["kind"]),
                rotate_secret=True,
            )
            profile = store.rotate(
                args.id, payload, ttl_seconds=args.ttl
            )
        except ProfileError as exc:
            print(f"wyrm: {exc}", file=sys.stderr)
            return 2
        print(f"profile:  {profile.id} (rotated from {args.id})")
        print(f"kind:     {profile.kind}")
        print(f"endpoint: {profile.endpoint}")
        print(f"revision: {profile.revision[:16]}…")
        print(f"expires:  {profile.expires_at}")
        print(f"artifact: {store.artifact_path(profile.id)} (0600, one-time)")
        return 0

    try:
        payload, endpoint = build_configured_profile(
            config, args.name, args.kind
        )
        profile = store.issue(
            name=args.name,
            kind=args.kind,
            endpoint=endpoint,
            payload=payload,
            ttl_seconds=args.ttl,
        )
    except ProfileError as exc:
        print(f"wyrm: {exc}", file=sys.stderr)
        return 2
    print(f"profile:  {profile.id}")
    print(f"kind:     {profile.kind}")
    print(f"endpoint: {profile.endpoint}")
    print(f"revision: {profile.revision[:16]}…")
    print(f"expires:  {profile.expires_at}")
    print(f"artifact: {store.artifact_path(profile.id)} (0600, one-time)")
    return 0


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


def cmd_vpn(args) -> int:
    from .vpn import get_provider

    short_kinds = {
        "android": "ikev2-psk-android",
        "ios": "ikev2-psk",
        "wireguard": "wireguard",
    }
    if args.action in short_kinds:
        args.profile_action = "issue"
        args.kind = short_kinds[args.action]
        args.rotate_secret = False
        return cmd_vpn_profile(args)
    if args.action == "profile":
        return cmd_vpn_profile(args)

    if args.action == "recover":
        from .vpn import StrongSwanProvider

        if not is_root():
            print("wyrm: vpn recover requires root", file=sys.stderr)
            return 2
        config = _load(args)
        strong = config.vpn.strongswan
        if config.vpn.provider != "strongswan" or not config.vpn.enabled:
            print("wyrm: vpn recover requires enabled strongSwan", file=sys.stderr)
            return 2
        if strong.eap_username:
            print("wyrm: vpn recover is for PSK mode, not EAP", file=sys.stderr)
            return 2
        strong.psk_credential = None
        strong.psk_file = None
        strong.per_device_psk = True
        # PSK road-warrior mode does not use a server certificate; clearing
        # these avoids a stale self-signed cert from an earlier EAP attempt.
        strong.private_key_file = None
        strong.certificate_file = None
        strong.ca_file = None
        strong.remote_gateway = None
        config.save(args.config)
        dropin = Path(
            "/etc/systemd/system/wyrm-vpn.service.d/10-wyrm-psk.conf"
        )
        try:
            if dropin.is_file() and "LoadCredentialEncrypted=wyrm-psk" in dropin.read_text():
                dropin.unlink()
        except OSError as exc:
            print(f"wyrm: cannot remove stale credential drop-in: {exc}", file=sys.stderr)
            return 2
        secrets = Path(strong.config_dir) / "wyrm-secrets.conf"
        try:
            if secrets.is_symlink():
                secrets.unlink()
        except OSError as exc:
            print(f"wyrm: cannot remove stale secrets link: {exc}", file=sys.stderr)
            return 2
        subprocess.run(["systemctl", "daemon-reload"], check=False)
        try:
            result = StrongSwanProvider(config).apply()
        except Exception as exc:
            print(f"wyrm: vpn apply failed: {exc}", file=sys.stderr)
            return 1
        subprocess.run(
            ["systemctl", "restart", "wyrm-vpn.service"], check=False
        )
        print(
            json.dumps(
                {
                    "global_psk": "cleared",
                    "mode": "per-device-psk",
                    "apply": result,
                    "service": "wyrm-vpn.service",
                },
                indent=2,
                sort_keys=True,
            )
        )
        return 0

    if args.action == "secrets-sync":
        from . import ike_peers

        config = _load(args)
        try:
            result = ike_peers.sync(config)
        except ike_peers.IkePeerError as exc:
            print(f"wyrm: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0

    if args.action == "verify":
        from .vpn import (
            VpnError,
            VpnVerificationUnavailable,
            verify_vpn_live,
            write_vpn_live_state,
        )

        config = _load(args)
        try:
            result = verify_vpn_live(config)
            rc = 0
        except (VpnVerificationUnavailable, VpnError) as exc:
            result = {
                "state": "unknown",
                "live_state": "unknown",
                "provider": config.vpn.provider,
                "peer_count": None,
                "connected_peer_count": None,
                "sa_count": None,
                "checked_at": now_iso(),
                "error": str(exc)[:200],
            }
            rc = 1
        if args.write_state:
            write_vpn_live_state(config, result)
            rc = 0
        print(json.dumps(result, indent=2, sort_keys=True))
        return rc

    if args.action == "qr":
        from .vpn import (
            Peer,
            VpnError,
            WireGuardPeerStore,
            build_peer_conf,
            endpoint_for_client,
            print_peer_qr,
            record_profile,
            server_public_key,
        )

        if not is_root():
            print("wyrm: vpn qr requires root (wg show + peer key read)", file=sys.stderr)
            return 2
        config = _load(args)
        if config.vpn.provider != "wireguard":
            print("wyrm: vpn qr is WireGuard-only", file=sys.stderr)
            return 2
        store = WireGuardPeerStore(config.vpn.peer_dir, config.vpn.address)
        try:
            peer = store.get(args.peer)
        except VpnError as exc:
            print(f"wyrm: {exc}", file=sys.stderr)
            return 2
        if peer is None:
            print(f"wyrm: no peer {args.peer}", file=sys.stderr)
            return 1
        if not peer.active:
            print(f"wyrm: peer {args.peer} is revoked", file=sys.stderr)
            return 1
        pubkey = server_public_key(config)
        if not pubkey:
            print("wyrm: cannot read server public key (wg not installed?)", file=sys.stderr)
            return 2
        endpoint = endpoint_for_client(config, args.endpoint, with_port=True)
        if not endpoint:
            print(
                "wyrm: no stable VPN endpoint; set vpn.endpoint_name (DNS name) "
                "or vpn.public_endpoint, or pass --endpoint. Refusing to embed "
                "a LAN IP in the profile.",
                file=sys.stderr,
            )
            return 2
        conf = build_peer_conf(
            config, peer, pubkey, endpoint=endpoint, full_tunnel=args.full_tunnel
        )
        if conf is None:
            print(
                "wyrm: peer uses a client-generated key (nothing private is "
                "stored here); create the tunnel in the app and use its "
                f"public key:\n  peer public key: {pubkey}\n"
                f"  endpoint: {endpoint}\n"
                f"  allowed ips: {', '.join(peer.allowed_ips)}",
                file=sys.stderr,
            )
            return 1
        record_profile(config, kind="wireguard", endpoint=endpoint, content=conf)
        if not print_peer_qr(conf):
            print(
                "wyrm: qrcode package missing; here is the config text "
                "(pip install qrcode for the QR):\n",
                file=sys.stderr,
            )
            print(conf)
            return 1
        print(conf)
        print("scan with the WireGuard app: + -> Scan from QR code")
        return 0

    if args.action == "enable-ikev2":
        import secrets
        import socket as socket_module

        from .vpn import endpoint_for_client, record_profile

        if not is_root():
            print("wyrm: enable-ikev2 requires root", file=sys.stderr)
            return 2
        config = _load(args)
        endpoint = endpoint_for_client(config, getattr(args, "endpoint", None))
        if not endpoint:
            print(
                "wyrm: no stable VPN endpoint; set vpn.endpoint_name (DNS name) "
                "or vpn.public_endpoint, or pass --endpoint. Refusing to emit "
                "an IP-pinned profile.",
                file=sys.stderr,
            )
            return 2
        strong = config.vpn.strongswan
        if getattr(args, "pq", False):
            # RFC 9370 multiple key exchange: X25519 + ML-KEM-768 hybrid.
            # Opt-in only; built-in phone clients cannot negotiate it yet.
            strong.ike_proposal = "aes256-sha256-x25519-ke1_mlkem768"
            strong.esp_proposal = "aes256-sha256-x25519-ke1_mlkem768"
            print(
                "wyrm: post-quantum IKEv2 proposal enabled "
                "(aes256-sha256-x25519-ke1_mlkem768); requires strongSwan "
                ">= 6.0.2 built with OpenSSL 3.5+ and clients supporting "
                "RFC 9370 multiple key exchanges. Phones' native IKEv2 "
                "clients do NOT support it yet; use capable clients only."
            )
        if strong.xfrm_if_id is None:
            strong.xfrm_if_id = 42
        if args.l7:
            config.vpn.suricata_interface = f"xfrmi{strong.xfrm_if_id}"
        _write_swanctl_tool_config()
        swan_dir = Path(strong.config_dir)
        private_dir = swan_dir.parent / "private"
        x509_dir = swan_dir.parent / "x509"

        if args.psk:
            if args.username:
                print(
                    "wyrm: --psk cannot be combined with --username (EAP mode)",
                    file=sys.stderr,
                )
                return 2
            if args.cert or args.password_file:
                print(
                    "wyrm: --psk cannot be combined with --cert/--password-file",
                    file=sys.stderr,
                )
                return 2
            if args.psk_file:
                psk_path = Path(args.psk_file)
            else:
                private_dir.mkdir(parents=True, exist_ok=True)
                _make_wyrm_readable_dir(private_dir)
                psk_path = private_dir / "wyrm.psk"
            existing = psk_path.exists() and psk_path.stat().st_size > 0
            sealed_existing = bool(strong.psk_credential)
            if (existing or sealed_existing) and not args.rotate:
                if sealed_existing:
                    detail = f"sealed credential {strong.psk_credential}"
                else:
                    detail = f"file {psk_path}"
                print(
                    f"wyrm: a PSK is already configured ({detail}); re-running "
                    "would rotate it and break every client. Pass --rotate to "
                    "continue.",
                    file=sys.stderr,
                )
                return 2
            generated_psk = secrets.token_urlsafe(24)
            if existing:
                backup = psk_path.with_name(
                    psk_path.name + ".bak-" + time.strftime("%Y%m%d-%H%M%S")
                )
                shutil.copy2(psk_path, backup)
                os.chmod(backup, 0o600)
            psk_path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(psk_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as fh:
                fh.write(generated_psk + "\n")
            os.chmod(psk_path, 0o600)

            sealed = False
            seal_label = ""
            cred = shutil.which("systemd-creds")
            if cred and not args.no_seal:
                credstore = Path("/etc/credstore.encrypted")
                out = credstore / "wyrm-psk.cred"
                try:
                    out.unlink()
                except OSError:
                    pass
                seal_modes: list[tuple[str, list[str]]] = []
                if getattr(args, "seal_pcrs", ""):
                    seal_modes.append(
                        (
                            "TPM2 PCR-sealed",
                            [
                                cred,
                                "encrypt",
                                "--name=wyrm-psk",
                                "--with-key=tpm2",
                                f"--tpm2-pcrs={args.seal_pcrs}",
                                "-",
                                str(out),
                            ],
                        )
                    )
                seal_modes.append(
                    (
                        "TPM2-sealed",
                        [cred, "encrypt", "--name=wyrm-psk", "--with-key=tpm2", "-", str(out)],
                    )
                )
                seal_modes.append(
                    (
                        "host-key sealed",
                        [cred, "encrypt", "--name=wyrm-psk", "--with-key=host", "-", str(out)],
                    )
                )
                for label, cmd in seal_modes:
                    try:
                        credstore.mkdir(mode=0o700, parents=True, exist_ok=True)
                        proc = subprocess.run(
                            cmd,
                            input=generated_psk,
                            capture_output=True,
                            text=True,
                            timeout=60,
                            check=False,
                        )
                    except (OSError, subprocess.SubprocessError):
                        proc = None
                    if proc is not None and proc.returncode == 0:
                        os.chmod(out, 0o600)
                        try:
                            psk_path.unlink()
                        except OSError:
                            print(
                                "wyrm: warning: could not remove the plaintext "
                                f"PSK file {psk_path} after sealing; delete it",
                                file=sys.stderr,
                            )
                        sealed = True
                        seal_label = label
                        break
                if not sealed:
                    print(
                        "wyrm: systemd-creds sealing failed; keeping a 0600 plaintext file",
                        file=sys.stderr,
                    )

            # The sealed credential reaches wyrm-vpn.service through a drop-in
            # (LoadCredentialEncrypted), so WireGuard/pubkey deployments never
            # fail on a missing .cred. Root-only; skipped for non-root calls.
            dropin_dir = Path("/etc/systemd/system/wyrm-vpn.service.d")
            dropin = dropin_dir / "10-wyrm-psk.conf"
            if os.geteuid() == 0:
                try:
                    if sealed:
                        dropin_dir.mkdir(parents=True, exist_ok=True)
                        dropin.write_text(
                            "[Service]\n"
                            "LoadCredentialEncrypted=wyrm-psk:"
                            "/etc/credstore.encrypted/wyrm-psk.cred\n",
                            encoding="ascii",
                        )
                        os.chmod(dropin, 0o644)
                    else:
                        dropin.unlink(missing_ok=True)
                        try:
                            dropin_dir.rmdir()
                        except OSError:
                            pass
                    run(["systemctl", "daemon-reload"], timeout=30)
                except OSError:
                    print(
                        "wyrm: warning: could not update the service drop-in "
                        f"({dropin})",
                        file=sys.stderr,
                    )

            config.vpn.provider = "strongswan"
            config.vpn.enabled = True
            strong.eap_username = None
            strong.eap_password_file = None
            strong.certificate_file = None
            strong.private_key_file = None
            strong.remote_gateway = None
            if sealed:
                strong.psk_credential = "wyrm-psk"
                strong.psk_file = None
            else:
                strong.psk_credential = None
                strong.psk_file = str(psk_path)
            config.save(args.config)

            setup = (
                "Wyrm IKEv2 PSK\n"
                f"server: {endpoint}\n"
                f"PSK: {generated_psk}\n"
                "identifier: anything (for example, the client name)\n"
            )
            record_profile(
                config, kind="ikev2-psk", endpoint=endpoint, content=setup
            )
            setup_path = _write_vpn_setup(setup, args.qr)
            print("wyrm: built-in VPN (IKEv2 PSK) configured — no certs, no app")
            print(f"  server:  {endpoint}")
            print("  tablet/phone: Settings > VPN > + > IKEv2/IPsec PSK")
            print("    server address: this PC's LAN IP")
            print("    identifier: anything (e.g. tablet)")
            if setup_path:
                print(
                    f"  PSK: in the setup file {setup_path} "
                    "(0600; delete it after the phone is configured)"
                )
            else:
                print("  PSK: could not write a setup file here")
            if sealed:
                print(
                    f"  PSK sealed at rest ({seal_label}): "
                    "/etc/credstore.encrypted/wyrm-psk.cred (systemd-creds)"
                )
            else:
                print(f"  PSK stored 0600 in {psk_path}")
            print(f"  route-based: xfrmi{strong.xfrm_if_id} (Suricata can inspect the decrypted tunnel)")
            if args.l7:
                print("  L7 capture: deploy with --with-vpn-suricata to install the xfrmi Suricata instance")
            if args.no_start:
                print("  configured only; start with: sudo systemctl enable --now wyrm-vpn.service")
                return 0
            if not which("swanctl"):
                if not getattr(args, "install", False) or not _install_strongswan():
                    print(
                        "  strongSwan is not installed; run this command with "
                        "--install (or the installer flag --with-ikev2)",
                        file=sys.stderr,
                    )
                    print(
                        "  then: sudo systemctl enable --now wyrm-vpn.service",
                        file=sys.stderr,
                    )
                    return 2
            if _start_vpn_service():
                print("  VPN enabled and started")
                return 0
            print("  service start failed; run: sudo systemctl enable --now wyrm-vpn.service")
            return 2

        if args.password_file:
            password_file = Path(args.password_file)
            generated_password = None
        else:
            if not args.username:
                print(
                    "wyrm: --username is required in EAP mode (or use --psk)",
                    file=sys.stderr,
                )
                return 2
            private_dir.mkdir(parents=True, exist_ok=True)
            _make_wyrm_readable_dir(private_dir)
            password_file = private_dir / "eap-pass"
            existing = password_file.exists() and password_file.stat().st_size > 0
            if existing and not args.rotate:
                print(
                    f"wyrm: EAP password already exists at {password_file}; "
                    "re-running would rotate it and break every client. "
                    "Pass --rotate to continue.",
                    file=sys.stderr,
                )
                return 2
            generated_password = secrets.token_urlsafe(18)
            if existing:
                backup = password_file.with_name(
                    password_file.name + ".bak-" + time.strftime("%Y%m%d-%H%M%S")
                )
                shutil.copy2(password_file, backup)
                os.chmod(backup, 0o600)
            fd = os.open(password_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as fh:
                fh.write(generated_password + "\n")
            os.chmod(password_file, 0o600)

        if args.cert:
            cert_file = args.cert
            key_file = strong.private_key_file
        else:
            if not which("openssl"):
                print("wyrm: openssl is required to generate a self-signed cert", file=sys.stderr)
                return 2
            private_dir.mkdir(parents=True, exist_ok=True)
            x509_dir.mkdir(parents=True, exist_ok=True)
            _make_wyrm_readable_dir(private_dir)
            key_file = str(private_dir / "server.key")
            cert_file = str(x509_dir / "server.pem")
            host = (config.outputs.ocelli_host or socket_module.gethostname()).strip()
            if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host):
                host = "wyrm.local"
            from .vpn import lan_ip

            lan = lan_ip()
            sans = []
            try:
                ipaddress.ip_address(host)
                sans.append(f"IP:{host}")
            except ValueError:
                sans.append(f"DNS:{host}")
            if lan and lan not in host:
                try:
                    ipaddress.ip_address(lan)
                    sans.append(f"IP:{lan}")
                except ValueError:
                    pass
            proc = run(
                [
                    "openssl", "req", "-x509", "-newkey", "rsa:2048",
                    "-keyout", key_file, "-out", cert_file,
                    "-days", "825", "-nodes", "-subj", f"/CN={host}",
                    "-addext", f"subjectAltName={','.join(sans)}",
                    "-addext", "extendedKeyUsage=serverAuth",
                    "-addext", "keyUsage=critical,digitalSignature,keyEncipherment",
                ],
                timeout=60,
            )
            if proc.returncode != 0:
                print("wyrm: openssl cert generation failed", file=sys.stderr)
                return 2
            os.chmod(key_file, 0o600)
            os.chmod(cert_file, 0o644)

        config.vpn.provider = "strongswan"
        config.vpn.enabled = True
        strong.eap_username = args.username
        strong.eap_password_file = str(password_file)
        strong.certificate_file = cert_file
        strong.private_key_file = key_file
        strong.remote_gateway = None
        strong.psk_credential = None
        strong.psk_file = None
        config.save(args.config)

        if generated_password:
            password_line = f"password: {generated_password}"
        else:
            password_line = f"password: (see {password_file})"
        setup = (
            "Wyrm IKEv2 EAP\n"
            f"server: {endpoint}\n"
            f"username: {args.username}\n"
            f"{password_line}\n"
        )
        record_profile(config, kind="ikev2-eap", endpoint=endpoint, content=setup)
        setup_path = _write_vpn_setup(setup, args.qr)
        print("wyrm: built-in phone VPN (IKEv2/EAP) configured")
        print(f"  server:  {endpoint} (cert {cert_file})")
        print(f"  username: {args.username}")
        if setup_path:
            print(
                f"  password: in the setup file {setup_path} "
                "(0600; delete it after the phone is configured)"
            )
        else:
            print("  password: could not write a setup file here")
        print("  phone: Settings > VPN > IKEv2 — server address, username, password")
        print("  (accept the self-signed cert once, or install your CA on the phone)")
        if args.no_start:
            print("  configured only; start with: sudo systemctl enable --now wyrm-vpn.service")
            return 0
        if not which("swanctl"):
            print("  install strongSwan first (installer flag --with-ikev2)")
            print("  then: sudo systemctl enable --now wyrm-vpn.service")
            return 2
        if _start_vpn_service():
            print("  VPN enabled and started")
            return 0
        print("  service start failed; run: sudo systemctl enable --now wyrm-vpn.service")
        return 2
    if args.action == "up":
        from .config import Config as _Config

        config = _load(args)
        if args.interface:
            config.vpn.interface = args.interface
        config.vpn.enabled = True
        if args.l7:
            config.vpn.suricata_interface = config.vpn.interface
        config.save(args.config)

        from .vpn import get_provider

        provider = get_provider(config)
        peer = None
        if args.peer:
            peer, _created = provider.add_peer(args.peer, public_key=args.public_key)

        # Reload so apply() sees the enabled flag written to disk.
        config = _Config.load(args.config)
        provider = get_provider(config)
        result = provider.apply()

        units_ok = True
        if which("systemctl"):
            proc = run(
                [
                    "systemctl",
                    "enable",
                    "--now",
                    "wyrm-vpn.service",
                    "wyrm-vpn-watch.service",
                ],
                timeout=30,
            )
            units_ok = proc.returncode == 0
        if args.json:
            print(
                json.dumps(
                    {
                        "status": result.get("status"),
                        "interface": result.get("interface"),
                        "address": result.get("address"),
                        "listen_port": result.get("listen_port"),
                        "units_enabled": units_ok,
                        "peer": peer.to_dict() if peer is not None else None,
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
        else:
            print(
                f"vpn up: {result.get('interface')} {result.get('address')} "
                f"listen={result.get('listen_port')}, "
                f"units={'enabled' if units_ok else 'systemctl failed'}"
            )
            if peer is not None:
                print(f"peer {peer.name}: public key {peer.public_key}")
                print(f"  allowed ips: {', '.join(peer.allowed_ips)}")
                if peer.preshared_key:
                    print("  PSK: embedded in the peer config/QR")
                if args.public_key:
                    print("  client-supplied key: no private key stored on this host")
                else:
                    print(
                        f"  client private key file: {config.vpn.peer_dir}/{peer.name}.key (0600)"
                    )
        return 0 if result.get("status") == "applied" else 1

    if args.action == "enable-l7":
        config = _load(args)
        config.vpn.enabled = True
        config.vpn.suricata_interface = args.interface
        config.save(args.config)
        print(
            f"wyrm: VPN concentrator L7 path enabled (tunnel {args.interface}); next:\n"
            "  sudo wyrm vpn add-peer --name <device>\n"
            "  sudo wyrm vpn apply\n"
            "  sudo systemctl enable --now wyrm-vpn.service wyrm-vpn-watch.service"
        )
        return 0
    if args.action == "disable-l7":
        config = _load(args)
        config.vpn.suricata_interface = None
        config.save(args.config)
        print(
            "wyrm: VPN concentrator L7 path disabled (vpn.enabled unchanged); "
            "remove the tunnel with: sudo wyrm vpn down"
        )
        return 0

    config = _load(args)
    provider = get_provider(config)

    if args.action == "status":
        data = provider.status()
        if args.json:
            print(json.dumps(data, indent=2, sort_keys=True))
        else:
            state = "enabled" if data["enabled"] else "disabled"
            interface = data.get("interface")
            print(
                f"vpn: {state} (provider={data.get('provider', data.get('engine'))}"
                + (f" interface={interface}" if interface else "")
                + f" listening={str(data['listening']).lower()})"
            )
            if "active_peer_count" in data:
                print(
                    f"peers: {data['active_peer_count']} active, "
                    f"{data['revoked_peer_count']} revoked"
                )
            elif data.get("provider") == "strongswan":
                print(
                    f"strongswan: connection={data.get('connection')} "
                    f"gateway={data.get('remote_gateway') or '-'}"
                )
            print(
                f"state: {data['state']} (applied={str(data['applied']).lower()}, "
                f"listening={str(data['listening']).lower()})"
            )
            if data.get("engine") == "wireguard" and data.get("enabled"):
                # Live per-peer state: a configured peer is not a connected
                # device; a completed handshake is the proof.
                try:
                    from .vpn import collect_vpn_health

                    rows = collect_vpn_health(config).get("peers") or []
                    if rows:
                        print(f"{'NAME':16} {'CONNECTED':9} {'HANDSHAKE':12} {'ENDPOINT'}")
                        for row in rows:
                            age = row.get("latest_handshake_age_s")
                            handshake = f"{age}s ago" if age is not None else "never"
                            print(
                                f"{str(row.get('name') or '?'):16} "
                                f"{'yes' if row.get('connected') else 'no':9} "
                                f"{handshake:12} {row.get('endpoint') or '-'}"
                            )
                except Exception:
                    pass
        return 0

    if args.action == "add-peer":
        allowed = None
        if args.allowed_ips:
            allowed = [part.strip() for part in args.allowed_ips.split(",") if part.strip()]
            if not allowed:
                print("wyrm: --allowed-ips is empty", file=sys.stderr)
                return 2
        peer, created = provider.add_peer(
            args.name,
            allowed,
            public_key=args.public_key,
            generate_psk=not getattr(args, "no_psk", False),
        )
        event = None
        if created:
            try:
                event = _queue_vpn_event(
                    config,
                    "key_added",
                    peer=peer.name,
                    public_key=peer.public_key,
                    reason="peer added",
                )
            except Exception as exc:
                event = {"status": "error", "reason": str(exc)}
        if args.json:
            print(
                json.dumps(
                    {
                        "created": created,
                        "psk": peer.preshared_key is not None,
                        "event": event,
                        **peer.to_dict(),
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
        else:
            action = "added" if created else "already exists (unchanged)"
            print(f"peer {peer.name} {action}")
            print(f"public key: {peer.public_key}")
            print(f"allowed ips: {', '.join(peer.allowed_ips)}")
            if peer.preshared_key:
                print("PSK: embedded in the peer config/QR")
            if args.public_key:
                print("private key: client-supplied; none stored on this host")
            else:
                print(f"private key: {config.vpn.peer_dir}/{peer.name}.key (0600)")
            if event:
                detail = event.get("id") or event.get("reason", "")
                print(f"event: {event.get('status')} {detail}".rstrip())
        _report_event_failure(event)
        return 0

    if args.action == "list":
        peers = provider.list_peers(include_revoked=args.include_revoked)
        if args.json:
            print(json.dumps([peer.to_dict() for peer in peers], indent=2, sort_keys=True))
            return 0
        if not peers:
            print("no peers")
            return 0
        print(f"{'NAME':20} {'STATUS':8} {'ALLOWED IPS':24} {'FINGERPRINT':16}")
        for peer in peers:
            print(
                f"{peer.name:20} {'active' if peer.active else 'revoked':8} "
                f"{','.join(peer.allowed_ips):24} {peer.fingerprint[:16]:16}"
            )
        return 0

    if args.action == "revoke":
        peer, changed = provider.revoke_peer(args.name)
        event = None
        if changed and peer is not None:
            try:
                event = _queue_vpn_event(
                    config,
                    "key_revoked",
                    peer=peer.name,
                    public_key=peer.public_key,
                    reason="peer revoked",
                )
            except Exception as exc:
                event = {"status": "error", "reason": str(exc)}
        if args.json:
            print(
                json.dumps(
                    {
                        "revoked": changed,
                        "event": event,
                        "peer": peer.to_dict() if peer else None,
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
        elif peer is None:
            print(f"no such peer: {args.name}")
        elif changed:
            print(f"peer {peer.name} revoked; private key removed")
            if event:
                detail = event.get("id") or event.get("reason", "")
                print(f"event: {event.get('status')} {detail}".rstrip())
        else:
            print(f"peer {peer.name} already revoked")
        _report_event_failure(event)
        return 0

    if args.action == "apply":
        result = provider.apply()
        event = None
        if result.get("server_key_generated"):
            try:
                event = _queue_vpn_event(
                    config,
                    "key_added",
                    reason="server key generated",
                )
            except Exception as exc:
                event = {"status": "error", "reason": str(exc)}
        result["event"] = event
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        elif result.get("provider") == "strongswan":
            extras = []
            if result.get("eap"):
                extras.append(f"eap={result['eap']}")
            if result.get("psk"):
                extras.append("psk")
            print(
                f"vpn applied: {result.get('connection')} "
                f"(provider=strongswan{', ' + ', '.join(extras) if extras else ''})"
            )
            nat = result.get("nat")
            if nat:
                print(
                    "nat: forwarding enabled, MSS clamped, masqueraded "
                    + ", ".join(nat.get("masqueraded_subnets", []))
                )
            else:
                print("no routes, NAT, forwarding, DNS, or firewall rules changed")
            firewall = result.get("firewall")
            if firewall:
                print(f"firewall: {firewall}")
        else:
            print(
                f"vpn applied: {result['interface']} {result['address']} "
                f"listen={result['listen_port']}, {result['peers']} peer(s)"
            )
            nat = result.get("nat")
            if nat:
                print(
                    "nat: forwarding enabled, MSS clamped, masqueraded "
                    + ", ".join(nat.get("masqueraded_subnets", []))
                )
            else:
                print("no routes, NAT, forwarding, DNS, or firewall rules changed")
            if event:
                detail = event.get("id") or event.get("reason", "")
                print(f"event: {event.get('status')} {detail}".rstrip())
        _report_event_failure(event)
        return 0

    if args.action == "down":
        result = provider.down()
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        elif result["status"] == "down":
            if "interface" in result:
                print(f"vpn down: {result['interface']} removed")
            else:
                print(f"vpn down: {result.get('connection')} (strongswan) terminated")
        else:
            if "interface" in result:
                print(f"vpn down: {result['interface']} already absent")
            else:
                print("vpn down: already absent (strongswan)")
        return 0

    if args.action == "watch":
        if config.vpn.provider != "wireguard":
            # strongSwan/charon owns SA establishment, rekeying and DPD;
            # there is no WireGuard handshake state to watch. Exit cleanly
            # so the opt-in watch unit does not crash-loop on these hosts.
            result = {
                "status": "disabled",
                "reason": (
                    f"provider={config.vpn.provider}; "
                    "strongSwan manages SA lifecycle internally"
                ),
                "events": 0,
                "queued": 0,
                "auth_failure": None,
            }
            if args.json:
                print(json.dumps(result, indent=2, sort_keys=True))
            else:
                print(f"vpn watch: disabled ({result['reason']})")
            return 0
        from .vpn_watch import run_watch

        result = run_watch(
            config,
            interval=args.interval,
            once=args.once,
            config_path=args.config,
        )
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        elif result["status"] == "ok":
            print(
                f"vpn watch: {result['events']} event(s), {result['queued']} queued; "
                f"{result['auth_failure']}"
            )
        elif result["status"] == "disabled":
            print(f"vpn watch: disabled ({result['reason']})")
        elif result["status"] == "stopped":
            print(f"vpn watch: stopped ({result['reason']})")
        else:
            print(f"vpn watch: {result['status']}: {result.get('error')}", file=sys.stderr)
        return 0 if result["status"] in {"ok", "disabled", "stopped"} else 1

    print(f"wyrm: unknown vpn action: {args.action}", file=sys.stderr)
    return 2


def _honeypot_enable(args) -> int:
    from .config import HoneypotListenerConfig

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
    from .honeypot import collect_honeypot_health, run_honeypot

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
        eve_paths = getattr(args, "suricata_eve", None)
        if eve_paths is not None:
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
                "--suricata-eve PATH or --zeek-log-dir DIR",
                file=sys.stderr,
            )
            return 2
        config.nids.enabled = True
        try:
            config.save(args.config)
        except ValueError as exc:
            print(f"wyrm: {exc}", file=sys.stderr)
            return 2
        print(
            "wyrm: NIDS tailing enabled "
            f"({len(config.nids.suricata_eve_paths)} Suricata path(s), "
            f"{'1' if config.nids.zeek_log_dir else '0'} Zeek log dir); "
            "run the producer: wyrm nids run"
        )
        return 0

    if args.action == "disable":
        config.nids.enabled = False
        config.save(args.config)
        print("wyrm: NIDS tailing disabled")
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
    for key in ("ocelli_token", "elastic_api_key", "webhook_url"):
        if outputs.get(key):
            outputs[key] = "***"
    control = out.get("control") or {}
    if control.get("token"):
        control["token"] = "***"
    fleet = out.get("fleet") or {}
    if fleet.get("token"):
        fleet["token"] = "***"
    return out


def cmd_config(args) -> int:
    config = _load(args)
    data = config.to_dict()

    if args.action == "show":
        print(
            json.dumps(
                _redacted_config(data, getattr(args, "show_secrets", False)),
                indent=2,
                sort_keys=True,
            )
        )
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
        try:
            value = json.loads(args.value)
        except json.JSONDecodeError:
            value = args.value
        node[leaf] = value
        shown = (
            "***"
            if any(part in leaf.lower() for part in ("token", "key", "secret", "password", "webhook_url"))
            else repr(value)
        )
        changed = f"{args.key}={shown}"
    elif args.action == "ocelli":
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

            token = getpass.getpass("Ocelli token: ").strip()
        if not token:
            print(
                "wyrm: no token provided; use --token-stdin or --token-file",
                file=sys.stderr,
            )
            return 2
        outputs = data["outputs"]
        outputs["ocelli_url"] = args.url
        outputs["ocelli_token"] = token
        outputs["ocelli_source"] = args.source
        outputs["ocelli_verify_tls"] = bool(args.verify_tls)
        outputs["ocelli_ca"] = args.ca
        if args.ca:
            try:
                outputs["ocelli_ca_sha256"] = hashlib.sha256(Path(args.ca).read_bytes()).hexdigest()
            except OSError as exc:
                print(f"wyrm: cannot read CA: {exc}", file=sys.stderr)
                return 2
        else:
            outputs["ocelli_ca_sha256"] = None
        outputs["ocelli_host"] = args.host
        changed = f"ocelli_url={args.url} source={args.source}"
    elif args.action == "retention":
        data["retention"]["pcap_days"] = args.pcap_days
        if args.alert_days is not None:
            data["retention"]["alert_days"] = args.alert_days
        changed = f"retention.pcap_days={args.pcap_days}"
    else:
        print(f"wyrm: unknown config action: {args.action}", file=sys.stderr)
        return 2

    new_config = Config.from_dict(data)
    path = new_config.save(args.config)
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
        if not config.outputs.ocelli_url:
            print("wyrm: Ocelli is not configured", file=sys.stderr)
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


def cmd_control(args) -> int:
    from .pairing import PairingError, ocelli_running, pair_ocelli

    if not is_root():
        print(
            "wyrm: control pairing needs root; run: sudo wyrm control",
            file=sys.stderr,
        )
        return 2
    config = _load(args)
    try:
        result = pair_ocelli(
            config,
            args.config,
            ocelli_config=getattr(args, "ocelli_config", None),
            ocelli_token_file=getattr(args, "ocelli_token_file", None),
        )
    except PairingError as exc:
        print(f"wyrm: {exc}", file=sys.stderr)
        return 2
    try:
        subprocess.run(
            ["systemctl", "restart", "wyrmd.service"],
            check=True,
            capture_output=True,
            text=True,
        )
        result["wyrmd_restarted"] = True
    except (OSError, subprocess.CalledProcessError) as exc:
        result["wyrmd_restarted"] = False
        result["error"] = f"wyrmd restart failed: {exc}"
        if getattr(args, "json", False):
            print(json.dumps(result, indent=2, sort_keys=True))
        else:
            print("wyrm: control API configured, but wyrmd did not restart", file=sys.stderr)
        return 1
    result["ocelli_restart_required"] = ocelli_running(
        result.get("ocelli_user_uid")
    )
    if getattr(args, "json", False):
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"control API: enabled on 127.0.0.1:{result['port']}")
        print(f"Ocelli config: {result['ocelli_config']}")
        print(f"Ocelli token file: {result['ocelli_token_file']} (0600)")
        print("wyrmd: restarted")
        if result["ocelli_restart_required"]:
            print("Ocelli: restart required to load the new token")
    return 0


def cmd_update(args) -> int:
    from .update import UpdateError, run_update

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
    from .upgrade import rollback_config, upgrade_config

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
        from .wizard import run_install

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
    if args.command == "vpn":
        return cmd_vpn(args)
    if args.command == "fleet":
        return cmd_fleet(args)
    if args.command == "honeypot":
        return cmd_honeypot(args)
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
    if args.command == "update":
        return cmd_update(args)
    if args.command == "test":
        return cmd_test(args)
    print(f"wyrm: unknown command {args.command}", file=sys.stderr)
    return 2


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return dispatch(args)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"wyrm: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
