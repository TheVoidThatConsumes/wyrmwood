"""VPN subcommands for the ``wyrm`` command."""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

from wyrm.cliutil import add_config as _add_config, load_config as _load
from wyrm.config import DEFAULT_CONFIG_PATH, Config
from wyrm.events import publish
from wyrm.util import is_root, now_iso, run, which
from .openvpn import OpenVpnStore
from .store import UplinkError, UplinkStore


def _euid() -> int:
    return os.geteuid()



def _prepare_recover_config(args) -> Config:
    """Force a valid per-device PSK config, from any previous VPN state."""
    path = Path(getattr(args, "config", None) or DEFAULT_CONFIG_PATH)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError(f"config must be a JSON object: {path}")
    vpn = raw.setdefault("vpn", {})
    vpn["enabled"] = True
    vpn["provider"] = "strongswan"
    strong = vpn.setdefault("strongswan", {})
    strong["per_device_psk"] = True
    for key in (
        "psk_credential",
        "psk_file",
        "private_key_file",
        "certificate_file",
        "ca_file",
        "remote_gateway",
        "eap_username",
        "eap_password_file",
    ):
        strong.pop(key, None)
    config = Config.from_dict(raw)
    config.save(path)
    return config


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




def register(sub) -> None:
    p = sub.add_parser("vpn", help="manage the optional WireGuard VPN (disabled by default)")
    _add_config(p)
    vsub = p.add_subparsers(dest="action", required=False)
    p.set_defaults(action="status", json=False)
    p.set_defaults(handler=cmd_vpn)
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
    vl7.add_argument(
        "--interface",
        default=None,
        help="decrypted interface (default: wg0, or xfrmi<N> for strongSwan)",
    )
    vl7.add_argument(
        "--no-apply",
        action="store_true",
        help="only update the config; do not re-apply the tunnel",
    )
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
    vup.add_argument(
        "--uplink-profile",
        dest="uplink_profile",
        default=None,
        metavar="FILE",
        help="advanced: import this WireGuard/OpenVPN uplink profile "
        "(default: provision Cloudflare WARP with no input)",
    )
    vup.add_argument(
        "--auth-file",
        dest="auth_file",
        default=None,
        metavar="PATH",
        help="advanced: credentials file for an imported OpenVPN profile",
    )
    vup.add_argument(
        "--refresh-warp",
        action="store_true",
        help="advanced: register a fresh Cloudflare WARP device",
    )
    vup.add_argument(
        "--oculi",
        action="store_true",
        help="pair with Oculi and skip creating a local peer; issue device "
        "profiles from the Oculi VPN panel",
    )
    vup.add_argument(
        "--oculi-config",
        default=None,
        metavar="PATH",
        help="advanced: Oculi server.json path for --oculi pairing",
    )
    vup.add_argument(
        "--oculi-token-file",
        default=None,
        metavar="PATH",
        help="advanced: token file path for --oculi pairing",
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
    vqr.add_argument(
        "--full-tunnel",
        action="store_true",
        help="route IPv4 and IPv6 through the tunnel (IPv6 is fail-closed; NAT is IPv4-only)",
    )
    vqr.add_argument("--endpoint", default=None, help="override host:port (default: LAN IP:42069)")

    register_uplink(vsub)



def _queue_vpn_event(
    config: Config,
    event: str,
    *,
    peer: str | None = None,
    public_key: str | None = None,
    reason: str | None = None,
) -> dict:
    from wyrm.contracts import vpn_event

    if not config.outputs.oculi_url:
        return {"status": "disabled", "reason": "no Oculi URL"}
    payload = vpn_event(
        host=config.outputs.oculi_host or socket.gethostname(),
        timestamp=now_iso(),
        event=event,
        provider=config.vpn.provider,
        interface=config.vpn.interface,
        peer=peer,
        public_key=public_key,
        reason=reason,
        sensor_id=config.outputs.sensor_id,
    )
    queued = publish([payload], config)
    if not queued:
        return {
            "status": "disabled",
            "reason": "no event publisher",
            "id": payload["id"],
        }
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

def ensure_uplink_profile(
    config: Config,
    *,
    profile_file: str | None = None,
    auth_file: str | None = None,
    refresh_warp: bool = False,
) -> dict:
    """Ensure an outbound uplink profile is selected.

    Explicit ``profile_file`` imports and selects that profile. Otherwise an
    existing selection is reused; when none exists (or ``refresh_warp`` is
    requested) a zero-input Cloudflare WARP profile is provisioned.
    """
    store = UplinkStore(config)
    ovpn = OpenVpnStore(config)
    if profile_file:
        _kind, row = _import_file(
            config,
            store,
            ovpn,
            Path(profile_file),
            auth_file=auth_file,
        )
        return row
    selected = store.selected() or ovpn.selected()
    if selected is not None and not refresh_warp:
        return selected
    from .warp import provision_warp
    from wyrm.wireguard_runtime import ensure_wireguard

    ensure_wireguard(install=True)
    print(
        "wyrm: provisioning Cloudflare WARP via its unofficial client API "
        "(best-effort free egress; traffic exits via Cloudflare and this is "
        "not an anonymity service; host DNS is unchanged)",
        file=sys.stderr,
    )
    provision_warp(store, name="warp", refresh=bool(refresh_warp))
    store.use("warp")
    ovpn.clear_selected()
    return store.selected() or {}


def _print_peer_setup(
    config: Config,
    peer,
    *,
    endpoint_override: str | None = None,
    full_tunnel: bool = False,
) -> int:
    """Print one WireGuard peer's config and terminal QR."""
    from wyrm_vpn.vpn import (
        build_peer_conf,
        endpoint_for_client,
        print_peer_qr,
        record_profile,
        server_public_key,
    )

    pubkey = server_public_key(config)
    if not pubkey:
        print(
            "wyrm: cannot read server public key (wg not installed?)",
            file=sys.stderr,
        )
        return 2
    endpoint = endpoint_for_client(config, endpoint_override, with_port=True)
    if not endpoint:
        print(
            "wyrm: no stable VPN endpoint; set vpn.endpoint_name (DNS name) "
            "or vpn.public_endpoint, or pass --endpoint. Refusing to embed "
            "a LAN IP in the profile.",
            file=sys.stderr,
        )
        return 2
    conf = build_peer_conf(
        config, peer, pubkey, endpoint=endpoint, full_tunnel=full_tunnel
    )
    if conf is None:
        print(
            "wyrm: peer uses a client-generated key (nothing private is "
            "stored here); create the tunnel in the app and use its "
            f"public key:\n  peer public key: {peer.public_key}\n"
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


def _collect_uplink_health(config: Config) -> dict:
    try:
        from .vpn import collect_uplink_health

        return collect_uplink_health(config)
    except Exception:
        return {}


def _ensure_strongswan_daemon(config: Config) -> None:
    """Start charon when strongSwan is the selected provider (not enabled)."""
    if config.vpn.provider != "strongswan" or not which("systemctl"):
        return
    active = run(["systemctl", "is-active", "strongswan.service"], timeout=15)
    if active.returncode == 0:
        return
    start = run(["systemctl", "start", "strongswan.service"], timeout=30)
    if start.returncode != 0:
        from .vpn import VpnError

        raise VpnError(
            "strongSwan could not be started; install it first "
            "(installer flag --with-ikev2)"
        )


def _enable_vpn_service(config: Config) -> bool:
    """Enable the merged units and restart wyrm-vpn.service for one apply.

    Returns False when the merged systemd unit is not installed (direct apply).
    Raises VpnError when systemctl commands fail.
    """
    unit = Path("/etc/systemd/system/wyrm-vpn.service")
    if not shutil.which("systemctl") or not unit.exists():
        return False
    from .vpn import VpnError

    _ensure_strongswan_daemon(config)

    def run_cmd(cmd: list[str], timeout: int) -> None:
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise VpnError(f"{' '.join(cmd)} failed: {type(exc).__name__}") from exc
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip().splitlines()
            tail = detail[-1][:200] if detail else f"exit {proc.returncode}"
            raise VpnError(f"{' '.join(cmd)} failed: {tail}")

    run_cmd(
        ["systemctl", "enable", "wyrm-vpn.service", "wyrm-vpn-watch.service"],
        timeout=30,
    )
    # Restart (not enable --now) guarantees a single apply pass, including
    # when switching profiles while the service is already active.
    run_cmd(["systemctl", "restart", "wyrm-vpn.service"], timeout=150)
    run_cmd(["systemctl", "start", "wyrm-vpn-watch.service"], timeout=30)
    return True


def _ensure_oculi_pairing(
    config: Config,
    config_path: str,
    *,
    oculi_config: str | None = None,
    oculi_token_file: str | None = None,
) -> dict:
    """Reuse an existing Oculi pairing or create a fresh one."""
    token_present = bool(config.control.token) or bool(
        config.control.token_file
        and Path(config.control.token_file).is_file()
    )
    if (
        config.control.enabled
        and token_present
        and not oculi_config
        and not oculi_token_file
    ):
        return {
            "control_enabled": True,
            "bind": config.control.bind,
            "port": config.control.port,
            "oculi_config": None,
            "oculi_token_file": config.control.token_file,
            "oculi_url": config.outputs.oculi_url,
            "oculi_user_uid": None,
            "reused": True,
        }
    from wyrm.pairing import pair_oculi

    return pair_oculi(
        config,
        config_path,
        oculi_config=oculi_config,
        oculi_token_file=oculi_token_file,
    )


def _start_oculi_services(config: Config) -> dict:
    """Enable/start the control API and timers used by Oculi profile issuance."""
    if not shutil.which("systemctl"):
        return {"control_started": False, "error": "systemctl not available"}
    commands = [
        ["systemctl", "enable", "--now", "wyrm-enforcer.service"],
        ["systemctl", "enable", "wyrm-control.service"],
        ["systemctl", "restart", "wyrm-control.service"],
        ["systemctl", "enable", "--now", "wyrm-vpn-verify.timer"],
    ]
    if config.vpn.provider == "strongswan":
        # Per-device IKEv2 profiles are written by the control API; the root
        # timer syncs them into swanctl and triggers the downlink SAs.
        commands.append(
            ["systemctl", "enable", "--now", "wyrm-vpn-secrets.timer"]
        )
    for cmd in commands:
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {
                "control_started": False,
                "error": f"{' '.join(cmd)} failed: {type(exc).__name__}",
            }
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip().splitlines()
            tail = detail[-1][:200] if detail else f"exit {proc.returncode}"
            return {
                "control_started": False,
                "error": f"{' '.join(cmd)} failed: {tail}",
            }
    return {"control_started": True}


def _stop_vpn_services() -> bool:
    """Stop the merged units from outside systemd; ExecStop owns teardown."""
    if os.environ.get("INVOCATION_ID") or not is_root():
        return False
    unit = Path("/etc/systemd/system/wyrm-vpn.service")
    if not shutil.which("systemctl") or not unit.exists():
        return False
    from .vpn import VpnError

    cmd = ["systemctl", "stop", "wyrm-vpn-watch.service", "wyrm-vpn.service"]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=60, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise VpnError(f"{' '.join(cmd)} failed: {type(exc).__name__}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        tail = detail[-1][:200] if detail else f"exit {proc.returncode}"
        raise VpnError(f"{' '.join(cmd)} failed: {tail}")
    return True


def cmd_vpn_profile(args) -> int:
    from pathlib import Path

    from wyrm_vpn.profiles import ProfileError, ProfileStore, build_configured_profile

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
            from wyrm_vpn import ike_peers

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


def cmd_vpn(args) -> int:
    from wyrm_vpn.vpn import get_provider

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
        from wyrm_vpn.vpn import StrongSwanProvider

        if not is_root():
            print("wyrm: vpn recover requires root", file=sys.stderr)
            return 2
        config = _prepare_recover_config(args)
        strong = config.vpn.strongswan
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
        if config.control.enabled:
            # The control API caches the config at startup; without this the
            # console keeps refusing profiles for the previous VPN state.
            subprocess.run(
                ["systemctl", "restart", "wyrmd.service"], check=False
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
        from wyrm_vpn import ike_peers

        config = _load(args)
        try:
            result = ike_peers.sync(config)
        except ike_peers.IkePeerError as exc:
            print(f"wyrm: {exc}", file=sys.stderr)
            return 1
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0

    if args.action == "verify":
        from wyrm_vpn.vpn import VpnError, VpnVerificationUnavailable, verify_vpn_live, write_vpn_live_state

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
        result["uplink"] = _collect_uplink_health(config)
        if args.write_state:
            write_vpn_live_state(config, result)
            rc = 0
        print(json.dumps(result, indent=2, sort_keys=True))
        return rc

    if args.action == "qr":
        from wyrm_vpn.vpn import VpnError, WireGuardPeerStore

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
        return _print_peer_setup(
            config,
            peer,
            endpoint_override=args.endpoint,
            full_tunnel=args.full_tunnel,
        )

    if args.action == "enable-ikev2":
        import secrets
        import socket as socket_module

        from wyrm_vpn.vpn import endpoint_for_client, record_profile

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
            host = (config.outputs.oculi_host or socket_module.gethostname()).strip()
            if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host):
                host = "wyrm.local"
            from wyrm_vpn.vpn import lan_ip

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
        config = _load(args)
        oculi_mode = bool(getattr(args, "oculi", False))
        if oculi_mode and (getattr(args, "peer", None) or getattr(args, "public_key", None)):
            print(
                "wyrm: --oculi does not create local peers; issue device "
                "profiles from the Oculi VPN panel",
                file=sys.stderr,
            )
            return 2
        if args.interface:
            config.vpn.interface = args.interface
        config.vpn.enabled = True
        config.vpn.nat = True
        config.uplink.enabled = True
        if args.l7:
            config.vpn.suricata_interface = config.vpn.interface

        peer = None
        profile = None
        oculi_result = None
        try:
            profile = ensure_uplink_profile(
                config,
                profile_file=getattr(args, "uplink_profile", None),
                auth_file=getattr(args, "auth_file", None),
                refresh_warp=bool(getattr(args, "refresh_warp", False)),
            )
            if config.vpn.provider == "wireguard" and not oculi_mode:
                from wyrm_vpn.vpn import get_provider as _get_provider

                provider = _get_provider(config)
                if args.peer:
                    peer, _created = provider.add_peer(
                        args.peer, public_key=args.public_key
                    )
                else:
                    active = provider.list_peers()
                    if not active:
                        peer, _created = provider.add_peer(
                            "phone", public_key=args.public_key
                        )
                    else:
                        peer = next(
                            (item for item in active if item.name == "phone"),
                            active[0],
                        )
            if oculi_mode:
                from wyrm.pairing import PairingError

                try:
                    oculi_result = _ensure_oculi_pairing(
                        config,
                        args.config,
                        oculi_config=getattr(args, "oculi_config", None),
                        oculi_token_file=getattr(args, "oculi_token_file", None),
                    )
                except PairingError as exc:
                    print(f"wyrm: {exc}", file=sys.stderr)
                    return 2
            config.save(args.config)
        except Exception as exc:
            if isinstance(exc, (UplinkError, OSError)) or exc.__class__.__name__ == "WireguardRuntimeError":
                print(f"wyrm: {exc}", file=sys.stderr)
                return 2
            raise

        from wyrm_vpn.vpn import apply_all, down_all

        used_service = False
        try:
            _ensure_strongswan_daemon(config)
            if _enable_vpn_service(config):
                used_service = True
                vpn_result = {
                    "status": "applied",
                    "provider": config.vpn.provider,
                    "interface": (
                        config.vpn.interface
                        if config.vpn.provider == "wireguard"
                        else None
                    ),
                    "address": (
                        config.vpn.address
                        if config.vpn.provider == "wireguard"
                        else None
                    ),
                    "listen_port": (
                        config.vpn.listen_port
                        if config.vpn.provider == "wireguard"
                        else None
                    ),
                }
                if config.vpn.provider == "strongswan":
                    vpn_result.update(
                        {
                            "connection": config.vpn.strongswan.connection,
                            "psk": bool(
                                config.vpn.strongswan.psk_file
                                or config.vpn.strongswan.psk_credential
                            ),
                            "eap": config.vpn.strongswan.eap_username,
                        }
                    )
                try:
                    from .engine import UplinkEngine

                    uplink_result = UplinkEngine(config).applied_result()
                except Exception:
                    uplink_result = {"status": "applied"}
                result = {
                    "status": "applied",
                    "vpn": vpn_result,
                    "uplink": uplink_result,
                }
            else:
                result = apply_all(config)
        except Exception as exc:
            try:
                down_all(config)
            except Exception:
                pass
            print(f"wyrm: vpn up failed: {exc}", file=sys.stderr)
            return 1

        if oculi_mode:
            from wyrm.pairing import oculi_running

            services = _start_oculi_services(config)
            if not services.get("control_started"):
                try:
                    down_all(config)
                except Exception:
                    pass
                print(
                    "wyrm: vpn up failed: "
                    + str(services.get("error") or "control service start failed"),
                    file=sys.stderr,
                )
                return 1
            oculi_result = dict(oculi_result or {})
            oculi_result["paired"] = True
            oculi_result["control_started"] = True
            oculi_result["panel"] = "VPN"
            oculi_result["next"] = (
                "open the Oculi VPN panel to issue a device profile"
            )
            oculi_result["oculi_restart_required"] = oculi_running(
                oculi_result.get("oculi_user_uid")
            )

        if peer is not None and not args.json:
            _print_peer_setup(config, peer)

        vpn_result = result.get("vpn") or {}
        uplink_result = result.get("uplink") or {}
        if args.json:
            print(
                json.dumps(
                    {
                        "status": result.get("status"),
                        "interface": vpn_result.get("interface"),
                        "address": vpn_result.get("address"),
                        "listen_port": vpn_result.get("listen_port"),
                        "units_enabled": used_service,
                        "service": "wyrm-vpn.service" if used_service else None,
                        "peer": peer.to_dict() if peer is not None else None,
                        "profile": (profile or {}).get("name"),
                        "mode": (
                            "oculi"
                            if oculi_mode
                            else ("peer" if peer is not None else "uplink")
                        ),
                        "oculi": oculi_result if oculi_mode else None,
                        "vpn": vpn_result,
                        "uplink": uplink_result,
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
        elif result.get("status") == "applied":
            if vpn_result:
                if vpn_result.get("provider") == "strongswan":
                    print(
                        f"vpn up: {vpn_result.get('connection')} "
                        f"(provider=strongswan), "
                        f"units={'enabled' if used_service else 'direct'}"
                    )
                else:
                    print(
                        f"vpn up: {vpn_result.get('interface')} "
                        f"{vpn_result.get('address')} "
                        f"listen={vpn_result.get('listen_port')}, "
                        f"units={'enabled' if used_service else 'direct'}"
                    )
            if uplink_result:
                print(
                    f"uplink: applied {uplink_result.get('kind', 'wireguard')} "
                    f"{uplink_result.get('name')} "
                    f"on {uplink_result.get('interface')}"
                )
            if oculi_mode:
                print(
                    "vpn: no local peer created; downlink server ready for "
                    "Oculi-issued profiles"
                )
                print(
                    f"oculi: paired"
                    + (
                        f" on 127.0.0.1:{oculi_result.get('port')}"
                        if oculi_result.get("port")
                        else ""
                    )
                )
                print(
                    "next: open the Oculi VPN panel to issue a device profile"
                )
                if oculi_result.get("oculi_restart_required"):
                    print("Oculi: restart required to load the new token")
            if peer is not None:
                print(f"peer {peer.name}: public key {peer.public_key}")
                print(f"  allowed ips: {', '.join(peer.allowed_ips)}")
                if peer.preshared_key:
                    print("  PSK: embedded in the peer config/QR")
                if args.public_key:
                    print("  client-supplied key: no private key stored on this host")
                else:
                    print(
                        f"  client private key file: "
                        f"{config.vpn.peer_dir}/{peer.name}.key (0600)"
                    )
        else:
            print(f"vpn up: {result.get('status')}")
        return 0 if result.get("status") == "applied" else 1

    if args.action == "enable-l7":
        config = _load(args)
        config.vpn.enabled = True
        interface = args.interface
        if config.vpn.provider == "strongswan":
            if interface and interface.startswith("xfrmi") and interface[5:].isdigit():
                config.vpn.strongswan.xfrm_if_id = int(interface[5:])
            elif config.vpn.strongswan.xfrm_if_id is None:
                config.vpn.strongswan.xfrm_if_id = 42
            interface = interface or f"xfrmi{config.vpn.strongswan.xfrm_if_id}"
        interface = interface or config.vpn.interface
        config.vpn.suricata_interface = interface
        config.save(args.config)
        if getattr(args, "no_apply", False):
            print(
                f"wyrm: L7 path configured on {interface}; "
                "next: sudo wyrm vpn apply"
            )
            return 0
        from wyrm_vpn.vpn import get_provider

        result = get_provider(config).apply()
        print(
            f"wyrm: L7 path enabled on {interface} "
            f"(vpn {result.get('status', 'applied')})"
        )
        unit = (
            "suricata-xfrmi.service"
            if config.vpn.provider == "strongswan"
            else "suricata-wg0.service"
        )
        print(f"  next: sudo systemctl enable --now {unit}")
        print("        sudo wyrm nids enable --source vpn")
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
        data["uplink"] = _collect_uplink_health(config)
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
                    from wyrm_vpn.vpn import collect_vpn_health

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
            uplink_state = data.get("uplink") or {}
            if uplink_state:
                print(
                    f"uplink: {uplink_state.get('state')} "
                    f"{(uplink_state.get('kind') or '')} "
                    f"{(uplink_state.get('interface') or '')}".rstrip()
                )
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
        from wyrm_vpn.vpn import apply_all

        result = apply_all(config)
        vpn_result = result.get("vpn")
        event = None
        if isinstance(vpn_result, dict) and vpn_result.get("server_key_generated"):
            try:
                event = _queue_vpn_event(
                    config,
                    "key_added",
                    reason="server key generated",
                )
            except Exception as exc:
                event = {"status": "error", "reason": str(exc)}
            vpn_result["event"] = event
            result["event"] = event
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        else:
            if isinstance(vpn_result, dict):
                if vpn_result.get("provider") == "strongswan":
                    extras = []
                    if vpn_result.get("eap"):
                        extras.append(f"eap={vpn_result['eap']}")
                    if vpn_result.get("psk"):
                        extras.append("psk")
                    print(
                        f"vpn applied: {vpn_result.get('connection')} "
                        f"(provider=strongswan"
                        f"{', ' + ', '.join(extras) if extras else ''})"
                    )
                    nat = vpn_result.get("nat")
                    if nat:
                        print(
                            "nat: forwarding enabled, MSS clamped, masqueraded "
                            + ", ".join(nat.get("masqueraded_subnets", []))
                        )
                    else:
                        print(
                            "no routes, NAT, forwarding, DNS, or firewall rules changed"
                        )
                    firewall = vpn_result.get("firewall")
                    if firewall:
                        print(f"firewall: {firewall}")
                elif "interface" in vpn_result:
                    print(
                        f"vpn applied: {vpn_result['interface']} "
                        f"{vpn_result['address']} "
                        f"listen={vpn_result['listen_port']}, "
                        f"{vpn_result['peers']} peer(s)"
                    )
                    nat = vpn_result.get("nat")
                    if nat:
                        print(
                            "nat: forwarding enabled, MSS clamped, masqueraded "
                            + ", ".join(nat.get("masqueraded_subnets", []))
                        )
                    else:
                        print(
                            "no routes, NAT, forwarding, DNS, or firewall rules changed"
                        )
                    if event:
                        detail = event.get("id") or event.get("reason", "")
                        print(f"event: {event.get('status')} {detail}".rstrip())
            uplink_result = result.get("uplink")
            if isinstance(uplink_result, dict):
                print(
                    f"uplink: applied {uplink_result.get('kind', 'wireguard')} "
                    f"{uplink_result.get('name')} "
                    f"on {uplink_result.get('interface')}"
                )
        _report_event_failure(event)
        return 0

    if args.action == "down":
        if _stop_vpn_services():
            result = {"status": "down", "service": "wyrm-vpn.service"}
            if args.json:
                print(json.dumps(result, indent=2, sort_keys=True))
            else:
                print(
                    "vpn down: wyrm-vpn.service stopped "
                    "(uplink + tunnel torn down)"
                )
            return 0
        from wyrm_vpn.vpn import down_all

        result = down_all(config)
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        else:
            vpn_result = result.get("vpn") or {}
            if vpn_result:
                if vpn_result.get("status") == "down":
                    if "interface" in vpn_result:
                        print(f"vpn down: {vpn_result['interface']} removed")
                    else:
                        print(
                            f"vpn down: {vpn_result.get('connection')} "
                            "(strongswan) terminated"
                        )
                else:
                    if "interface" in vpn_result:
                        print(
                            f"vpn down: {vpn_result['interface']} already absent"
                        )
                    else:
                        print("vpn down: already absent (strongswan)")
            uplink_result = result.get("uplink") or {}
            if uplink_result:
                label = uplink_result.get("name") or uplink_result.get("interface")
                if uplink_result.get("status") == "down":
                    print(f"uplink down: {label} removed")
                else:
                    print(f"uplink down: {uplink_result.get('status')}")
        return 0

    if args.action == "watch":
        from .vpn_watch import run_strongswan_watch, run_watch

        if config.vpn.provider == "strongswan":
            result = run_strongswan_watch(
                config,
                interval=args.interval,
                once=args.once,
                config_path=args.config,
            )
        elif config.vpn.provider == "wireguard":
            result = run_watch(
                config,
                interval=args.interval,
                once=args.once,
                config_path=args.config,
            )
        else:
            result = {
                "status": "disabled",
                "reason": f"unsupported provider={config.vpn.provider}",
                "events": 0,
                "queued": 0,
            }
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        elif result["status"] == "ok":
            note = result.get("auth_failure")
            line = (
                f"vpn watch: {result['events']} event(s), "
                f"{result['queued']} queued"
            )
            if note:
                line += f"; {note}"
            print(line)
        elif result["status"] == "disabled":
            print(f"vpn watch: disabled ({result['reason']})")
        elif result["status"] == "stopped":
            print(f"vpn watch: stopped ({result['reason']})")
        else:
            print(f"vpn watch: {result['status']}: {result.get('error')}", file=sys.stderr)
        return 0 if result["status"] in {"ok", "disabled", "stopped"} else 1

    print(f"wyrm: unknown vpn action: {args.action}", file=sys.stderr)
    return 2




# --- Uplink subcommands (moved from wyrm-uplink) ---

def _default_name(stem: str) -> str:
    name = re.sub(r"[^A-Za-z0-9_.-]+", "-", stem).strip("-")
    return (name or "uplink")[:32]


def _row(endpoint: dict) -> str:
    return (
        f"{endpoint['name']:<20} "
        f"{endpoint.get('resolved_endpoint') or endpoint.get('endpoint')}"
    )


def register_uplink(sub) -> None:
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
