from __future__ import annotations

import hashlib
import json
import shutil
import stat
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from wyrm.config import Config
from .outbox import Outbox
from .system import expected_monitor_channel, vpn_suricata_unit
from wyrm.util import human_age, parse_link_flags, run, which

try:  # wyrm-vpn is an optional add-on
    from wyrm_vpn.mdns import status as mdns_status
    from wyrm_vpn.vpn import interface_state, lan_cidr, network_state, profile_state
except ImportError:  # pragma: no cover - exercised by the package matrix

    def interface_state(name: str) -> tuple[bool, bool]:
        return False, False

    def lan_cidr():
        return None

    def network_state(config: Config):
        return None

    def profile_state(config: Config):
        return None

    def mdns_status(config: Config) -> dict:
        return {}


try:  # wyrm-pot is an optional add-on
    from wyrm_pot.honeypot import STATE_STALE_SECONDS
except ImportError:  # pragma: no cover - exercised by the package matrix
    STATE_STALE_SECONDS = 0


# Component/debug mode runs capture, detector, outbox and health as separate
# units. The marker keeps those units inert unless an operator opts in.
COMPONENT_MODE_MARKER = Path("/etc/wyrm/component-mode")


def component_mode() -> bool:
    """True when the split component/debug units are enabled."""
    try:
        return COMPONENT_MODE_MARKER.exists()
    except OSError:
        # /etc/wyrm may be root-only; an unreadable marker is not opt-in.
        return False


@dataclass
class Check:
    name: str
    status: str  # PASS / WARN / FAIL
    detail: str
    fix: str = ""


def _check_config(config: Config, config_path: str) -> Check:
    path = Path(config_path)
    if not path.exists():
        return Check(
            "config",
            "FAIL",
            f"missing {config_path}",
            "sudo wyrm init --interface wlan1 --channel 6",
        )
    # The service runs as the wyrm user, not root. A root-only 0600 config
    # passes a root-run doctor but crash-loops wyrmd. Check the production
    # path specifically; test/temp configs are allowed to be user-owned.
    if path.resolve() == Path("/etc/wyrm/config.json").resolve():
        try:
            mode = stat.S_IMODE(path.stat().st_mode)
        except OSError as exc:
            return Check(
                "config",
                "FAIL",
                f"cannot stat {config_path}: {exc}",
                "fix ownership/mode on /etc/wyrm/config.json",
            )
        if not (mode & 0o040 or mode & 0o004):
            return Check(
                "config",
                "FAIL",
                f"{config_path} is not readable by the wyrm service ({mode:04o})",
                "chown root:wyrm /etc/wyrm/config.json && "
                "chmod 0640 /etc/wyrm/config.json",
            )
    return Check("config", "PASS", f"{config_path} (interface={config.interface})")


def _check_interface(config: Config) -> Check:
    if not Path(f"/sys/class/net/{config.interface}").exists():
        return Check(
            "interface",
            "FAIL",
            f"{config.interface} not present",
            "plug the adapter in, then run: wyrm doctor",
        )
    return Check("interface", "PASS", f"{config.interface} exists")


def _check_monitor(config: Config) -> Check:
    if not which("iw"):
        return Check("monitor mode", "FAIL", "iw not installed", "sudo apt install iw")
    try:
        proc = run(["iw", "dev", config.interface, "info"])
    except Exception as exc:
        return Check("monitor mode", "FAIL", f"iw failed: {exc}", "check the adapter")
    if proc.returncode != 0:
        return Check(
            "monitor mode",
            "FAIL",
            proc.stderr.strip() or "iw dev failed",
            "sudo wyrm ensure-monitor",
        )
    text = proc.stdout
    is_monitor = "type monitor" in text
    channel = None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("channel "):
            try:
                channel = int(line.split()[1])
            except (IndexError, ValueError):
                pass
    if not is_monitor:
        return Check(
            "monitor mode",
            "FAIL",
            "interface is not in monitor mode",
            "sudo wyrm ensure-monitor",
        )
    expected = expected_monitor_channel(config)
    if expected is not None and channel != expected:
        return Check(
            "monitor mode",
            "WARN",
            f"monitor on channel {channel}, expected {expected}",
            "sudo wyrm ensure-monitor",
        )
    return Check("monitor mode", "PASS", f"monitor mode, channel {channel or '?'}")


def _check_link(config: Config) -> Check:
    try:
        proc = run(["ip", "-brief", "link", "show", "dev", config.interface])
    except Exception as exc:
        return Check("link state", "FAIL", f"ip failed: {exc}", "check the adapter")
    if proc.returncode != 0:
        return Check(
            "link state",
            "FAIL",
            proc.stderr.strip() or "interface not found",
            "plug the adapter in",
        )
    if "UP" not in parse_link_flags(proc.stdout):
        return Check(
            "link state",
            "FAIL",
            f"interface is DOWN ({proc.stdout.strip()})",
            "sudo wyrm ensure-monitor",
        )
    return Check("link state", "PASS", "interface is UP")


def _check_monitor_support(config: Config) -> Check:
    if not which("iw"):
        return Check("monitor support", "FAIL", "iw not installed", "sudo apt install iw")
    try:
        proc = run(["iw", "dev", config.interface, "info"])
    except Exception as exc:
        return Check("monitor support", "WARN", f"iw failed: {exc}", "")
    wiphy = None
    for line in proc.stdout.splitlines():
        if "wiphy" in line.split():
            parts = line.split()
            try:
                wiphy = parts[parts.index("wiphy") + 1]
            except (IndexError, ValueError):
                pass
    if not wiphy:
        return Check("monitor support", "WARN", "could not determine wiphy", "")
    try:
        phy = run(["iw", "phy", f"phy{wiphy}", "info"])
    except Exception as exc:
        return Check("monitor support", "WARN", f"iw phy failed: {exc}", "")
    if "* monitor" in phy.stdout:
        return Check("monitor support", "PASS", f"phy{wiphy} supports monitor mode")
    return Check(
        "monitor support",
        "FAIL",
        f"phy{wiphy} does not list monitor mode",
        "use an adapter that supports monitor mode (e.g. AR9271)",
    )


def _check_networkmanager(config: Config) -> Check:
    if not which("nmcli"):
        return Check("NetworkManager", "WARN", "nmcli not installed", "")
    try:
        proc = run(["nmcli", "-t", "-f", "DEVICE,STATE", "device", "status"])
    except Exception as exc:
        return Check("NetworkManager", "WARN", f"nmcli failed: {exc}", "")
    line = next(
        (ln for ln in proc.stdout.splitlines() if ln.split(":", 1)[0] == config.interface),
        None,
    )
    if line is None:
        return Check("NetworkManager", "PASS", "interface not managed by NetworkManager")
    state = line.split(":", 1)[1] if ":" in line else ""
    if "unmanaged" in state:
        return Check("NetworkManager", "PASS", "interface is unmanaged")
    return Check(
        "NetworkManager",
        "FAIL",
        f"interface state is {state!r}; NM can reset monitor mode",
        "add unmanaged-devices=interface-name:" + config.interface,
    )


def _check_tools() -> list[Check]:
    checks: list[Check] = []
    for tool, fix in [
        ("tcpdump", "sudo apt install tcpdump"),
        ("iw", "sudo apt install iw"),
    ]:
        path = which(tool)
        checks.append(
            Check(f"tool:{tool}", "PASS" if path else "FAIL", path or "not found", fix)
        )
    tshark = which("tshark")
    checks.append(
        Check(
            "tool:tshark",
            "PASS" if tshark else "WARN",
            tshark or "not found (optional; used for manual evidence)",
            "sudo apt install tshark",
        )
    )
    aireplay = which("aireplay-ng")
    checks.append(
        Check(
            "tool:aireplay-ng",
            "PASS" if aireplay else "WARN",
            aireplay or "not found (optional; live test needs it)",
            "sudo apt install aircrack-ng",
        )
    )
    return checks


def _service_writable(path: Path) -> bool:
    """Whether the wyrm service (User=wyrm, Group=wyrm) can write to path.

    ``os.access(path, W_OK)`` answers for the current process (root under
    ``sudo wyrm doctor``), which always passes and masks a root-owned 0750
    directory that would crash-loop the service.
    """
    import grp
    import pwd

    try:
        st = path.stat()
    except OSError:
        return False
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o002:
        return True
    try:
        wyrm_uid = pwd.getpwnam("wyrm").pw_uid
    except KeyError:
        wyrm_uid = -1
    try:
        wyrm_gid = grp.getgrnam("wyrm").gr_gid
    except KeyError:
        wyrm_gid = -1
    if wyrm_uid >= 0 and st.st_uid == wyrm_uid and mode & 0o200:
        return True
    if wyrm_gid >= 0 and st.st_gid == wyrm_gid and mode & 0o020:
        return True
    return False


def _check_dirs(config: Config) -> list[Check]:
    checks: list[Check] = []
    spool = Path(config.spool_dir)
    targets = [
        ("spool dir", spool, f"sudo chown -R wyrm:wyrm {spool}"),
        (
            "alert dir",
            Path(config.alert_file).parent,
            f"sudo chown -R wyrm:wyrm {Path(config.alert_file).parent}",
        ),
        ("state dir", Path(config.state_dir), "check state directory ownership"),
        ("log dir", Path(config.log_dir), "check log directory ownership"),
        # The wyrmd unit's ReadWritePaths references the mirror spool even when
        # mirror capture is disabled; a missing directory makes systemd fail
        # namespace setup (status=226) and crash-loops the supervisor.
        (
            "mirror dir",
            Path(config.mirror.spool_dir),
            f"sudo install -d -m 0750 -o wyrm -g wyrm {Path(config.mirror.spool_dir)}",
        ),
    ]
    for name, path, fix in targets:
        try:
            mode = stat.S_IMODE(path.stat().st_mode) if path.exists() else 0o000
            writable = _service_writable(path)
            world_writable = bool(mode & 0o002)
            status = "PASS" if writable and not world_writable else "FAIL"
            detail = (
                f"{path} {'writable by wyrm' if writable else 'not writable by wyrm'} "
                f"mode={mode:04o}"
            )
            checks.append(Check(name, status, detail, fix))
        except Exception as exc:
            checks.append(Check(name, "FAIL", str(exc), fix))
    try:
        usage = shutil.disk_usage(spool if spool.exists() else "/")
        free_gb = usage.free / (1024**3)
        checks.append(
            Check(
                "disk space",
                "PASS" if free_gb >= 1 else "FAIL",
                f"{free_gb:.1f} GiB free",
                "free space or shorten retention",
            )
        )
    except Exception as exc:
        checks.append(Check("disk space", "WARN", str(exc), ""))
    return checks


def _service_state(unit: str) -> tuple[str, str]:
    if not which("systemctl"):
        return "WARN", "systemctl not available"
    try:
        proc = run(["systemctl", "is-active", unit])
        state = proc.stdout.strip() or proc.stderr.strip() or "unknown"
        return ("PASS" if state == "active" else "FAIL"), state
    except Exception as exc:
        return "WARN", str(exc)


def _check_control_units(config: Config) -> list[Check]:
    """Control API and enforcer are separate units, not wyrmd children."""
    if not config.control.enabled:
        return []
    checks: list[Check] = []
    for unit, missing_fix, severity in (
        (
            "wyrm-enforcer.service",
            "sudo systemctl enable --now wyrm-enforcer.service",
            "WARN",
        ),
        (
            "wyrm-control.service",
            "sudo systemctl enable --now wyrm-control.service",
            "FAIL",
        ),
    ):
        status, detail = _service_state(unit)
        if status == "PASS":
            checks.append(Check(unit, "PASS", detail))
            continue
        enabled = _unit_enabled(unit)
        checks.append(
            Check(
                unit,
                "FAIL" if enabled == "enabled" else severity,
                detail
                + (
                    " (enabled but not running)"
                    if enabled == "enabled"
                    else f" ({enabled}); control.enabled=true"
                ),
                missing_fix,
            )
        )
    return checks


def _check_services(config: Config) -> list[Check]:
    from .wyrmd import component_states

    checks: list[Check] = []
    wyrmd_status, wyrmd_detail = _service_state("wyrmd.service")
    wyrmd_enabled = _unit_enabled("wyrmd.service")
    supervisor_model = wyrmd_status == "PASS" or wyrmd_enabled == "enabled"
    marker = component_mode()

    if supervisor_model:
        checks.append(
            Check(
                "wyrmd.service",
                wyrmd_status,
                wyrmd_detail,
                "sudo systemctl start wyrmd.service",
            )
        )
        states = component_states(config)
        if not states:
            checks.append(
                Check(
                    "wyrmd children",
                    "FAIL",
                    "no supervisor status file",
                    "journalctl -u wyrmd.service",
                )
            )
        else:
            children_names = ["capture", "detector", "outbox"]
            if config.mirror.enabled:
                children_names.append("mirror")
            if config.nids.enabled:
                children_names.append("nids")
            children = ", ".join(
                f"{name}={states.get(name, 'unknown')}" for name in children_names
            )
            ok = all(states.get(name) == "active" for name in children_names)
            checks.append(
                Check(
                    "wyrmd children",
                    "PASS" if ok else "FAIL",
                    children,
                    "journalctl -u wyrmd.service",
                )
            )
        # The component units must not run alongside the supervisor (double
        # capture / double alerts). Their marker also keeps them inert.
        for unit in (
            "wyrm-capture.service",
            "wyrm-detector.service",
            "wyrm-outbox.service",
        ):
            status, detail = _service_state(unit)
            checks.append(
                Check(
                    unit,
                    "PASS" if status != "PASS" else "FAIL",
                    detail
                    + (
                        " (expected inactive under wyrmd)"
                        if status == "PASS"
                        else " (inactive; supervised by wyrmd)"
                    ),
                    f"sudo systemctl disable --now {unit}",
                )
            )
        health_status, health_detail = _service_state("wyrm-health.timer")
        checks.append(
            Check(
                "wyrm-health.timer",
                "PASS" if health_status != "PASS" else "WARN",
                health_detail
                + (" (duplicate heartbeats under wyrmd)" if health_status == "PASS" else ""),
                "sudo systemctl disable --now wyrm-health.timer",
            )
        )
        if marker:
            checks.append(
                Check(
                    "component mode",
                    "WARN",
                    "/etc/wyrm/component-mode exists while wyrmd supervises",
                    "sudo rm /etc/wyrm/component-mode",
                )
            )
        for unit in ("wyrm-monitor.timer", "wyrm-retention.timer"):
            status, detail = _service_state(unit)
            checks.append(
                Check(unit, status, detail, "sudo systemctl start " + unit)
            )
        checks.extend(_check_control_units(config))
        return checks

    if marker:
        checks.append(
            Check(
                "component mode",
                "PASS",
                "marker present; capture/detector/outbox run separately",
            )
        )
    else:
        checks.append(
            Check(
                "component mode",
                "FAIL",
                "wyrmd is disabled and /etc/wyrm/component-mode is missing; "
                "the component units stay inert",
                "sudo systemctl enable --now wyrmd.service "
                "(or re-run the installer with --component-units)",
            )
        )
    for unit in (
        "wyrm-capture.service",
        "wyrm-detector.service",
        "wyrm-outbox.service",
        "wyrm-monitor.timer",
        "wyrm-retention.timer",
    ):
        status, detail = _service_state(unit)
        checks.append(
            Check(
                unit,
                status,
                detail,
                "sudo systemctl start " + unit,
            )
        )
    checks.extend(_check_control_units(config))
    return checks


def _unit_enabled(unit: str) -> str:
    if not which("systemctl"):
        return "unknown"
    try:
        proc = run(["systemctl", "is-enabled", unit])
        return proc.stdout.strip() or proc.stderr.strip() or "unknown"
    except Exception as exc:
        return f"error: {exc}"


def _check_health_timer(config: Config) -> Check:
    from .wyrmd import component_states

    supervisor = _service_state("wyrmd.service")[0] == "PASS" or (
        _unit_enabled("wyrmd.service") == "enabled"
    )
    status, detail = _service_state("wyrm-health.timer")
    if supervisor:
        # wyrmd emits the heartbeat itself; the timer must stay inactive or
        # every minute produces duplicate heartbeats.
        if status == "PASS":
            return Check(
                "health timer",
                "WARN",
                "active while wyrmd supervises health (duplicate heartbeats)",
                "sudo systemctl disable --now wyrm-health.timer",
            )
        return Check(
            "health timer",
            "PASS",
            "inactive; heartbeat supervised by wyrmd",
        )
    if not component_mode():
        return Check(
            "health timer",
            "WARN",
            "no supervisor and no /etc/wyrm/component-mode; timer is inert",
            "sudo systemctl enable --now wyrmd.service "
            "(or re-run the installer with --component-units)",
        )
    if status == "PASS":
        return Check("health timer", "PASS", detail)
    return Check(
        "health timer",
        "WARN",
        f"{detail}; start after Oculi accepts event_type=health",
        "sudo systemctl start wyrm-health.timer",
    )


def _capture_fix() -> str:
    """Next step for a capture problem, matching the active deployment model.

    Under the default supervisor, wyrm-capture.service is gated by
    ConditionPathExists=/etc/wyrm/component-mode and Conflicts=wyrmd.service,
    so pointing at it is inert; suggest the supervisor instead.
    """
    if COMPONENT_MODE_MARKER.exists():
        return "sudo systemctl start wyrm-capture.service"
    return "sudo systemctl restart wyrmd.service && journalctl -u wyrmd.service"


def _check_capture(config: Config) -> Check:
    spool = Path(config.spool_dir)
    pcaps = list(spool.glob("*.pcap")) + list(spool.glob("*.cap"))
    if not pcaps:
        return Check(
            "capture freshness",
            "FAIL",
            "no pcap files in spool",
            _capture_fix(),
        )
    newest = max(pcaps, key=lambda p: p.stat().st_mtime)
    age = time.time() - newest.stat().st_mtime
    max_age = max(config.capture.rotate_seconds * 2, 60)
    if age > max_age:
        return Check(
            "capture freshness",
            "FAIL",
            f"newest pcap is {human_age(age)} old ({newest.name})",
            _capture_fix(),
        )
    return Check("capture freshness", "PASS", f"{newest.name}, {human_age(age)}")


def _check_sinks(config: Config) -> Check:
    out = config.outputs
    names = []
    if out.eve_file:
        names.append("eve")
    if out.webhook_url:
        names.append("webhook")
    if out.syslog_address:
        names.append("syslog")
    if out.elastic_url:
        names.append("elastic")
    if out.oculi_url:
        names.append("oculi")
    if not names:
        return Check("sinks", "PASS", "local JSONL only")
    detail = ", ".join(names)
    if out.oculi_url and not out.oculi_token:
        detail += " (oculi has no token; only works if auth is disabled)"
    return Check("sinks", "PASS", detail)


def _check_oculi_ca(config: Config) -> Check:
    if not config.outputs.oculi_url:
        return Check("oculi CA", "PASS", "disabled (no Oculi URL)")
    if not config.outputs.oculi_verify_tls:
        return Check(
            "oculi CA",
            "WARN",
            "TLS verification disabled",
            "set oculi_verify_tls=true and install the CA",
        )
    ca = config.outputs.oculi_ca
    if not ca:
        return Check("oculi CA", "FAIL", "no oculi_ca configured", "install the CA cert")
    path = Path(ca)
    try:
        st = path.stat()
        data = path.read_bytes()
    except OSError as exc:
        return Check("oculi CA", "FAIL", f"cannot read {path}: {exc}", "install the CA cert")
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o022:
        return Check(
            "oculi CA",
            "FAIL",
            f"{path} is group/world writable ({mode:04o})",
            "chmod 0640 and chown root:wyrm",
        )
    digest = hashlib.sha256(data).hexdigest()
    pin = config.outputs.oculi_ca_sha256
    if not pin:
        return Check(
            "oculi CA",
            "WARN",
            f"fingerprint not pinned ({digest[:16]}...)",
            "wyrm config set outputs.oculi_ca_sha256 <sha256>",
        )
    if digest.lower() != pin.lower():
        return Check(
            "oculi CA",
            "FAIL",
            f"fingerprint mismatch expected={pin[:16]}... actual={digest[:16]}...",
            "verify Oculi CA rotation and update the pin",
        )
    return Check("oculi CA", "PASS", f"sha256={digest[:16]}... mode={mode:04o}")


def _check_oculi_transport(config: Config) -> Check:
    """Probe the Oculi TLS endpoint for hybrid post-quantum key exchange.

    Uses OpenSSL's TLS 1.3 client restricted to X25519MLKEM768. This check
    never fails the doctor run: a missing openssl binary, an unreachable
    server, or a classical-only endpoint is a warning. Only host:port is
    reported; the Oculi URL may contain credentials, so it is never echoed.
    """
    if not config.outputs.oculi_url:
        return Check("oculi transport", "PASS", "disabled (no Oculi URL)")
    try:
        parsed = urlparse(config.outputs.oculi_url)
        host = parsed.hostname
        port = parsed.port or 443
    except ValueError:
        return Check(
            "oculi transport",
            "WARN",
            "invalid outputs.oculi_url",
            "fix outputs.oculi_url",
        )
    if not host:
        return Check(
            "oculi transport",
            "WARN",
            "invalid host in outputs.oculi_url",
            "fix outputs.oculi_url",
        )
    target = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    openssl = which("openssl")
    if not openssl:
        return Check(
            "oculi transport",
            "WARN",
            f"{target}: openssl not installed; PQ key exchange not verified",
            "install OpenSSL 3.5+ to verify X25519MLKEM768",
        )
    try:
        proc = run(
            [
                openssl,
                "s_client",
                "-connect",
                target,
                "-servername",
                host,
                "-tls1_3",
                "-groups",
                "X25519MLKEM768:X25519",
                "-brief",
            ],
            timeout=10,
        )
    except Exception as exc:
        return Check(
            "oculi transport",
            "WARN",
            f"{target}: TLS probe failed ({type(exc).__name__})",
            "check that Oculi is reachable from this host",
        )
    output = (proc.stdout or "") + (proc.stderr or "")
    if "X25519MLKEM768" in output:
        return Check(
            "oculi transport",
            "PASS",
            f"{target}: negotiated X25519MLKEM768 (hybrid PQ TLS 1.3)",
        )
    return Check(
        "oculi transport",
        "WARN",
        f"{target}: server did not negotiate X25519MLKEM768; TLS is classical",
        "upgrade the Oculi TLS stack to OpenSSL 3.5+ for hybrid PQ key exchange",
    )


def _check_strongswan(config: Config) -> list[Check]:
    from wyrm.config import _check_secret_file

    cfg = config.vpn
    strong = cfg.strongswan
    checks: list[Check] = [
        Check(
            "vpn provider",
            "PASS",
            f"strongswan connection={strong.connection}",
        ),
        Check(
            "vpn tools",
            "PASS" if which("swanctl") else "FAIL",
            which("swanctl") or "swanctl not installed",
            "install strongswan-tools or keep vpn.enabled=false",
        ),
    ]
    errors: list[str] = []
    if strong.private_key_file:
        _check_secret_file(errors, "strongswan private key", strong.private_key_file)
    if strong.psk_credential:
        cred_file = (
            Path("/etc/credstore.encrypted") / f"{strong.psk_credential}.cred"
        )
        if not cred_file.is_file():
            errors.append(
                f"sealed PSK credential {strong.psk_credential} is missing "
                f"({cred_file})"
            )
    elif strong.psk_file:
        _check_secret_file(errors, "strongswan PSK", strong.psk_file)
    checks.append(
        Check(
            "vpn secrets",
            "FAIL" if errors else "PASS",
            "; ".join(errors)
            if errors
            else "path-only 0600 secrets or a sealed systemd-creds credential",
            "fix strongSwan secret file permissions/ownership or re-seal the PSK",
        )
    )

    # strongSwan needs the oneshot apply unit enabled/active: it recreates the
    # xfrm netdev, loads the connection and installs NAT/forwarding at boot.
    enabled = _unit_enabled("wyrm-vpn.service")
    active = _service_state("wyrm-vpn.service")[0] == "PASS"
    if active and enabled == "enabled":
        checks.append(
            Check("vpn service", "PASS", "wyrm-vpn.service enabled, active")
        )
    elif active:
        checks.append(
            Check(
                "vpn service",
                "WARN",
                f"wyrm-vpn.service active but {enabled}; will not survive reboot",
                "sudo systemctl enable wyrm-vpn.service",
            )
        )
    else:
        checks.append(
            Check(
                "vpn service",
                "FAIL",
                f"wyrm-vpn.service {enabled}, inactive; tunnel not applied",
                "sudo systemctl enable --now wyrm-vpn.service",
            )
        )

    # The handshake watcher is WireGuard-only. It must not be enabled for
    # strongSwan (charon owns SA lifecycle); an enabled unit restarts forever
    # because there is no WireGuard handshake to observe.
    watch_enabled = _unit_enabled("wyrm-vpn-watch.service")
    watch_active = _service_state("wyrm-vpn-watch.service")[0] == "PASS"
    if watch_enabled == "enabled" or watch_active:
        checks.append(
            Check(
                "vpn service",
                "WARN",
                f"wyrm-vpn-watch.service {watch_enabled}, active={watch_active}; "
                "WireGuard-only",
                "sudo systemctl disable --now wyrm-vpn-watch.service",
            )
        )
    else:
        checks.append(
            Check(
                "vpn service",
                "PASS",
                "wyrm-vpn-watch.service disabled/inactive "
                "(strongSwan manages SA lifecycle)",
            )
        )

    if strong.xfrm_if_id:
        name = f"xfrmi{strong.xfrm_if_id}"
        present, up = interface_state(name)
        checks.append(
            Check(
                "vpn interface",
                "PASS" if present and up else "FAIL",
                f"{name} {'up' if present and up else 'missing or down'}; "
                "route-based IPsec capture",
                "sudo wyrm vpn apply",
            )
        )
    else:
        checks.append(
            Check(
                "vpn interface",
                "PASS",
                "policy-based IPsec (no xfrmi configured)",
            )
        )
    checks.extend(_check_vpn_network(config))
    return checks


def _check_vpn_network(config: Config) -> list[Check]:
    """Detect firewall drift after an uplink change and profile pinning."""

    checks: list[Check] = []
    current = lan_cidr()
    state = network_state(config) or {}
    if not current:
        checks.append(
            Check(
                "vpn network",
                "WARN",
                "cannot determine the uplink CIDR",
                "check iproute2 and the default route; wyrmd reconciles automatically",
            )
        )
    elif state.get("lan_cidr") == current:
        checks.append(Check("vpn network", "PASS", f"reconciled for {current}"))
    elif state.get("lan_cidr"):
        checks.append(
            Check(
                "vpn network",
                "FAIL",
                f"firewall reconciled for {state.get('lan_cidr')} but uplink is {current}",
                "wyrmd reconciles automatically; run sudo wyrm vpn apply to do it now",
            )
        )
    else:
        checks.append(
            Check(
                "vpn network",
                "WARN",
                "no reconciliation state yet",
                "restart wyrmd or run sudo wyrm vpn apply",
            )
        )
    if config.vpn.enabled and state.get("firewall") is None:
        checks.append(
            Check(
                "vpn firewall",
                "WARN",
                "no nftables input chain managed; LAN-only UDP 500/4500 "
                "scoping is not enforced",
                "use nftables or verify the host firewall allows only the LAN",
            )
        )
    endpoint = config.vpn.endpoint_name or config.vpn.public_endpoint
    if config.vpn.public_endpoint:
        checks.append(Check("vpn endpoint", "PASS", str(config.vpn.public_endpoint)))
    elif endpoint and endpoint != "auto":
        checks.append(Check("vpn endpoint", "PASS", str(endpoint)))
    else:

        mdns = mdns_status(config)
        backend = mdns.get("backend")
        if backend:
            detail = f"auto mDNS {mdns['name']} via {backend}"
            if mdns["resolves_on_host"]:
                checks.append(
                    Check("vpn endpoint", "PASS", detail + " (host resolves)")
                )
            elif mdns.get("builtin_active"):
                checks.append(
                    Check(
                        "vpn endpoint",
                        "PASS",
                        detail
                        + " advertised; the host has no .local resolver, but "
                        "mDNS clients resolve it directly",
                    )
                )
            else:
                checks.append(
                    Check(
                        "vpn endpoint",
                        "WARN",
                        detail
                        + " advertised; host resolver does not resolve .local",
                        "ensure libnss-mdns is installed for host-side resolution",
                    )
                )
        else:
            checks.append(
                Check(
                    "vpn endpoint",
                    "FAIL",
                    f"auto mDNS {mdns['name']} but no mDNS responder is active",
                    "restart wyrmd (starts the built-in responder) or set an "
                    "explicit vpn.endpoint_name",
                )
            )
    profile = profile_state(config)
    if profile:
        checks.append(
            Check(
                "vpn profile",
                "PASS",
                f"{profile.get('kind')} generated={profile.get('generated_at')} "
                f"endpoint={profile.get('endpoint')}",
            )
        )
    else:
        checks.append(
            Check(
                "vpn profile",
                "WARN",
                "no client profile generated yet",
                "wyrm vpn qr or wyrm vpn enable-ikev2",
            )
        )
    return checks


def _check_vpn(config: Config) -> list[Check]:

    cfg = config.vpn
    present, up = interface_state(cfg.interface)
    if not cfg.enabled:
        problems: list[str] = []
        if present:
            problems.append(f"{cfg.interface} exists")
        for unit in ("wyrm-vpn.service", "wyrm-vpn-watch.service"):
            enabled = _unit_enabled(unit)
            active = _service_state(unit)[0] == "PASS"
            if enabled == "enabled":
                problems.append(f"{unit} enabled")
            if active:
                problems.append(f"{unit} active")
        if problems:
            return [
                Check(
                    "vpn",
                    "FAIL",
                    "vpn.enabled=false but " + ", ".join(problems),
                    "sudo systemctl disable --now wyrm-vpn.service wyrm-vpn-watch.service; "
                    "sudo wyrm vpn down",
                )
            ]
        return [Check("vpn", "PASS", "disabled (vpn.enabled=false)")]

    if cfg.provider == "strongswan":
        return _check_strongswan(config)

    checks: list[Check] = []
    wg = which("wg")
    ip = which("ip")
    missing = [name for name, path in (("wg", wg), ("ip", ip)) if not path]
    checks.append(
        Check(
            "vpn tools",
            "FAIL" if missing else "PASS",
            "missing: " + ", ".join(missing) if missing else "wg, ip present",
            "install wireguard-tools and iproute2, or set vpn.enabled=false",
        )
    )

    key = Path(cfg.private_key_file)
    if not key.exists():
        checks.append(
            Check(
                "vpn server key",
                "WARN",
                "not generated yet",
                "sudo wyrm vpn apply",
            )
        )
    else:
        try:
            mode = stat.S_IMODE(key.stat().st_mode)
        except OSError as exc:
            checks.append(Check("vpn server key", "FAIL", str(exc), "check key permissions"))
        else:
            checks.append(
                Check(
                    "vpn server key",
                    "FAIL" if mode & 0o077 else "PASS",
                    f"{key} mode={mode:04o}",
                    f"sudo chmod 0600 {key}",
                )
            )

    peer_dir = Path(cfg.peer_dir)
    if not peer_dir.exists():
        checks.append(Check("vpn peer keys", "PASS", "no peers yet"))
    else:
        problems: list[str] = []
        try:
            dir_mode = stat.S_IMODE(peer_dir.stat().st_mode)
        except OSError as exc:
            problems.append(str(exc))
        else:
            if dir_mode & 0o077:
                problems.append(f"dir mode={dir_mode:04o}")
        for pattern in ("*.key", "*.json"):
            for path in peer_dir.glob(pattern):
                try:
                    file_mode = stat.S_IMODE(path.stat().st_mode)
                except OSError:
                    continue
                if file_mode & 0o077:
                    problems.append(f"{path.name} mode={file_mode:04o}")
        checks.append(
            Check(
                "vpn peer keys",
                "FAIL" if problems else "PASS",
                "; ".join(problems) if problems else "0600 keys/metadata in 0700 dir",
                f"sudo chmod 0700 {peer_dir} && sudo chmod 0600 {peer_dir}/*.key {peer_dir}/*.json",
            )
        )

    watch_state = Path(config.state_dir) / "vpn-watch.json"
    if not watch_state.exists():
        checks.append(Check("vpn watch state", "PASS", "no watcher state yet"))
    else:
        try:
            watch_mode = stat.S_IMODE(watch_state.stat().st_mode)
        except OSError as exc:
            checks.append(Check("vpn watch state", "FAIL", str(exc), "check permissions"))
        else:
            checks.append(
                Check(
                    "vpn watch state",
                    "FAIL" if watch_mode & 0o077 else "PASS",
                    f"{watch_state} mode={watch_mode:04o}",
                    f"sudo chmod 0600 {watch_state}",
                )
            )

    service = _unit_enabled("wyrm-vpn.service")
    active_status, active_detail = _service_state("wyrm-vpn.service")
    if active_status == "PASS":
        checks.append(
            Check(
                "vpn service",
                "PASS" if service == "enabled" else "WARN",
                "enabled, active" if service == "enabled" else f"active but {service}; enable for boot",
                "sudo systemctl enable wyrm-vpn.service",
            )
        )
    elif service == "enabled":
        checks.append(
            Check(
                "vpn service",
                "WARN",
                f"enabled, {active_detail}",
                "sudo systemctl start wyrm-vpn.service",
            )
        )
    else:
        checks.append(
            Check(
                "vpn service",
                "WARN",
                f"{service}; vpn.enabled=true",
                "sudo systemctl enable --now wyrm-vpn.service",
            )
        )

    watch_unit = _unit_enabled("wyrm-vpn-watch.service")
    watch_status, watch_detail = _service_state("wyrm-vpn-watch.service")
    if watch_status == "PASS":
        checks.append(
            Check(
                "vpn watcher",
                "PASS" if watch_unit == "enabled" else "WARN",
                "enabled, active" if watch_unit == "enabled" else f"active but {watch_unit}; enable for boot",
                "sudo systemctl enable wyrm-vpn-watch.service",
            )
        )
    elif watch_unit == "enabled":
        checks.append(
            Check(
                "vpn watcher",
                "WARN",
                f"enabled, {watch_detail}",
                "sudo systemctl start wyrm-vpn-watch.service",
            )
        )
    else:
        checks.append(
            Check(
                "vpn watcher",
                "WARN",
                f"{watch_unit}; vpn.enabled=true",
                "sudo systemctl enable --now wyrm-vpn-watch.service",
            )
        )

    checks.append(
        Check(
            "vpn interface",
            "PASS" if up else "WARN",
            f"{cfg.interface} {'up' if up else 'not up'}",
            "sudo wyrm vpn apply",
        )
    )
    checks.extend(_check_vpn_network(config))
    return checks


def _check_honeypot(config: Config) -> list[Check]:
    hp = config.honeypot
    state_path = Path(config.state_dir) / "honeypot-state.json"
    if not hp.enabled:
        problems: list[str] = []
        for unit in ("wyrm-honeypot.service",):
            enabled = _unit_enabled(unit)
            active = _service_state(unit)[0] == "PASS"
            if enabled == "enabled":
                problems.append(f"{unit} enabled")
            if active:
                problems.append(f"{unit} active")
        if problems:
            return [
                Check(
                    "honeypot",
                    "FAIL",
                    "honeypot.enabled=false but " + ", ".join(problems),
                    "sudo systemctl disable --now wyrm-honeypot.service",
                )
            ]
        if state_path.exists():
            return [
                Check(
                    "honeypot",
                    "WARN",
                    "honeypot.enabled=false but stale state file exists",
                    f"remove {state_path} only if the service is stopped",
                )
            ]
        return [Check("honeypot", "PASS", "disabled (honeypot.enabled=false)")]

    checks: list[Check] = [
        Check(
            "honeypot listeners",
            "PASS",
            f"{len(hp.listeners)} configured: "
            + ", ".join(
                f"{item.name}={item.bind}:{item.port}/{item.protocol}"
                for item in hp.listeners
            ),
        )
    ]
    enabled = _unit_enabled("wyrm-honeypot.service")
    active_status, active_detail = _service_state("wyrm-honeypot.service")
    if active_status == "PASS" and enabled == "enabled":
        checks.append(Check("honeypot service", "PASS", "enabled, active"))
    elif active_status == "PASS":
        checks.append(
            Check(
                "honeypot service",
                "WARN",
                f"active but {enabled}; enable for boot",
                "sudo systemctl enable wyrm-honeypot.service",
            )
        )
    elif enabled == "enabled":
        checks.append(
            Check(
                "honeypot service",
                "FAIL",
                f"enabled, {active_detail}",
                "sudo systemctl start wyrm-honeypot.service",
            )
        )
    else:
        checks.append(
            Check(
                "honeypot service",
                "FAIL",
                f"{enabled}; honeypot.enabled=true",
                "sudo systemctl enable --now wyrm-honeypot.service",
            )
        )

    if not state_path.exists():
        checks.append(
            Check(
                "honeypot state",
                "FAIL",
                "state file missing",
                "sudo systemctl start wyrm-honeypot.service",
            )
        )
    else:
        try:
            mode = stat.S_IMODE(state_path.stat().st_mode)
            data = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            checks.append(Check("honeypot state", "FAIL", str(exc), "check state permissions"))
        else:
            age = _unit_age(data.get("updated_at"))
            if mode & 0o077:
                checks.append(
                    Check(
                        "honeypot state",
                        "FAIL",
                        f"{state_path} mode={mode:04o}",
                        f"sudo chmod 0600 {state_path}",
                    )
                )
            elif age is None or age > STATE_STALE_SECONDS:
                checks.append(
                    Check(
                        "honeypot state",
                        "FAIL",
                        f"stale state ({age if age is not None else 'unknown'}s)",
                        "check wyrm-honeypot.service logs",
                    )
                )
            else:
                checks.append(
                    Check(
                        "honeypot state",
                        "PASS",
                        f"mode={mode:04o}, updated {age}s ago",
                    )
                )
    return checks


def _unit_age(value) -> int | None:
    if not value:
        return None
    try:
        then = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return max(0, int((datetime.now(timezone.utc) - then).total_seconds()))


def _check_outbox(config: Config) -> Check:
    if not config.outputs.oculi_url:
        return Check("outbox", "PASS", "disabled (no Oculi URL)")
    try:
        outbox = Outbox.from_config(config)
        try:
            stats = outbox.stats()
        finally:
            outbox.close()
    except Exception as exc:
        return Check("outbox", "FAIL", f"cannot open outbox: {exc}", "check /var/lib/wyrm permissions")
    try:
        bad_modes = [
            path.name
            for path in Path(stats["path"]).parent.glob("outbox.db*")
            if stat.S_IMODE(path.stat().st_mode) & 0o007
        ]
    except OSError:
        bad_modes = []
    if bad_modes:
        return Check(
            "outbox",
            "FAIL",
            "world-accessible outbox files: " + ", ".join(bad_modes),
            f"sudo chmod 0660 {Path(stats['path']).parent}/outbox.db*",
        )
    if stats["blocked"]:
        return Check(
            "outbox",
            "FAIL",
            f"{stats['blocked']} blocked event(s): {stats['last_error'] or 'auth/config'}",
            "fix Oculi token/TLS, then: wyrm outbox run --once",
        )
    if stats["dead"]:
        return Check(
            "outbox",
            "WARN",
            f"{stats['dead']} dead event(s) (permanent rejects)",
            "inspect: wyrm outbox status --json",
        )
    if stats["pending"] and (stats["oldest_pending_age_s"] or 0) > 300:
        return Check(
            "outbox",
            "WARN",
            f"{stats['pending']} pending, oldest {stats['oldest_pending_age_s']}s",
            "check Oculi reachability and: wyrm outbox run --once",
        )
    return Check(
        "outbox",
        "PASS",
        f"{stats['pending']} pending, {stats['accepted']} accepted, "
        f"{stats['duplicate']} duplicate",
    )


def _check_alerts(config: Config) -> Check:
    path = Path(config.alert_file)
    if not path.exists():
        return Check(
            "alerts",
            "WARN",
            "no alert file yet (normal on a fresh install)",
            "wyrm test --pcap tests/fixtures/deauth-flood.pcap",
        )
    last = None
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    last = line
    except OSError as exc:
        return Check("alerts", "WARN", str(exc), "")
    if not last:
        return Check("alerts", "WARN", "alert file is empty", "")
    import json

    try:
        ts = json.loads(last).get("timestamp")
        from datetime import datetime, timezone

        then = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        age = (datetime.now(timezone.utc) - then).total_seconds()
        return Check("alerts", "PASS", f"last alert {human_age(age)} ({ts})")
    except Exception:
        return Check("alerts", "WARN", "could not parse last alert", "")


def _check_mirror(config: Config) -> Check:
    """AP mirror-port / SPAN capture health (only when enabled)."""
    from .system import mirror_status

    if not config.mirror.enabled:
        return Check("mirror", "PASS", "disabled (mirror.enabled=false)")
    data = mirror_status(config)
    if not data["present"]:
        return Check(
            "mirror",
            "FAIL",
            f"{data['interface']} not present",
            "plug in the mirror NIC and check the SPAN port",
        )
    if not data["promisc"]:
        return Check(
            "mirror",
            "FAIL",
            f"{data['interface']} is not promiscuous",
            "sudo ip link set dev " + data["interface"] + " promisc on",
        )
    if data["newest_age_s"] is None:
        return Check(
            "mirror",
            "FAIL",
            "no mirror pcaps yet (SPAN port configured? link up?)",
            "check the switch/AP mirror configuration",
        )
    if data["newest_age_s"] > max(config.mirror.rotate_seconds * 2, 120):
        return Check(
            "mirror",
            "FAIL",
            f"newest mirror pcap is {human_age(data['newest_age_s'])} old",
            "check wyrmd mirror child and the mirror link",
        )
    drops = data["drops_kernel_total"] + data["drops_interface_total"]
    detail = (
        f"{data['pcaps']} pcaps, {data['bytes'] / 1024 / 1024:.1f} MiB, "
        f"{human_age(data['newest_age_s'])}, {drops} drops"
    )
    if drops > 0:
        return Check(
            "mirror",
            "WARN",
            detail + " (capture drops — check ring size/SPAN oversubscription)",
            "tune AF_PACKET/buffer sizes or reduce mirrored ports",
        )
    return Check("mirror", "PASS", detail)


def _check_time_sync() -> Check:
    """Oculi enterprise requirement: event-time stamps need NTP/PTP."""
    if not which("timedatectl"):
        return Check(
            "time sync", "WARN", "timedatectl not available; verify NTP manually", ""
        )
    try:
        proc = run(["timedatectl", "show", "-p", "NTPSynchronized"])
        value = (proc.stdout.strip().split("=", 1)[-1] if proc.stdout else "").strip()
    except Exception as exc:
        return Check("time sync", "WARN", str(exc), "")
    if value == "yes":
        return Check("time sync", "PASS", "NTP synchronized")
    if value == "no":
        return Check(
            "time sync",
            "FAIL",
            "NTP not synchronized",
            "enable systemd-timesyncd or chrony",
        )
    return Check("time sync", "WARN", f"unknown ({value or 'empty'})", "")


def _check_vpn_suricata(config: Config) -> Check:
    """VPN-concentrator L7 attachment (WiFi-native full L7, general public)."""
    cfg = config.vpn
    iface = cfg.suricata_interface
    if not iface:
        return Check(
            "vpn L7 suricata",
            "PASS",
            "not configured (vpn.suricata_interface unset)",
        )
    present = Path(f"/sys/class/net/{iface}").exists()
    unit = vpn_suricata_unit(config)
    active = _service_state(unit)[0] == "PASS"
    if cfg.enabled and not present:
        return Check(
            "vpn L7 suricata",
            "FAIL",
            f"{iface} not present; apply the VPN first",
            "sudo wyrm vpn apply",
        )
    if cfg.enabled and not active:
        return Check(
            "vpn L7 suricata",
            "WARN",
            f"{iface} present but {unit} inactive",
            f"enable the tunnel Suricata instance: sudo systemctl enable --now {unit}",
        )
    if not cfg.enabled and present:
        return Check(
            "vpn L7 suricata",
            "WARN",
            f"vpn disabled but {iface} exists",
            "sudo wyrm vpn down",
        )
    if cfg.enabled:
        return Check("vpn L7 suricata", "PASS", f"{iface} up, suricata active ({unit})")
    return Check("vpn L7 suricata", "PASS", "disabled (vpn.enabled=false)")


def _check_vpn_exposure(config: Config) -> Check:
    """The VPN listener must not be reachable from outside the LAN.

    WireGuard uses ``vpn.listen_port``; strongSwan uses UDP 500/4500. A
    wildcard bind is normal only when the firewall covers the port (or the
    operator explicitly configured a public endpoint).
    """
    cfg = config.vpn
    if not cfg.enabled:
        return Check("vpn exposure", "PASS", "disabled (vpn.enabled=false)")
    strongswan = cfg.provider == "strongswan"
    ports = [500, 4500] if strongswan else [cfg.listen_port]
    if not which("ss"):
        return Check(
            "vpn exposure",
            "WARN",
            "ss not available; verify the listener manually",
            "sudo ss -tuln | grep -E ':(500|4500)'"
            if strongswan
            else f"sudo ss -tuln | grep {cfg.listen_port}",
        )
    try:
        proc = run(["ss", "-H", "-uln"])
    except Exception as exc:
        return Check("vpn exposure", "WARN", str(exc), "")

    wildcard: dict[int, list[str]] = {}
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        # `ss -H -uln` omits the netid column in some iproute2 versions and
        # includes it in others; local address is index 3 or 4 accordingly.
        offset = 1 if parts[0] in {"udp", "tcp"} else 0
        if len(parts) < 5 + offset:
            continue
        local = parts[3 + offset]
        for port in ports:
            if local.endswith(f":{port}") and (
                local.startswith("0.0.0.0:") or local.startswith("[::]:")
            ):
                wildcard.setdefault(port, []).append(local)
    if not wildcard:
        return Check("vpn exposure", "PASS", "not bound to wildcard addresses")

    if strongswan and cfg.public_endpoint:
        return Check(
            "vpn exposure",
            "PASS",
            "public endpoint configured; wildcard IKEv2 bind is intentional",
        )

    uncovered: list[int] = []
    covered: list[int] = []
    for port in sorted(wildcard):
        if _firewall_covers_port(port) == "drop":
            covered.append(port)
        else:
            uncovered.append(port)
    binds = ", ".join(sorted({b for values in wildcard.values() for b in values}))
    if not uncovered:
        return Check(
            "vpn exposure",
            "PASS",
            "wildcard bind but explicit firewall rules cover port(s) "
            + ", ".join(str(port) for port in covered),
        )
    if strongswan:
        return Check(
            "vpn exposure",
            "WARN",
            f"IKEv2 wildcard bind ({binds}) without a LAN-only firewall rule "
            f"for port(s) {', '.join(str(port) for port in uncovered)}",
            "wyrm vpn apply installs LAN-scoped udp 500/4500 rules when "
            "vpn.public_endpoint is unset; otherwise restrict them manually",
        )
    return Check(
        "vpn exposure",
        "WARN",
        f"listening on {binds} with no firewall rule covering port "
        f"{cfg.listen_port}",
        "sudo ufw allow from <LAN-subnet> to any port "
        f"{cfg.listen_port} proto udp && sudo ufw deny {cfg.listen_port}/udp",
    )


def _firewall_covers_port(port: int) -> str | None:
    """Inspect nftables/ufw for rules mentioning the VPN port.

    Returns 'drop' when a drop/reject rule exists, 'allow-only' when only
    accept rules exist, None when the firewall cannot be read or has no
    matching rule.
    """
    if which("nft"):
        try:
            proc = run(["nft", "list", "ruleset"])
        except Exception:
            proc = None
        if proc is not None and str(port) in proc.stdout:
            lowered = proc.stdout.lower()
            has_drop = f"dport {port} drop" in lowered or f"dport {port} reject" in lowered
            return "drop" if has_drop else "allow-only"
    if which("ufw"):
        try:
            proc = run(["ufw", "status"])
        except Exception:
            proc = None
        if proc is not None and str(port) in proc.stdout:
            lowered = proc.stdout.lower()
            has_drop = any(
                marker in lowered
                for marker in (f"{port} deny", f"{port} reject", f"{port}/udp deny")
            )
            return "drop" if has_drop else "allow-only"
    return None


def _check_vpn_forwarding(config: Config) -> Check:
    """Tunneled traffic needs ip_forward, else clients connect but can't route."""
    if not config.vpn.enabled:
        return Check("vpn routing", "PASS", "disabled (vpn.enabled=false)")
    try:
        value = Path("/proc/sys/net/ipv4/ip_forward").read_text(encoding="ascii").strip()
    except OSError as exc:
        return Check("vpn routing", "WARN", str(exc), "")
    if value == "1":
        return Check("vpn routing", "PASS", "ip_forward enabled")
    return Check(
        "vpn routing",
        "WARN",
        "ip_forward=0: clients can connect but tunneled traffic will not route",
        "set vpn.nat true and re-apply, or: sudo sysctl -w net.ipv4.ip_forward=1",
    )


def _check_fleet(config: Config) -> list[Check]:
    from .fleet import fleet_status

    if not config.fleet.enabled:
        return [Check("fleet config-agent", "PASS", "disabled")]
    status = fleet_status(config)
    checks: list[Check] = []
    if status.get("cache_present"):
        checks.append(
            Check(
                "fleet cache",
                "PASS",
                f"revision {str(status.get('revision'))[:12]} "
                f"expires {status.get('expires_at')}",
            )
        )
    else:
        checks.append(
            Check(
                "fleet cache",
                "WARN",
                "no signed fleet config cached",
                "sudo wyrm fleet sync",
            )
        )
    if status.get("last_error"):
        checks.append(
            Check(
                "fleet sync",
                "FAIL",
                str(status.get("last_error")),
                "check fleet.manager_url/token/public key and retry: sudo wyrm fleet sync",
            )
        )
    elif status.get("stale"):
        checks.append(
            Check(
                "fleet sync",
                "WARN",
                f"config is {status.get('age_s')}s old; "
                f"stale after {status.get('stale_after_s')}s",
                "check the fleet manager; the last-good config is still cached",
            )
        )
    else:
        checks.append(
            Check(
                "fleet sync",
                "PASS",
                f"last success {status.get('last_success') or 'never'}",
            )
        )
    return checks


def _service_checks(config: Config) -> list[Check]:
    """All systemd checks, or one honest warning when systemd can't exist."""
    if not which("systemctl"):
        return [
            Check(
                "systemd",
                "WARN",
                "systemctl not available; service checks skipped "
                "(container, WSL1, Alpine or Void?)",
            )
        ]
    return _check_services(config) + [_check_health_timer(config)]


def _check_uplink(config: Config) -> list[Check]:
    if not config.uplink.enabled:
        return [Check("uplink", "PASS", "disabled")]
    try:
        from wyrm_uplink.health import collect_uplink_health

        state = collect_uplink_health(config)
    except ImportError:
        state = {"enabled": True, "state": "unavailable"}
    if state.get("state") in {"up", "applied"}:
        detail = f"{state.get('name')} {state.get('kind')} on {state.get('interface')}"
        return [
            Check("uplink", "PASS", detail),
            Check(
                "uplink service",
                "PASS"
                if _unit_enabled("wyrm-uplink.service") == "enabled"
                else "WARN",
                f"wyrm-uplink.service {_unit_enabled('wyrm-uplink.service')}",
                "sudo systemctl enable --now wyrm-uplink.service wyrm-uplink-watch.timer",
            ),
        ]
    return [
        Check(
            "uplink",
            "WARN" if state.get("state") == "unavailable" else "FAIL",
            f"uplink enabled but state={state.get('state')}",
            "sudo wyrm uplink apply; check: sudo journalctl -u wyrm-uplink.service",
        ),
        Check(
            "uplink service",
            "WARN" if _unit_enabled("wyrm-uplink.service") == "enabled" else "FAIL",
            f"wyrm-uplink.service {_unit_enabled('wyrm-uplink.service')}",
            "sudo systemctl enable --now wyrm-uplink.service wyrm-uplink-watch.timer",
        ),
    ]


def run_doctor(config: Config, config_path: str) -> list[Check]:
    checks: list[Check] = [
        _check_config(config, config_path),
        _check_interface(config),
        _check_link(config),
        _check_monitor_support(config),
        _check_monitor(config),
        _check_networkmanager(config),
    ]
    checks.extend(_check_tools())
    checks.extend(_check_dirs(config))
    checks.extend(_service_checks(config))
    checks.append(_check_oculi_ca(config))
    checks.append(_check_oculi_transport(config))
    checks.extend(_check_vpn(config))
    checks.extend(_check_uplink(config))
    checks.append(_check_vpn_suricata(config))
    checks.append(_check_vpn_exposure(config))
    checks.append(_check_vpn_forwarding(config))
    checks.extend(_check_honeypot(config))
    checks.extend(_check_fleet(config))
    checks.append(_check_capture(config))
    checks.append(_check_mirror(config))
    checks.append(_check_time_sync())
    checks.append(_check_alerts(config))
    checks.append(_check_outbox(config))
    checks.append(_check_sinks(config))
    return checks


def format_checks(checks: list[Check]) -> str:
    width = max(len(c.name) for c in checks) if checks else 10
    lines = [f"{'CHECK'.ljust(width)}  STATUS  DETAIL"]
    for c in checks:
        lines.append(f"{c.name.ljust(width)}  {c.status:<6}  {c.detail}")
        if c.fix and c.status != "PASS":
            lines.append(f"{''.ljust(width)}  fix:    {c.fix}")
    return "\n".join(lines)
