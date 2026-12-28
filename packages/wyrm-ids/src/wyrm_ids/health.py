"""Wyrm heartbeat producer.

The producer is deliberately read-only: it observes service state, pcap
freshness, disk, and outbox backlog, then enqueues one health event. Delivery is
owned by the outbox worker, same as alerts.
"""
from __future__ import annotations

import ipaddress
import json
import re
import shutil
import socket
import time
from datetime import datetime, timezone
from pathlib import Path

from wyrm import __version__
from wyrm.config import Config
from wyrm.contracts import HEALTH_INTERVAL_SECONDS, HEALTH_STALE_AFTER_SECONDS, health_event
from .fleet import fleet_status
from .outbox import Outbox
from .system import capture_interfaces, hop_plan_for, mirror_status, vpn_suricata_unit
from wyrm.util import run, which
from .wyrmd import component_states as daemon_component_states

try:  # wyrm-pot is an optional add-on
    from wyrm_pot.honeypot import STATE_STALE_SECONDS, collect_honeypot_health
except ImportError:  # pragma: no cover - exercised by the package matrix
    STATE_STALE_SECONDS = 0

    def collect_honeypot_health(config: Config):
        return None


try:  # wyrm-vpn is an optional add-on
    from wyrm_vpn.mdns import status as mdns_status
    from wyrm_vpn.vpn import (
        LAN_CLIENT_RANGES,
        VPN_CONNECTED_WITHIN_SECONDS,
        collect_vpn_health,
        lan_cidr,
        lan_interface,
        lan_ip,
        network_state,
        profile_state,
    )
except ImportError:  # pragma: no cover - exercised by the package matrix
    LAN_CLIENT_RANGES = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    VPN_CONNECTED_WITHIN_SECONDS = 60

    def mdns_status(config: Config) -> dict:
        return {}

    def collect_vpn_health(config: Config) -> dict:
        return {
            "enabled": False,
            "provider": None,
            "state": "unavailable",
            "peers": [],
        }

    def lan_cidr():
        return None

    def lan_interface():
        return None

    def lan_ip():
        return None

    def network_state(config: Config):
        return None

    def profile_state(config: Config):
        return None


try:  # wyrm-vpn provides uplink health when installed
    from wyrm_vpn.vpn import collect_uplink_health
except ImportError:  # pragma: no cover - exercised by the package matrix

    def collect_uplink_health(config: Config) -> dict:
        return {
            "enabled": False,
            "state": "unavailable",
            "kind": None,
            "name": None,
            "interface": None,
            "present": False,
            "up": False,
            "handshake_age_s": None,
            "kill_switch": False,
            "dns_policy": "unchanged",
            "dns_servers": [],
        }


def _service_state(unit: str) -> str:
    if not which("systemctl"):
        return "unknown"
    try:
        proc = run(["systemctl", "is-active", unit])
        return proc.stdout.strip() or "unknown"
    except Exception:
        return "unknown"


def _monitor_state(config: Config) -> tuple[bool, int | None]:
    if not which("iw"):
        return False, None
    try:
        proc = run(["iw", "dev", config.interface, "info"])
    except Exception:
        return False, None
    if proc.returncode != 0:
        return False, None
    text = proc.stdout
    monitor = "type monitor" in text
    channel = None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("channel "):
            try:
                channel = int(line.split()[1])
            except (IndexError, ValueError):
                pass
    return monitor, channel


def _spool_state(config: Config) -> dict:
    spool = Path(config.spool_dir)
    pcaps = list(spool.glob("*.pcap")) + list(spool.glob("*.cap")) if spool.exists() else []
    newest = max(pcaps, key=lambda p: p.stat().st_mtime) if pcaps else None
    pcap_age = max(0, int(time.time() - newest.stat().st_mtime)) if newest else None
    backlog = sum(1 for p in pcaps if not p.with_name(p.name + ".done").exists())
    done = list(spool.glob("*.done")) if spool.exists() else []
    latest_done = max(done, key=lambda p: p.stat().st_mtime) if done else None
    processed_age = max(0, int(time.time() - latest_done.stat().st_mtime)) if latest_done else None
    spool_bytes = sum(p.stat().st_size for p in pcaps)
    return {
        "pcap_age_s": pcap_age,
        "backlog_pcaps": backlog,
        "last_processed_age_s": processed_age,
        "spool_bytes": spool_bytes,
    }


def _stat_int(entry: dict, key: str) -> int:
    try:
        return int(entry.get(key, 0) or 0)
    except (TypeError, ValueError):
        return 0


def _network(cidr: str | None):
    try:
        return ipaddress.ip_network(str(cidr or ""), strict=False)
    except ValueError:
        return None


def _firewall_covers_lan(
    net_state: dict | None, current_cidr: str | None
) -> bool | None:
    """Whether the reconciled IKE firewall still covers the current uplink.

    The nft rule accepts every RFC1918 source, so another *private* CIDR
    (DHCP change, second LAN interface) is still covered. Comparing the
    single recorded CIDR would flag those as a mismatch.
    """
    if not net_state:
        return None
    if str(net_state.get("firewall") or "").startswith("open"):
        return True
    current = _network(current_cidr)
    if current is None:
        return None
    recorded = _network(net_state.get("lan_cidr"))
    if recorded is None:
        return False
    ranges = [ipaddress.ip_network(c) for c in LAN_CLIENT_RANGES]

    def private(network) -> bool:
        return any(
            r.version == network.version and network.subnet_of(r) for r in ranges
        )

    if private(current):
        return private(recorded)
    return recorded == current


def _capture_stats(config: Config) -> dict:
    """Aggregate libpcap counters and build the per-radio SLA list."""
    path = Path(config.state_dir) / "capture-stats.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    if not isinstance(data, dict):
        data = {}
    totals = {
        "drops_kernel_total": 0,
        "drops_interface_total": 0,
        "received_total": 0,
        "restarts": 0,
        "last_exit_code": None,
        "last_exit_at": None,
    }
    for entry in data.values():
        if not isinstance(entry, dict):
            continue
        for key in (
            "drops_kernel_total",
            "drops_interface_total",
            "received_total",
            "restarts",
        ):
            totals[key] += _stat_int(entry, key)
        if entry.get("last_exit_at"):
            if totals["last_exit_at"] is None or str(entry["last_exit_at"]) > str(
                totals["last_exit_at"]
            ):
                totals["last_exit_at"] = entry.get("last_exit_at")
                totals["last_exit_code"] = entry.get("last_exit_code")

    radios = []
    for iface in capture_interfaces(config):
        entry = data.get(iface)
        if not isinstance(entry, dict):
            entry = {}
        raw_channel = entry.get("last_channel")
        try:
            last_channel = int(raw_channel) if raw_channel is not None else None
        except (TypeError, ValueError):
            last_channel = None
        radios.append(
            {
                "interface": iface,
                "last_channel": last_channel,
                "hops_total": _stat_int(entry, "hops_total"),
                "drops_kernel_total": _stat_int(entry, "drops_kernel_total"),
                "drops_interface_total": _stat_int(entry, "drops_interface_total"),
                "received_total": _stat_int(entry, "received_total"),
                "restarts": _stat_int(entry, "restarts"),
            }
        )
    totals["radios"] = radios
    return totals


def _capture_loss(stats: dict) -> dict:
    """Derived loss counters for the R0 capture budget.

    tcpdump reports received packets plus kernel/interface drops; the drop
    percentage is computed over everything the kernel saw.
    """
    received = int(stats.get("received_total", 0) or 0)
    kernel = int(stats.get("drops_kernel_total", 0) or 0)
    interface = int(stats.get("drops_interface_total", 0) or 0)
    drops = kernel + interface
    seen = received + drops
    return {
        "drops_total": drops,
        "seen_total": seen,
        "drop_pct": round(drops / seen * 100, 3) if seen else 0.0,
    }


def _capture_coverage(config: Config, current_channel: int | None = None) -> dict:
    """Modelled per-radio channel coverage (R0 measurement).

    This is the configured duty cycle, not a claim of perfect coverage: a
    hopping radio only listens to one channel at a time.  When the capture
    follows the uplink, the caller passes the actual monitored channel so the
    report does not claim the stale configured default.
    """
    radios = []
    for iface in capture_interfaces(config):
        fixed = (
            current_channel
            if iface == config.interface and current_channel is not None
            else config.channel
        )
        channels = list(dict.fromkeys(hop_plan_for(config, iface) or [fixed]))
        dwell = max(1, int(config.capture.hop_seconds))
        radios.append(
            {
                "interface": iface,
                "channels": channels,
                "dwell_seconds": dwell,
                "sweep_seconds": dwell * len(channels),
                "per_channel_duty_pct": round(100 / len(channels), 2)
                if channels
                else 0.0,
            }
        )
    return {"radio_count": len(radios), "radios": radios}


def _done_stats(config: Config) -> dict:
    """Frames processed in the last hour, read from watchdog sidecars."""
    spool = Path(config.spool_dir)
    if not spool.exists():
        return {"frames_processed_1h": 0, "pcap_files_processed_1h": 0}
    cutoff = time.time() - 3600
    frames = files = 0
    for path in spool.glob("*.done"):
        try:
            if path.stat().st_mtime < cutoff:
                continue
            data = json.loads(path.read_text(encoding="utf-8"))
            frames += int(data.get("frames", 0) or 0)
            files += 1
        except (OSError, ValueError):
            continue
    return {"frames_processed_1h": frames, "pcap_files_processed_1h": files}


def _device_stats(config: Config) -> int:
    from .devices import device_store_path

    try:
        path = device_store_path(config)
        if not path.exists():
            return 0
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("devices"), dict):
            return 0
        return len(data["devices"])
    except (OSError, ValueError):
        return 0


def _device_counts(config: Config) -> dict:
    """Aggregate device counts for the health heartbeat.

    Randomized (locally administered) MACs stay local and are exposed only
    as counts here, never as per-MAC SIEM entities.
    """
    from .devices import DeviceStore, device_store_path

    try:
        stats = DeviceStore(device_store_path(config)).stats()
    except (OSError, ValueError):
        return {"tracked": 0, "identified": 0, "randomized": 0}
    return {
        "tracked": stats["devices"],
        "identified": stats["identified"],
        "randomized": stats["randomized"],
    }


def _vpn_suricata_state(config: Config) -> dict:
    """VPN-concentrator L7 attachment: the tunnel interface Suricata watches."""
    iface = config.vpn.suricata_interface
    if not iface:
        return {"configured": False}
    present = Path(f"/sys/class/net/{iface}").exists()
    suricata_active = False
    if which("systemctl"):
        try:
            proc = run(["systemctl", "is-active", vpn_suricata_unit(config)])
            suricata_active = proc.stdout.strip() == "active"
        except Exception:
            pass
    return {
        "configured": True,
        "interface": iface,
        "present": present,
        "suricata_active": suricata_active,
    }


def _uptime_s() -> int | None:
    try:
        with open("/proc/uptime", "r", encoding="utf-8") as fh:
            return int(float(fh.read().split()[0]))
    except (OSError, ValueError):
        return None


def _empty_sink() -> dict:
    return {
        "pending": 0,
        "inflight": 0,
        "accepted": 0,
        "duplicate": 0,
        "dead": 0,
        "blocked": 0,
        "rate_limited": 0,
        "dropped_total": 0,
        "oldest_pending_age_s": None,
        "last_error": None,
    }


DROP_WARN_PCT = 0.5
DROP_CRITICAL_PCT = 2.0
DISK_WARN_PCT = 15.0
DISK_CRITICAL_PCT = 5.0
OUTBOX_OLDEST_WARN_S = 300
DETECTOR_BACKLOG_WARN = 10
STATE_RANK = {"ok": 0, "unknown": 1, "degraded": 2, "critical": 3}
_URL_USERINFO = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)[^/@\s]+@")


def _redact_userinfo(value):
    if not isinstance(value, str):
        return value
    return _URL_USERINFO.sub(r"\1***@", value)


def _fleet_state(fleet: dict) -> str:
    if not fleet.get("enabled"):
        return "disabled"
    if not fleet.get("cache_present"):
        return "unverified"
    expires = fleet.get("expires_at")
    if expires:
        try:
            when = datetime.fromisoformat(str(expires).replace("Z", "+00:00"))
            if when <= datetime.now(timezone.utc):
                return "expired"
        except ValueError:
            pass
    if fleet.get("stale"):
        return "stale"
    if fleet.get("last_error"):
        return "error"
    return "current"


def _vpn_live_state(vpn: dict) -> str:
    if not vpn.get("enabled"):
        return "disabled"
    if vpn.get("provider") == "strongswan":
        # strongSwan health reports "configured"/"disabled", not live SA
        # state. Never turn that into "down" or "up"; Oculi shows unverified.
        return "disabled" if vpn.get("state") == "disabled" else "unverified"
    return str(vpn.get("state") or "unknown")


def _clock_health() -> dict:
    if not which("timedatectl"):
        return {"synced": None, "source": "unavailable"}
    try:
        proc = run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"])
    except Exception:
        return {"synced": None, "source": "unavailable"}
    value = proc.stdout.strip().lower()
    if value in {"yes", "true"}:
        synced: bool | None = True
    elif value in {"no", "false"}:
        synced = False
    else:
        synced = None
    return {"synced": synced, "source": "timedatectl"}


def _derive_subsystems(health: dict) -> tuple[dict, list[str]]:
    subsystems: dict[str, dict] = {
        name: {"state": "ok", "reasons": []}
        for name in (
            "capture", "detector", "sink", "disk", "network", "vpn",
            "uplink", "fleet", "honeypot", "mirror", "vpn_suricata", "clock",
        )
    }
    codes: list[str] = []

    def mark(name: str, state: str, code: str) -> None:
        entry = subsystems.setdefault(name, {"state": "ok", "reasons": []})
        if STATE_RANK[state] > STATE_RANK[entry["state"]]:
            entry["state"] = state
        if code not in entry["reasons"]:
            entry["reasons"].append(code)
        if code not in codes:
            codes.append(code)

    capture = health.get("capture") or {}
    detector = health.get("detector") or {}
    sink = health.get("sink") or {}
    disk = health.get("disk") or {}
    network = health.get("network") or {}
    vpn = health.get("vpn") or {}
    uplink = health.get("uplink") or {}
    fleet = health.get("fleet") or {}
    honeypot = health.get("honeypot")
    mirror = health.get("mirror") or {}
    vpn_suricata = health.get("vpn_suricata") or {}
    clock = health.get("clock") or {}

    if capture.get("state") in {"inactive", "failed"}:
        mark("capture", "critical", "capture.inactive")
    elif capture.get("state") == "activating":
        mark("capture", "degraded", "capture.activating")
    elif capture.get("state") == "unknown":
        mark("capture", "unknown", "capture.unknown")
    if capture.get("monitor") is False:
        mark("capture", "critical", "capture.not_monitor")
    if capture.get("fresh") is False:
        mark("capture", "degraded", "capture.stale")
    if capture.get("drop_state") == "critical":
        mark("capture", "critical", "capture.drop_budget")
    elif capture.get("drop_state") == "degraded":
        mark("capture", "degraded", "capture.drop_warn")
    if capture.get("restarts", 0) and capture.get("last_exit_code") not in (0, None):
        mark("capture", "degraded", "capture.restarts")

    if detector.get("state") in {"inactive", "failed"}:
        mark("detector", "critical", "detector.inactive")
    elif detector.get("state") == "activating":
        mark("detector", "degraded", "detector.activating")
    elif detector.get("state") == "unknown":
        mark("detector", "unknown", "detector.unknown")
    if detector.get("backlog_pcaps", 0) > DETECTOR_BACKLOG_WARN:
        mark("detector", "degraded", "detector.backlog")
    if capture.get("fresh") and detector.get("fresh") is False:
        mark("detector", "degraded", "detector.stalled")

    if sink.get("blocked"):
        mark("sink", "critical", "outbox.blocked")
    if sink.get("dead", 0):
        mark("sink", "critical", "outbox.dead")
    status = sink.get("last_http_status")
    last_error = str(sink.get("last_error") or "")
    if status in (401, 403) or "401" in last_error or "403" in last_error:
        mark("sink", "critical", "outbox.auth")
    if (sink.get("oldest_pending_age_s") or 0) > OUTBOX_OLDEST_WARN_S:
        mark("sink", "degraded", "outbox.oldest")
    if sink.get("dropped_total", 0):
        mark("sink", "degraded", "outbox.dropped")

    if disk.get("free_pct", 100.0) < DISK_CRITICAL_PCT:
        mark("disk", "critical", "disk.critical")
    elif disk.get("free_pct", 100.0) < DISK_WARN_PCT:
        mark("disk", "degraded", "disk.low")

    endpoint_state = network.get("endpoint_state")
    endpoint_relevant = bool(network.get("endpoint_name")) or bool(vpn.get("enabled"))
    if endpoint_relevant and endpoint_state in {"not_advertised", "missing"}:
        mark("network", "degraded", "network.endpoint_not_ready")
    elif endpoint_relevant and endpoint_state == "explicit_unverified":
        mark("network", "degraded", "network.endpoint_unverified")
    if network.get("firewall_matches_lan") is False:
        mark("network", "degraded", "network.firewall_mismatch")
    mdns_state = network.get("mdns") or {}
    explicit_name = bool(network.get("endpoint_name")) and (
        network.get("endpoint_name") != "auto"
    )
    # The built-in responder is enough for mDNS clients; host-side resolution
    # is only required when the operator pinned an explicit name.
    if (
        endpoint_relevant
        and mdns_state.get("resolves_on_host") is False
        and (explicit_name or not mdns_state.get("builtin_active"))
    ):
        mark("network", "unknown", "network.mdns_unresolved")

    if vpn.get("enabled"):
        live = vpn.get("live_state")
        if live in {"down", "disabled", "unknown"}:
            mark("vpn", "critical", "vpn.down")
        elif live == "unverified":
            mark("vpn", "degraded", "vpn.unverified")

    if uplink.get("enabled"):
        ul_state = uplink.get("state")
        if ul_state in {"down", "absent", "not-applied", "disabled", "unknown"}:
            mark("uplink", "degraded", "uplink.down")
        elif ul_state == "degraded":
            mark("uplink", "degraded", "uplink.degraded")

    fleet_state = fleet.get("state")
    if fleet_state in {"stale", "unverified", "error", "expired"}:
        mark("fleet", "degraded", f"fleet.{fleet_state}")

    if honeypot and honeypot.get("enabled"):
        state = honeypot.get("state")
        if state in {"down", "unknown"}:
            mark("honeypot", "critical", "honeypot.down")
        elif state != "listening":
            mark("honeypot", "degraded", "honeypot.stale")
        if honeypot.get("dropped_events", 0) or honeypot.get("throttled", 0):
            mark("honeypot", "degraded", "honeypot.dropped")

    if mirror.get("enabled"):
        if not mirror.get("present"):
            mark("mirror", "critical", "mirror.missing")
        elif not mirror.get("promisc"):
            mark("mirror", "degraded", "mirror.not_promiscuous")
        elif mirror.get("stale"):
            mark("mirror", "degraded", "mirror.stale")

    if vpn_suricata.get("configured") and (
        not vpn_suricata.get("present") or not vpn_suricata.get("suricata_active")
    ):
        mark("vpn_suricata", "degraded", "vpn_suricata.detached")

    if clock.get("synced") is False:
        mark("clock", "degraded", "clock.unsynced")
    elif clock.get("synced") is None:
        mark("clock", "unknown", "clock.unknown")

    return subsystems, codes


def collect_health(config: Config) -> dict:
    """Return {'status', 'severity', 'health'} for one heartbeat."""
    daemon_states = daemon_component_states(config)
    capture_state = daemon_states.get("capture") or _service_state(
        "wyrm-capture.service"
    )
    detector_state = daemon_states.get("detector") or _service_state(
        "wyrm-detector.service"
    )
    monitor, channel = _monitor_state(config)
    spool = _spool_state(config)
    capture_stats = _capture_stats(config)
    done_stats = _done_stats(config)
    mirror_state = mirror_status(config)
    vpn_state = collect_vpn_health(config)
    vpn_state["live_state"] = _vpn_live_state(vpn_state)
    # Health is an event envelope, not the per-peer diagnostic table.
    vpn_state.pop("peers", None)
    for key in ("query_error", "store_error"):
        if key in vpn_state:
            vpn_state[key] = _redact_userinfo(vpn_state[key])
    fleet = fleet_status(config)
    fleet["state"] = _fleet_state(fleet)
    # The manager URL can contain userinfo/credentials; health is an event
    # envelope, not a config dump.
    fleet.pop("manager_url", None)
    if "last_error" in fleet:
        fleet["last_error"] = _redact_userinfo(fleet["last_error"])
    vpn_suricata = _vpn_suricata_state(config)
    uplink_state = collect_uplink_health(config)
    honeypot_state = collect_honeypot_health(config)
    if isinstance(honeypot_state, dict) and "last_error" in honeypot_state:
        honeypot_state["last_error"] = _redact_userinfo(honeypot_state["last_error"])

    if config.outputs.oculi_url:
        outbox = Outbox.from_config(config)
        try:
            sink = outbox.stats()
        finally:
            outbox.close()
    else:
        sink = _empty_sink()

    disk_path = Path(config.spool_dir)
    if not disk_path.exists():
        disk_path = Path(config.state_dir)
    try:
        usage = shutil.disk_usage(disk_path if disk_path.exists() else "/")
        free_bytes = usage.free
        free_pct = round(usage.free / usage.total * 100, 1) if usage.total else 0.0
    except OSError:
        free_bytes, free_pct = 0, 0.0

    rotate = max(1, config.capture.rotate_seconds)
    fresh = spool["pcap_age_s"] is not None and spool["pcap_age_s"] <= rotate * 2

    status = "ok"
    severity = "info"
    reasons: list[str] = []
    if capture_state in {"inactive", "failed"} or detector_state in {"inactive", "failed"}:
        status, severity = "critical", "critical"
        reasons.append("capture/detector inactive")
    elif not monitor:
        status, severity = "critical", "critical"
        reasons.append("interface not in monitor mode")
    elif free_pct < 5:
        status, severity = "critical", "critical"
        reasons.append("disk below 5%")
    elif capture_state == "activating" or detector_state == "activating":
        status, severity = "degraded", "warning"
        reasons.append("daemon component restarting")
    elif not fresh:
        status, severity = "degraded", "warning"
        reasons.append("pcap stale")
    elif spool["backlog_pcaps"] > 10:
        status, severity = "degraded", "warning"
        reasons.append("pcap backlog")
    if vpn_state.get("state") == "down":
        status = "degraded" if status == "ok" else status
        severity = "warning" if severity == "info" else severity
        reasons.append("vpn down")
    if uplink_state.get("enabled"):
        if uplink_state.get("state") in {"down", "absent", "not-applied", "disabled", "unknown"}:
            status = "degraded" if status == "ok" else status
            severity = "warning" if severity == "info" else severity
            reasons.append("uplink down")
        elif uplink_state.get("state") == "degraded":
            status = "degraded" if status == "ok" else status
            severity = "warning" if severity == "info" else severity
            reasons.append("uplink degraded")
    if vpn_suricata.get("configured") and (
        not vpn_suricata.get("present") or not vpn_suricata.get("suricata_active")
    ):
        status = "degraded" if status == "ok" else status
        severity = "warning" if severity == "info" else severity
        reasons.append("vpn suricata not attached")
    if honeypot_state is not None and honeypot_state["state"] != "listening":
        status = "degraded" if status == "ok" else status
        severity = "warning" if severity == "info" else severity
        reasons.append("honeypot down")
    if mirror_state["enabled"]:
        mirror_stale = (
            mirror_state["newest_age_s"] is None
            or mirror_state["newest_age_s"] > max(config.mirror.rotate_seconds * 2, 120)
        )
        if not mirror_state["present"]:
            status, severity = "critical", "critical"
            reasons.append(f"mirror interface {mirror_state['interface']} missing")
        elif not mirror_state["promisc"]:
            status = "degraded" if status == "ok" else status
            severity = "warning" if severity == "info" else severity
            reasons.append("mirror interface not promiscuous")
        elif mirror_stale:
            status = "degraded" if status == "ok" else status
            severity = "warning" if severity == "info" else severity
            reasons.append("mirror capture stale")
    if sink["blocked"]:
        status, severity = "critical", "critical"
        reasons.append("outbox blocked")
    elif sink["dead"] or (sink["oldest_pending_age_s"] or 0) > 300:
        status = "degraded" if status == "ok" else status
        severity = "warning" if severity == "info" else severity
        reasons.append("outbox backlog/dead")

    loss = _capture_loss(capture_stats)
    coverage = _capture_coverage(config, channel)
    current_cidr = lan_cidr()
    net_state = network_state(config) or {}
    mdns = mdns_status(config)
    mdns_name = str(mdns.get("name") or "")
    if mdns_name.endswith(".local"):
        endpoint_ready = bool(mdns.get("backend")) and bool(mdns.get("advertising"))
        endpoint_state = "advertised" if endpoint_ready else "not_advertised"
    elif mdns_name:
        endpoint_ready = None
        endpoint_state = "explicit_unverified"
    else:
        endpoint_ready = False
        endpoint_state = "missing"
    network = {
        "interface": lan_interface(),
        "lan_ip": lan_ip(),
        "lan_cidr": current_cidr,
        "endpoint_name": config.vpn.endpoint_name,
        "endpoint_mode": config.vpn.endpoint_mode,
        "public_endpoint": config.vpn.public_endpoint,
        "firewall": net_state.get("firewall"),
        "reconciled_at": net_state.get("reconciled_at"),
        "firewall_matches_lan": _firewall_covers_lan(net_state, current_cidr),
        "profile": profile_state(config),
        "mdns": mdns,
        "endpoint_ready": endpoint_ready,
        "endpoint_state": endpoint_state,
    }
    health = {
        "capture": {
            "state": capture_state,
            "interface": config.interface,
            "monitor": monitor,
            "channel": channel,
            "last_pcap_age_s": spool["pcap_age_s"],
            "fresh": fresh,
            "drops_kernel_total": capture_stats.get("drops_kernel_total", 0),
            "drops_interface_total": capture_stats.get("drops_interface_total", 0),
            "drops_total": loss["drops_total"],
            "received_total": capture_stats.get("received_total", 0),
            "seen_total": loss["seen_total"],
            "drop_pct": loss["drop_pct"],
            "drop_warn_pct": DROP_WARN_PCT,
            "drop_budget_pct": DROP_CRITICAL_PCT,
            "drop_state": (
                "critical" if loss["drop_pct"] >= DROP_CRITICAL_PCT
                else "degraded" if loss["drop_pct"] >= DROP_WARN_PCT
                else "ok"
            ),
            "coverage": coverage,
            "radios": capture_stats.get("radios", []),
            "restarts": capture_stats.get("restarts", 0),
            "last_exit_code": capture_stats.get("last_exit_code"),
            "last_exit_at": capture_stats.get("last_exit_at"),
        },
        "detector": {
            "state": detector_state,
            "last_processed_age_s": spool["last_processed_age_s"],
            "backlog_pcaps": spool["backlog_pcaps"],
            "frames_processed_1h": done_stats["frames_processed_1h"],
            "pcap_files_processed_1h": done_stats["pcap_files_processed_1h"],
            "fresh": (
                spool["last_processed_age_s"] is not None
                and spool["last_processed_age_s"] <= max(rotate * 2, 120)
            ),
            "silent": (
                fresh
                and (
                    spool["last_processed_age_s"] is None
                    or spool["last_processed_age_s"] > max(rotate * 2, 120)
                )
            ),
            "devices_tracked": _device_stats(config),
            "devices": _device_counts(config),
        },
        "vpn": vpn_state,
        "uplink": uplink_state,
        "network": network,
        "fleet": fleet,
        "vpn_suricata": vpn_suricata,
        "honeypot": honeypot_state,
        "mirror": mirror_state,
        "disk": {
            "free_bytes": free_bytes,
            "free_pct": free_pct,
            "spool_bytes": spool["spool_bytes"],
        },
        "sink": {
            **sink,
            # Oculi-requested backlog fields (W-5): named explicitly so the
            # SIEM can surface them without parsing stats internals.
            "outbox_pending": sink.get("pending", 0),
            "outbox_oldest_age_s": sink.get("oldest_pending_age_s"),
            "dropped_total": sink.get("dropped_total", 0),
        },
        "clock": _clock_health(),
        "thresholds": {
            "drop_warn_pct": DROP_WARN_PCT,
            "drop_budget_pct": DROP_CRITICAL_PCT,
            "outbox_oldest_warn_s": OUTBOX_OLDEST_WARN_S,
            "detector_backlog_warn": DETECTOR_BACKLOG_WARN,
            "disk_warn_pct": DISK_WARN_PCT,
            "disk_critical_pct": DISK_CRITICAL_PCT,
            "vpn_handshake_warn_s": VPN_CONNECTED_WITHIN_SECONDS,
            "honeypot_stale_after_s": STATE_STALE_SECONDS,
            "heartbeat_interval_s": HEALTH_INTERVAL_SECONDS,
            "stale_after_seconds": HEALTH_STALE_AFTER_SECONDS,
            "outbox_replay_max_days": config.retention.outbox_replay_max_days,
        },
        "version": __version__,
        "uptime_s": _uptime_s(),
        "reasons": reasons,
    }
    subsystems, reason_codes = _derive_subsystems(health)
    health["subsystems"] = subsystems
    health["reason_codes"] = reason_codes
    # The top-level status follows the core capture/delivery chain. Domain
    # subsystems (VPN, honeypot, fleet, network, clock) keep their own state
    # so Oculi can show a red lane without marking the whole sensor blind.
    core = {"capture", "detector", "sink", "disk", "mirror"}
    worst = status
    for name, entry in subsystems.items():
        state = entry["state"]
        if name == "clock" or state == "unknown":
            # Clock sync is a domain warning; it must not make the capture
            # verdict unhealthy. Oculi shows the clock subsystem state.
            continue
        if state == "critical" and name not in core:
            state = "degraded"
        if STATE_RANK[state] > STATE_RANK[worst]:
            worst = state
    if worst != status:
        status = "degraded" if worst == "unknown" else worst
        severity = {"ok": "info", "degraded": "warning", "critical": "critical"}[status]
    labels = {
        "capture.inactive": "capture inactive",
        "capture.activating": "capture restarting",
        "capture.unknown": "capture state unknown",
        "capture.not_monitor": "interface not in monitor mode",
        "capture.stale": "pcap stale",
        "capture.drop_budget": "capture drop budget exceeded",
        "capture.drop_warn": "capture drops elevated",
        "capture.restarts": "capture restarts with errors",
        "detector.inactive": "detector inactive",
        "detector.activating": "detector restarting",
        "detector.unknown": "detector state unknown",
        "detector.backlog": "detector backlog",
        "detector.stalled": "detector stalled",
        "outbox.blocked": "outbox blocked",
        "outbox.dead": "outbox dead events",
        "outbox.auth": "Oculi rejected the ingest token (401/403)",
        "outbox.oldest": "outbox backlog age",
        "outbox.dropped": "outbox dropped events",
        "disk.critical": "disk below critical threshold",
        "disk.low": "disk headroom low",
        "network.endpoint_not_ready": "stable LAN name not advertised",
        "network.endpoint_unverified": "explicit LAN name unverified",
        "network.firewall_mismatch": "firewall does not match LAN",
        "network.mdns_unresolved": "host cannot resolve .local",
        "vpn.down": "vpn down",
        "vpn.unverified": "vpn configured but not verified",
        "uplink.down": "uplink down",
        "uplink.degraded": "uplink degraded",
        "fleet.stale": "fleet config stale",
        "fleet.unverified": "fleet config not verified",
        "fleet.error": "fleet config error",
        "fleet.expired": "fleet config expired",
        "honeypot.down": "honeypot down",
        "honeypot.stale": "honeypot stale",
        "honeypot.dropped": "honeypot event drops",
        "mirror.missing": "mirror interface missing",
        "mirror.not_promiscuous": "mirror interface not promiscuous",
        "mirror.stale": "mirror capture stale",
        "vpn_suricata.detached": "VPN L7 inspection detached",
        "clock.unsynced": "clock not synchronized",
        "clock.unknown": "clock state unknown",
    }
    for code in reason_codes:
        label = labels.get(code, code.replace(".", " "))
        if label not in reasons:
            reasons.append(label)
    return {
        "status": status,
        "severity": severity,
        "reason_codes": reason_codes,
        "health": health,
    }


def build_health_event(config: Config, now: datetime | None = None) -> dict:
    current = now or datetime.now(timezone.utc)
    interval = current.replace(second=0, microsecond=0)
    result = collect_health(config)
    host = config.outputs.oculi_host or socket.gethostname()
    return health_event(
        host=host,
        timestamp=current.isoformat().replace("+00:00", "Z"),
        interval_start=interval.isoformat().replace("+00:00", "Z"),
        status=result["status"],
        severity=result["severity"],
        reason_codes=result.get("reason_codes", []),
        health=result["health"],
        heartbeat_interval_s=HEALTH_INTERVAL_SECONDS,
        stale_after_seconds=HEALTH_STALE_AFTER_SECONDS,
        sensor_id=config.outputs.sensor_id,
    )


def _role_view(health: dict, role: str, config: Config) -> tuple[str, str, list[str]]:
    """Derive one capture role's status from the full health snapshot."""
    reasons: list[str] = []
    status, severity = "ok", "info"

    def degrade(extra: str) -> None:
        nonlocal status, severity
        if status == "ok":
            status = "degraded"
        if severity == "info":
            severity = "warning"
        reasons.append(extra)

    def critical(extra: str) -> None:
        nonlocal status, severity
        status, severity = "critical", "critical"
        reasons.append(extra)

    if role == "wifi":
        capture = health.get("capture") or {}
        detector = health.get("detector") or {}
        if capture.get("state") in {"inactive", "failed"} or detector.get("state") in {
            "inactive",
            "failed",
        }:
            critical("capture/detector inactive")
        elif capture.get("monitor") is False:
            critical("interface not in monitor mode")
        elif (health.get("disk") or {}).get("free_pct", 100) < 5:
            critical("disk below 5%")
        elif capture.get("state") == "activating" or detector.get("state") == "activating":
            degrade("daemon component restarting")
        elif not capture.get("fresh", True):
            degrade("pcap stale")
        elif int(detector.get("backlog_pcaps") or 0) > 10:
            degrade("pcap backlog")
        sink = health.get("sink") or {}
        if sink.get("blocked"):
            critical("outbox blocked")
        elif sink.get("dead") or (sink.get("oldest_pending_age_s") or 0) > 300:
            degrade("outbox backlog/dead")
    elif role == "mirror":
        mirror = health.get("mirror") or {}
        if not mirror.get("present"):
            critical(f"mirror interface {mirror.get('interface')} missing")
        elif not mirror.get("promisc"):
            degrade("mirror interface not promiscuous")
        elif mirror.get("newest_age_s") is None or mirror.get("newest_age_s", 0) > max(
            config.mirror.rotate_seconds * 2, 120
        ):
            degrade("mirror capture stale")
    elif role == "vpn":
        vpn = health.get("vpn") or {}
        suricata = health.get("vpn_suricata") or {}
        if vpn.get("state") == "down":
            degrade("vpn down")
        if suricata.get("configured") and (
            not suricata.get("present") or not suricata.get("suricata_active")
        ):
            degrade("vpn suricata not attached")
    return status, severity, reasons


def build_health_events(config: Config, now: datetime | None = None) -> list[dict]:
    """Per-role heartbeat events (Oculi requirement).

    One wyrm-health event per active capture role (wifi, mirror, vpn), each
    with its own sensor_id (`<base>-<role>`, never an IP), capture_role and
    independently derived status — so Oculi can stale a dead mirror role
    while the radio stays healthy. The sink/outbox section rides along in
    every event. At most 3 events per minute per box.
    """
    current = now or datetime.now(timezone.utc)
    interval = current.replace(second=0, microsecond=0)
    result = collect_health(config)
    health = result["health"]
    host = config.outputs.oculi_host or socket.gethostname()
    base = config.outputs.sensor_id or host

    roles = ["wifi"]
    if config.mirror.enabled:
        roles.append("mirror")
    if config.vpn.enabled:
        roles.append("vpn")

    events: list[dict] = []
    for role in roles:
        status, severity, reasons = _role_view(health, role, config)
        events.append(
            health_event(
                host=host,
                timestamp=current.isoformat().replace("+00:00", "Z"),
                interval_start=interval.isoformat().replace("+00:00", "Z"),
                status=status,
                severity=severity,
                health={**health, "reasons": reasons},
                heartbeat_interval_s=HEALTH_INTERVAL_SECONDS,
                stale_after_seconds=HEALTH_STALE_AFTER_SECONDS,
                sensor_id=f"{base}-{role}",
                capture_role=role,
            )
        )
    return events


def emit_health(config: Config) -> dict:
    if not config.outputs.oculi_url:
        return {"status": "disabled", "reason": "no Oculi URL"}
    events = build_health_events(config)
    outbox = Outbox.from_config(config)
    try:
        queued = outbox.enqueue_events(events, config)
    finally:
        outbox.close()
    return {
        "status": "queued",
        "events": len(events),
        "queued": queued,
        "ids": [event["id"] for event in events],
    }
