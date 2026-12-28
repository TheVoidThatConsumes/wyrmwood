from __future__ import annotations

import json
import logging
import os
import re
import signal
import subprocess
import tempfile
import threading
import time
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

from wyrm.config import Config
from .outbox import Outbox
from wyrm.util import has_cap_net_admin, human_age, now_iso, parse_link_flags, run, which

LOG = logging.getLogger("wyrm_ids.system")


def _iw_info(interface: str) -> str:
    try:
        proc = run(["iw", "dev", interface, "info"])
        return proc.stdout if proc.returncode == 0 else ""
    except Exception:
        return ""


def _link_is_up(interface: str) -> bool:
    try:
        proc = run(["ip", "-brief", "link", "show", "dev", interface])
        return proc.returncode == 0 and "UP" in parse_link_flags(proc.stdout)
    except Exception:
        return False


def _channel_from_iw_info(text: str) -> int | None:
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("channel "):
            try:
                return int(line.split()[1])
            except (IndexError, ValueError):
                return None
    return None


def uplink_interface() -> str | None:
    """Return the interface carrying the physical IPv4 default route, if any.

    Prefer the main routing table so an applied WireGuard/OpenVPN uplink
    (policy-routed through its own table) is not mistaken for the Wi-Fi uplink
    whose channel the monitor should follow.
    """
    try:
        proc = run(["ip", "-4", "route", "show", "table", "main", "default"])
    except Exception:
        proc = None
    if proc is not None and proc.returncode == 0:
        for line in (proc.stdout or "").splitlines():
            parts = line.split()
            if "dev" in parts:
                index = parts.index("dev")
                if index + 1 < len(parts):
                    return parts[index + 1]
    try:
        proc = run(["ip", "-4", "route", "get", "1.1.1.1"])
    except Exception:
        return None
    if proc.returncode != 0:
        return None
    parts = proc.stdout.split()
    if "dev" in parts:
        index = parts.index("dev")
        if index + 1 < len(parts):
            return parts[index + 1]
    return None


def vpn_suricata_unit(config: Config) -> str:
    """Systemd unit supervised for the VPN-concentrator Suricata instance."""
    if config.vpn.provider == "strongswan":
        return "suricata-xfrmi.service"
    return "suricata-wg0.service"


def expected_monitor_channel(config: Config) -> int | None:
    """Channel the monitor should use.

    Follow the active uplink only for 2.4 GHz channels; the current monitor
    adapter (AR9271) cannot tune 5 GHz. Fall back to Config.channel otherwise.
    """
    if config.capture.follow_uplink:
        uplink = uplink_interface()
        if uplink and uplink != config.interface:
            channel = _channel_from_iw_info(_iw_info(uplink))
            if channel is not None and 1 <= channel <= 233:
                return channel
    return config.channel


def ensure_monitor(config: Config) -> int:
    iface = config.interface
    if not Path(f"/sys/class/net/{iface}").exists():
        print(f"wyrm: interface {iface} not found")
        return 1

    info = _iw_info(iface)
    is_monitor = "type monitor" in info
    current_channel = _channel_from_iw_info(info)
    desired_channel = expected_monitor_channel(config)

    if (
        is_monitor
        and _link_is_up(iface)
        and (desired_channel is None or current_channel == desired_channel)
    ):
        print(f"wyrm: {iface} already in monitor mode (channel {current_channel or '?'})")
        return 0

    if os.name == "nt":
        print(
            "wyrm: native monitor mode is not available on Windows; "
            "use `wyrm scan` or a supported Npcap adapter."
        )
        return 1

    if os.geteuid() != 0 and not has_cap_net_admin():
        print(
            "wyrm: CAP_NET_ADMIN (or root) is required to change monitor mode. "
            "Run: sudo wyrm ensure-monitor"
        )
        return 1

    run(["ip", "link", "set", iface, "down"], check=False)
    proc = run(["iw", "dev", iface, "set", "type", "monitor"])
    if proc.returncode != 0:
        print(f"wyrm: failed to set monitor mode: {proc.stderr.strip()}")
        return 1
    run(["ip", "link", "set", iface, "up"], check=False)

    if desired_channel is not None:
        proc = run(["iw", "dev", iface, "set", "channel", str(desired_channel)])
        if proc.returncode != 0:
            print(
                f"wyrm: warning: could not set channel {desired_channel}: "
                f"{proc.stderr.strip()}"
            )

    info = _iw_info(iface)
    if "type monitor" not in info:
        print("wyrm: monitor mode did not stick; check the adapter")
        return 1
    print(f"wyrm: {iface} is now in monitor mode (channel {desired_channel or '?'})")
    return 0


def capture_interfaces(config: Config) -> list[str]:
    ifaces = config.capture.interfaces or [config.interface]
    return list(dict.fromkeys(i for i in ifaces if i))


CAPTURE_MAX_FILE_MB = 128


def capture_cmd(config: Config, interface: str) -> list[str]:
    tcpdump = which("tcpdump") or "tcpdump"
    pattern = str(Path(config.spool_dir) / f"{interface}-live-%Y%m%d-%H%M%S.pcap")
    return [
        tcpdump,
        "-i",
        interface,
        "-y",
        "IEEE802_11_RADIO",
        "-s",
        str(config.capture.snaplen or 0),
        "-B",
        str(config.capture.buffer_kib),
        "-U",
        "-C",
        str(CAPTURE_MAX_FILE_MB),
        "-G",
        str(config.capture.rotate_seconds),
        "-w",
        pattern,
    ]


def _hop_loop(config: Config, interface: str, stop: threading.Event, channels: list[int]) -> None:
    interval = max(1, int(config.capture.hop_seconds))
    while not stop.is_set():
        for channel in channels:
            if stop.is_set():
                break
            proc = run(["iw", "dev", interface, "set", "channel", str(channel)])
            if proc.returncode != 0:
                print(f"wyrm: channel hop {interface} -> {channel} failed: {proc.stderr.strip()}")
            else:
                try:
                    _record_capture_channel(config, interface, channel, hop=True)
                except OSError as exc:
                    print(
                        f"wyrm: could not record hop stats for {interface}: {exc}"
                    )
            stop.wait(interval)


_ETSI_COUNTRIES = {
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE",
    "GR", "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT",
    "RO", "SK", "SI", "ES", "SE", "GB", "CH", "NO", "IS", "LI", "TR",
}


def _regulatory_country() -> str | None:
    if not which("iw"):
        return None
    try:
        proc = run(["iw", "reg", "get"], timeout=5)
    except Exception:
        return None
    match = re.search(r"^country\s+([A-Z0-9]{2}):", proc.stdout, re.MULTILINE)
    return match.group(1) if match else None


def default_hop_channels() -> list[int]:
    """Portable 2.4 GHz plan: 1/6/11 in FCC, 1/5/9/13 in ETSI.

    The FCC 1–11 band cannot use channel 13, so 1/6/11 is the universal
    fallback. An operator can still set capture.hop_channels explicitly.
    """
    country = _regulatory_country()
    if country in _ETSI_COUNTRIES:
        return [1, 5, 9, 13]
    return [1, 6, 11]


def hop_plan_for(config: Config, interface: str) -> list[int]:
    """Channel plan for one adapter.

    An explicit per-interface plan wins. An explicit *empty* plan makes the
    adapter a fixed-channel sentinel (stays on Config.channel); otherwise the
    global hop_channels list applies.
    """
    if interface in config.capture.channel_plans:
        # An explicit empty per-interface plan is the fixed-channel sentinel.
        return [c for c in config.capture.channel_plans[interface] if c]
    configured = [c for c in config.capture.hop_channels if c]
    return configured or default_hop_channels()


_DROP_RE = re.compile(r"(\d+)\s+packets dropped by (kernel|interface)")
_RECV_RE = re.compile(r"(\d+)\s+packets captured")


def capture_hop_plan(config: Config, interface: str) -> list[int]:
    """Effective hop plan for a running capture.

    ``follow_uplink`` replaces the *default* hop list (the installer enables it
    so a fresh sensor tracks the uplink instead of a placeholder channel), but
    an explicit plan is an operator choice and always wins.
    """

    explicit = (
        interface in config.capture.channel_plans
        or bool([c for c in config.capture.hop_channels if c])
    )
    if config.capture.follow_uplink and not explicit:
        return []
    return hop_plan_for(config, interface)


def _parse_tcpdump_stats(text: str) -> dict:
    """Extract libpcap counters from tcpdump's exit statistics block."""
    kernel = interface = received = None
    for match in _DROP_RE.finditer(text):
        value = int(match.group(1))
        if match.group(2) == "kernel":
            kernel = max(kernel, value) if kernel is not None else value
        else:
            interface = max(interface, value) if interface is not None else value
    for match in _RECV_RE.finditer(text):
        value = int(match.group(1))
        received = max(received, value) if received is not None else value
    return {"received": received, "drops_kernel": kernel, "drops_interface": interface}


def _capture_stats_path(config: Config) -> Path:
    return Path(config.state_dir) / "capture-stats.json"


# Capture threads and their per-radio hop threads share one stats file. The
# hop loop updates it in place, so serialize read-modify-write in-process.
_STATS_LOCK = threading.Lock()


def _read_capture_stats(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return loaded if isinstance(loaded, dict) else {}


def _write_capture_stats(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=".capture-stats.", suffix=".tmp"
    )
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def _record_capture_stats(
    config: Config,
    interface: str,
    exit_code: int | None,
    parsed: dict,
    *,
    restarted: bool,
    retune: bool = False,
) -> None:
    """Append one capture run's libpcap counters to capture-stats.json.

    ``restarts`` counts unexpected restarts only. Earlier counters also
    counted deliberate channel retunes (follow-uplink), so the first write
    after this field existed resets them.
    """
    path = _capture_stats_path(config)
    with _STATS_LOCK:
        data = _read_capture_stats(path)
        entry = data.get(interface)
        if not isinstance(entry, dict):
            entry = {}
        if "restart_semantics" not in entry:
            entry["restarts"] = 0
            entry["restart_semantics"] = "unexpected"
        if retune:
            # A deliberate retune is a healthy boundary, not a failure.
            entry["restarts"] = 0
        elif restarted:
            entry["restarts"] = int(entry.get("restarts", 0)) + 1
        entry["last_exit_code"] = exit_code
        entry["last_exit_at"] = now_iso()
        for key in ("received", "drops_kernel", "drops_interface"):
            value = parsed.get(key)
            if value is not None:
                entry[f"last_{key}"] = int(value)
                entry[f"{key}_total"] = int(entry.get(f"{key}_total", 0)) + int(value)
        data[interface] = entry
        _write_capture_stats(path, data)


def _record_capture_channel(
    config: Config, interface: str, channel: int, *, hop: bool = False
) -> None:
    """Record a radio's last tuned channel, counting successful retunes."""
    value = int(channel)
    path = _capture_stats_path(config)
    with _STATS_LOCK:
        data = _read_capture_stats(path)
        entry = data.get(interface)
        if not isinstance(entry, dict):
            entry = {}
        entry["last_channel"] = value
        if hop:
            entry["hops_total"] = int(entry.get("hops_total", 0) or 0) + 1
            entry["last_hop_at"] = now_iso()
        data[interface] = entry
        _write_capture_stats(path, data)


def _tail(path: Path, limit: int = 65536) -> str:
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            fh.seek(max(0, size - limit))
            return fh.read()
    except OSError:
        return ""


def _capture_loop(config: Config, interface: str, stop: threading.Event) -> None:
    while not stop.is_set():
        iface_config = replace(config, interface=interface)
        if ensure_monitor(iface_config) != 0:
            stop.wait(5)
            continue
        current_channel = _channel_from_iw_info(_iw_info(interface))
        if current_channel is not None:
            try:
                _record_capture_channel(config, interface, current_channel)
            except OSError as exc:
                print(f"wyrm: could not record channel for {interface}: {exc}")
        cmd = capture_cmd(config, interface)
        print(f"wyrm: capture on {interface}: {' '.join(cmd)}", flush=True)
        stderr_path = Path(config.state_dir) / f"capture-{interface}.stderr"
        stderr_path.parent.mkdir(parents=True, exist_ok=True)
        with stderr_path.open("wb") as errfh:
            proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=errfh)
            hop = None
            retune = False
            plan = capture_hop_plan(config, interface)
            if plan:
                hop = threading.Thread(
                    target=_hop_loop,
                    args=(config, interface, stop, plan),
                    name=f"wyrm-hop-{interface}",
                    daemon=True,
                )
                hop.start()
            follow_check = time.monotonic()
            while proc.poll() is None and not stop.is_set():
                stop.wait(1)
                if (
                    config.capture.follow_uplink
                    and not plan
                    and time.monotonic() - follow_check >= 30
                ):
                    follow_check = time.monotonic()
                    desired = expected_monitor_channel(iface_config)
                    current = _channel_from_iw_info(_iw_info(interface))
                    if (
                        desired is not None
                        and current is not None
                        and desired != current
                    ):
                        print(
                            f"wyrm: {interface} channel {current} -> {desired}; "
                            "restarting capture",
                            flush=True,
                        )
                        proc.terminate()
                        try:
                            proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait()
                        retune = True
                        break
            if stop.is_set() and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
            if hop:
                hop.join(timeout=2)
        parsed = _parse_tcpdump_stats(_tail(stderr_path))
        _record_capture_stats(
            config,
            interface,
            proc.returncode,
            parsed,
            restarted=not stop.is_set(),
            retune=retune,
        )
        if not stop.is_set():
            stop.wait(5)


def capture_exec(config: Config) -> int:
    if not which("tcpdump"):
        print("wyrm: tcpdump not found; install it first")
        return 1
    interfaces = capture_interfaces(config)
    if not interfaces:
        print("wyrm: no interfaces configured")
        return 1
    Path(config.spool_dir).mkdir(parents=True, exist_ok=True)

    stop = threading.Event()

    def _stop(_signum, _frame):
        stop.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    threads = [
        threading.Thread(
            target=_capture_loop,
            args=(config, iface, stop),
            name=f"wyrm-capture-{iface}",
            daemon=True,
        )
        for iface in interfaces
    ]
    for thread in threads:
        thread.start()
    try:
        while not stop.is_set() and any(t.is_alive() for t in threads):
            time.sleep(1)
    except KeyboardInterrupt:
        stop.set()
    finally:
        stop.set()
        for thread in threads:
            thread.join(timeout=8)
    return 0


def mirror_capture_cmd(config: Config) -> list[str]:
    """tcpdump command for the AP mirror-port / SPAN feed (Ethernet)."""
    tcpdump = which("tcpdump") or "tcpdump"
    pattern = str(
        Path(config.mirror.spool_dir)
        / f"mirror-{config.mirror.interface}-%Y%m%d-%H%M%S.pcap"
    )
    return [
        tcpdump,
        "-i",
        config.mirror.interface,
        "-s",
        str(config.mirror.snaplen or 0),
        "-U",
        "-C",
        str(CAPTURE_MAX_FILE_MB),
        "-G",
        str(config.mirror.rotate_seconds),
        "-w",
        pattern,
    ]


def _mirror_capture_loop(config: Config, stop: threading.Event) -> None:
    while not stop.is_set():
        iface = config.mirror.interface
        if not Path(f"/sys/class/net/{iface}").exists():
            print(f"wyrm: mirror interface {iface} not found")
            stop.wait(5)
            continue
        # Mirrored traffic is only visible with promiscuous mode on.
        run(["ip", "link", "set", "dev", iface, "promisc", "on"], check=False)
        run(["ip", "link", "set", "dev", iface, "up"], check=False)
        cmd = mirror_capture_cmd(config)
        print(f"wyrm: mirror capture on {iface}: {' '.join(cmd)}", flush=True)
        stderr_path = Path(config.state_dir) / f"capture-{iface}.stderr"
        stderr_path.parent.mkdir(parents=True, exist_ok=True)
        with stderr_path.open("wb") as errfh:
            proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=errfh)
            while proc.poll() is None and not stop.is_set():
                stop.wait(1)
            if stop.is_set() and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        pass
        parsed = _parse_tcpdump_stats(_tail(stderr_path))
        _record_capture_stats(
            config, iface, proc.returncode, parsed, restarted=not stop.is_set()
        )
        if not stop.is_set():
            stop.wait(5)


def mirror_capture_exec(config: Config) -> int:
    if not config.mirror.enabled:
        print("wyrm: mirror capture disabled (mirror.enabled=false)")
        return 0
    if not which("tcpdump"):
        print("wyrm: tcpdump not found; install it first")
        return 1
    Path(config.mirror.spool_dir).mkdir(parents=True, exist_ok=True)

    stop = threading.Event()

    def _stop(_signum, _frame):
        stop.set()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        _mirror_capture_loop(config, stop)
    except KeyboardInterrupt:
        stop.set()
    return 0


def mirror_status(config: Config) -> dict:
    """Read-only status of the AP mirror-port / SPAN capture path."""
    mirror = config.mirror
    iface = mirror.interface
    present = bool(iface) and Path(f"/sys/class/net/{iface}").exists()
    promisc = False
    if present:
        try:
            proc = run(["ip", "-d", "link", "show", "dev", iface])
            promisc = "PROMISC" in proc.stdout
        except Exception:
            pass
    spool = Path(mirror.spool_dir)
    pcaps = list(spool.glob("*.pcap")) + list(spool.glob("*.cap")) if spool.exists() else []
    newest = max(pcaps, key=lambda p: p.stat().st_mtime) if pcaps else None
    newest_age = time.time() - newest.stat().st_mtime if newest else None
    stats: dict = {}
    try:
        data = json.loads(
            (Path(config.state_dir) / "capture-stats.json").read_text(encoding="utf-8")
        )
        if isinstance(data, dict) and isinstance(data.get(iface), dict):
            stats = data[iface]
    except (OSError, ValueError):
        stats = {}
    return {
        "enabled": mirror.enabled,
        "interface": iface,
        "present": present,
        "promisc": promisc,
        "pcaps": len(pcaps),
        "bytes": sum(p.stat().st_size for p in pcaps),
        "newest_age_s": int(newest_age) if newest_age is not None else None,
        "drops_kernel_total": int(stats.get("drops_kernel_total", 0) or 0),
        "drops_interface_total": int(stats.get("drops_interface_total", 0) or 0),
        "received_total": int(stats.get("received_total", 0) or 0),
        "restarts": int(stats.get("restarts", 0) or 0),
    }


def _service_state(unit: str) -> str:
    if not which("systemctl"):
        return "n/a"
    try:
        proc = run(["systemctl", "is-active", unit])
        return proc.stdout.strip() or "unknown"
    except Exception:
        return "unknown"


def service_action(action: str) -> int:
    if action not in {"start", "stop", "restart"}:
        print(f"wyrm: unsupported action {action}")
        return 2
    if not which("systemctl"):
        print("wyrm: systemctl not found")
        return 1
    # The supervisor (wyrmd) is the default service model; when it is enabled
    # or active, start/stop/restart act on it instead of the legacy units.
    wyrmd_model = False
    for query in ("is-enabled", "is-active"):
        try:
            proc = run(["systemctl", query, "wyrmd.service"])
            if proc.stdout.strip() in {"enabled", "active"}:
                wyrmd_model = True
                break
        except Exception:
            continue
    if wyrmd_model:
        proc = run(["systemctl", action, "wyrmd.service"], timeout=30)
        if proc.stdout.strip():
            print(proc.stdout.strip())
        if proc.stderr.strip():
            print(proc.stderr.strip())
        return proc.returncode
    units = ["wyrm-capture.service", "wyrm-detector.service"]
    proc = run(["systemctl", action, *units], timeout=30)
    if proc.stdout.strip():
        print(proc.stdout.strip())
    if proc.stderr.strip():
        print(proc.stderr.strip())
    return proc.returncode


def _dir_stats(path: Path) -> dict:
    files = list(path.glob("*.pcap")) + list(path.glob("*.cap")) if path.exists() else []
    total = sum(p.stat().st_size for p in files)
    newest = max(files, key=lambda p: p.stat().st_mtime) if files else None
    return {
        "count": len(files),
        "bytes": total,
        "newest": newest.name if newest else None,
        "newest_age": time.time() - newest.stat().st_mtime if newest else None,
    }


def status(config: Config) -> dict:
    info = _iw_info(config.interface)
    iface_type = None
    channel = None
    for line in info.splitlines():
        line = line.strip()
        if line.startswith("type "):
            iface_type = line.split(maxsplit=1)[1]
        if line.startswith("channel "):
            try:
                channel = int(line.split()[1])
            except (IndexError, ValueError):
                pass

    alerts_path = Path(config.alert_file)
    alert_count = 0
    last_alert = None
    last_obj = None
    if alerts_path.exists():
        with alerts_path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.strip():
                    alert_count += 1
                    last_alert = line.strip()
        if last_alert:
            try:
                last_obj = json.loads(last_alert)
            except json.JSONDecodeError:
                last_obj = {"raw": last_alert[:200]}

    if config.outputs.oculi_url:
        try:
            outbox = Outbox.from_config(config)
            try:
                outbox_stats = outbox.stats()
            finally:
                outbox.close()
        except Exception as exc:
            outbox_stats = {"error": str(exc)}
    else:
        outbox_stats = {"pending": 0, "accepted": 0, "duplicate": 0, "dead": 0, "blocked": 0}

    return {
        "interface": config.interface,
        "interfaces": config.capture.interfaces or [config.interface],
        "hop_channels": config.capture.hop_channels,
        "type": iface_type,
        "channel": channel,
        "capture_service": _service_state("wyrm-capture.service"),
        "detector_service": _service_state("wyrm-detector.service"),
        "outbox": outbox_stats,
        "spool": _dir_stats(Path(config.spool_dir)),
        "alerts": {
            "count": alert_count,
            "path": str(alerts_path),
            "last": last_obj,
        },
    }


def format_status(data: dict) -> str:
    spool = data["spool"]
    hop = f", hop {data['hop_channels']}" if data.get("hop_channels") else ""
    lines = [
        f"interface:        {', '.join(data.get('interfaces') or [data['interface']])} "
        f"({data['type'] or 'unknown'}, channel {data['channel'] or '?'}{hop})",
        f"capture service:  {data['capture_service']}",
        f"detector service: {data['detector_service']}",
        "outbox:           "
        + (
            f"{data['outbox'].get('pending', 0)} pending, "
            f"{data['outbox'].get('accepted', 0)} accepted, "
            f"{data['outbox'].get('duplicate', 0)} duplicate, "
            f"{data['outbox'].get('dead', 0)} dead, "
            f"{data['outbox'].get('blocked', 0)} blocked"
            if "error" not in data["outbox"]
            else f"error: {data['outbox']['error']}"
        ),
        f"spool:            {spool['count']} files, {spool['bytes'] / 1024 / 1024:.1f} MiB"
        + (f", newest {spool['newest']} ({human_age(spool['newest_age'])})" if spool["newest"] else ""),
        f"alerts:           {data['alerts']['count']} ({data['alerts']['path']})",
    ]
    if data["alerts"]["last"]:
        last = data["alerts"]["last"]
        lines.append(
            f"last alert:       {last.get('timestamp')} {last.get('type')} "
            f"{last.get('severity')} src={last.get('src_mac')}"
        )
    return "\n".join(lines)


def retention(config: Config) -> dict:
    now = time.time()
    pcap_cutoff = now - config.retention.pcap_days * 86400
    alert_cutoff = datetime.now(timezone.utc) - timedelta(days=config.retention.alert_days)

    removed_pcaps = 0
    for pattern in ("*.pcap", "*.cap", "*.done", "*.bad"):
        for path in Path(config.spool_dir).glob(pattern):
            try:
                if path.stat().st_mtime < pcap_cutoff:
                    path.unlink()
                    removed_pcaps += 1
            except OSError:
                pass

    removed_mirror = 0
    mirror_spool = Path(config.mirror.spool_dir)
    if mirror_spool.exists():
        mirror_cutoff = now - config.retention.mirror_days * 86400
        mirror_files = []
        for pattern in ("*.pcap", "*.cap"):
            for path in mirror_spool.glob(pattern):
                try:
                    stat = path.stat()
                except OSError as exc:
                    LOG.warning("cannot stat mirror pcap %s: %s", path, exc)
                    continue
                mirror_files.append((stat.st_mtime, stat.st_size, path))
                if stat.st_mtime < mirror_cutoff:
                    try:
                        path.unlink()
                        removed_mirror += 1
                    except OSError as exc:
                        LOG.warning("cannot remove mirror pcap %s: %s", path, exc)
        # Age alone is not enough: full-packet mirror captures can fill the
        # filesystem before mirror_days, taking spool/alerts/outbox with them.
        cap_bytes = max(0, int(config.retention.mirror_max_gb)) * 1024**3
        remaining = [
            item for item in mirror_files if item[2].exists()
        ]
        total = sum(size for _, size, _ in remaining)
        for _, size, path in sorted(remaining, key=lambda item: item[0]):
            if total <= cap_bytes:
                break
            try:
                path.unlink()
                total -= size
                removed_mirror += 1
            except OSError as exc:
                LOG.warning("cannot cap mirror pcap %s: %s", path, exc)

    removed_alerts = 0
    malformed_alerts = 0
    alert_path = Path(config.alert_file)
    if alert_path.exists():
        kept = []
        with alert_path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                    ts = datetime.fromisoformat(str(row.get("timestamp", "")).replace("Z", "+00:00"))
                except Exception as exc:
                    # Do not destroy an unparseable row: it may be the only
                    # copy of an alert. Keep it and surface the count.
                    malformed_alerts += 1
                    LOG.warning("retention kept malformed alert row: %s", exc)
                    kept.append(line)
                    continue
                if ts >= alert_cutoff:
                    kept.append(line)
                else:
                    removed_alerts += 1
        tmp = alert_path.with_name(alert_path.name + ".tmp")
        with tmp.open("w", encoding="utf-8") as fh:
            for line in kept:
                fh.write(line + "\n")
        os.chmod(tmp, 0o640)
        os.replace(tmp, alert_path)

    outbox = Outbox.from_config(config)
    try:
        outbox_result = outbox.prune(
            delivered_days=config.retention.outbox_days,
            dead_days=config.retention.dead_letter_days,
            max_rows=config.retention.outbox_max_rows,
            max_pending=config.retention.outbox_max_pending,
        )
    finally:
        outbox.close()

    try:
        from wyrm_vpn.vpn_watch import prune_watch_state
    except ImportError:  # wyrm-vpn is optional
        watcher_result = {"path": None, "removed": 0, "remaining": 0, "error": "wyrm-vpn not installed"}
    else:
        watcher_result = prune_watch_state(config)

    from .devices import prune_device_store

    devices_result = prune_device_store(
        config,
        max_age_days=config.retention.devices_days,
        max_devices=config.retention.devices_max,
    )
    return {
        "pcaps_removed": removed_pcaps,
        "mirror_pcaps_removed": removed_mirror,
        "alerts_removed": removed_alerts,
        "alerts_malformed": malformed_alerts,
        "outbox": outbox_result,
        "watcher": watcher_result,
        "devices": devices_result,
    }
