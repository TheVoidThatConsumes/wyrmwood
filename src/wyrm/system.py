from __future__ import annotations

import json
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .config import Config
from .util import has_cap_net_admin, human_age, run, which


def _iw_info(interface: str) -> str:
    try:
        proc = run(["iw", "dev", interface, "info"])
        return proc.stdout if proc.returncode == 0 else ""
    except Exception:
        return ""


def ensure_monitor(config: Config) -> int:
    iface = config.interface
    if not Path(f"/sys/class/net/{iface}").exists():
        print(f"wyrm: interface {iface} not found")
        return 1

    info = _iw_info(iface)
    is_monitor = "type monitor" in info
    current_channel = None
    for line in info.splitlines():
        line = line.strip()
        if line.startswith("channel "):
            try:
                current_channel = int(line.split()[1])
            except (IndexError, ValueError):
                pass

    if is_monitor and (config.channel is None or current_channel == config.channel):
        print(f"wyrm: {iface} already in monitor mode (channel {current_channel or '?'})")
        return 0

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

    if config.channel is not None:
        proc = run(["iw", "dev", iface, "set", "channel", str(config.channel)])
        if proc.returncode != 0:
            print(
                f"wyrm: warning: could not set channel {config.channel}: "
                f"{proc.stderr.strip()}"
            )

    info = _iw_info(iface)
    if "type monitor" not in info:
        print("wyrm: monitor mode did not stick; check the adapter")
        return 1
    print(f"wyrm: {iface} is now in monitor mode (channel {config.channel or '?'})")
    return 0


def capture_exec(config: Config) -> int:
    rc = ensure_monitor(config)
    if rc != 0:
        return rc
    tcpdump = which("tcpdump")
    if not tcpdump:
        print("wyrm: tcpdump not found; install it first")
        return 1
    spool = Path(config.spool_dir)
    spool.mkdir(parents=True, exist_ok=True)
    pattern = str(spool / "live-%Y%m%d-%H%M%S.pcap")
    cmd = [
        tcpdump,
        "-i",
        config.interface,
        "-y",
        "IEEE802_11_RADIO",
        "-s",
        str(config.capture.snaplen or 0),
        "-U",
        "-G",
        str(config.capture.rotate_seconds),
        "-w",
        pattern,
    ]
    os.execvp(tcpdump, cmd)
    return 0  # unreachable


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
    if alerts_path.exists():
        with alerts_path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.strip():
                    alert_count += 1
                    last_alert = line.strip()

    return {
        "interface": config.interface,
        "type": iface_type,
        "channel": channel,
        "capture_service": _service_state("wyrm-capture.service"),
        "detector_service": _service_state("wyrm-detector.service"),
        "spool": _dir_stats(Path(config.spool_dir)),
        "alerts": {
            "count": alert_count,
            "path": str(alerts_path),
            "last": json.loads(last_alert) if last_alert else None,
        },
    }


def format_status(data: dict) -> str:
    spool = data["spool"]
    lines = [
        f"interface:        {data['interface']} ({data['type'] or 'unknown'}, channel {data['channel'] or '?'})",
        f"capture service:  {data['capture_service']}",
        f"detector service: {data['detector_service']}",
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
    for pattern in ("*.pcap", "*.cap", "*.done"):
        for path in Path(config.spool_dir).glob(pattern):
            try:
                if path.stat().st_mtime < pcap_cutoff:
                    path.unlink()
                    removed_pcaps += 1
            except OSError:
                pass

    removed_alerts = 0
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
                except Exception:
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

    return {"pcaps_removed": removed_pcaps, "alerts_removed": removed_alerts}
