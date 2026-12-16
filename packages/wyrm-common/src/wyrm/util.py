from __future__ import annotations

import hashlib
import json
import os
import tempfile
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def which(name: str) -> str | None:
    return shutil.which(name)


def is_root() -> bool:
    if os.name == "nt":  # Windows: administrator token check
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0


def has_cap(bit: int) -> bool:
    """Return True if the current process has the given effective capability."""
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("CapEff:"):
                    value = int(line.split()[1], 16)
                    return bool(value & (1 << bit))
    except (OSError, ValueError, IndexError):
        pass
    return False


def has_cap_net_admin() -> bool:
    return has_cap(12)


def has_cap_net_raw() -> bool:
    return has_cap(13)


def run(
    cmd: list[str],
    *,
    check: bool = False,
    timeout: int = 15,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        check=check,
        timeout=timeout,
        env=env,
    )


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def ts_to_iso(ts: float | int | str) -> str:
    try:
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat().replace("+00:00", "Z")
    except (ValueError, TypeError, OSError):
        return now_iso()


def parse_duration(value: str | int | float) -> float:
    """Parse 30s, 5m, 24h, 7d, 2w to seconds."""
    if isinstance(value, (int, float)):
        return float(value)
    match = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([smhdw])\s*", str(value).lower())
    if not match:
        raise ValueError(f"invalid duration: {value!r} (use e.g. 30s, 5m, 24h, 7d)")
    amount = float(match.group(1))
    unit = match.group(2)
    return amount * {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[unit]


def human_age(seconds: float | None) -> str:
    if seconds is None:
        return "never"
    seconds = max(0, int(seconds))
    if seconds < 60:
        return f"{seconds}s ago"
    if seconds < 3600:
        return f"{seconds // 60}m ago"
    if seconds < 86400:
        return f"{seconds // 3600}h ago"
    return f"{seconds // 86400}d ago"


def parse_link_flags(output: str) -> set[str]:
    """Parse `ip -brief link` flags, e.g. <BROADCAST,...,UP,LOWER_UP>."""
    if "<" in output and ">" in output:
        return set(output.split("<", 1)[1].split(">", 1)[0].split(","))
    return set(output.split())


def mac_norm(mac: str | None) -> str | None:
    if not mac:
        return None
    return str(mac).strip().lower()


def freq_to_channel(freq: int | float | None) -> int | None:
    if not freq:
        return None
    f = int(freq)
    if f == 2484:
        return 14
    if 2412 <= f <= 2472:
        return (f - 2407) // 5
    if 5000 <= f <= 5900:
        return (f - 5000) // 5
    if 5955 <= f <= 7115:
        return (f - 5950) // 5
    return None


def redact_mac(mac: str | None, salt: str = "") -> str | None:
    if not mac:
        return None
    digest = hashlib.sha256((salt + str(mac)).encode("utf-8")).hexdigest()[:12]
    return f"mac-{digest}"


def ensure_dir(path: str | os.PathLike[str], mode: int = 0o750) -> Path:
    p = Path(path)
    p.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(p, mode)
    except PermissionError:
        pass
    return p


def read_jsonl(path: str | os.PathLike[str]) -> list[dict]:
    p = Path(path)
    if not p.exists():
        return []
    rows: list[dict] = []
    with p.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                rows.append(obj)
    return rows


def safe_text(value: object, limit: int = 512) -> str:
    """Printable single-line text for terminal/CSV/UI contexts.

    Wi-Fi SSIDs are arbitrary bytes. Strip C0/C1 controls so a crafted SSID
    cannot inject terminal escapes or spreadsheet control characters.
    """
    text = str(value or "")
    cleaned = "".join(
        ch for ch in text if ord(ch) >= 32 and not 127 <= ord(ch) <= 159
    )
    return cleaned[:limit]


def write_private_atomic(
    path, data: bytes, mode: int = 0o600, uid: int | None = None, gid: int | None = None
) -> None:
    """Write ``data`` to ``path`` via a unique O_EXCL temp + fsync + rename.

    A fixed ``<name>.tmp`` can be pre-created or raced by another process.
    """
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=target.name + ".", suffix=".tmp", dir=target.parent
    )
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        if uid is not None:
            os.fchown(fd, uid, -1 if gid is None else gid)
        os.write(fd, data)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp, target)
    finally:
        if fd >= 0:
            os.close(fd)
        try:
            tmp.unlink()
        except OSError:
            pass
