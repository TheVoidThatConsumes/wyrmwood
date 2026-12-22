from __future__ import annotations

from dataclasses import asdict, dataclass
try:  # Windows has no fcntl; local JSONL is still append-only.
    import fcntl
except ImportError:  # pragma: no cover - exercised on Windows CI
    fcntl = None
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable, Iterator

from .contracts import SCHEMA_VERSION, SOURCE_ALIASES, SOURCE_IDS, alert_identity, stable_id
from .util import parse_duration

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Alert:
    timestamp: str
    type: str
    severity: str
    src_mac: str | None
    dst_mac: str | None
    bssid: str | None
    ssid: str | None
    channel: int | None
    count: int
    window_seconds: int
    first_seen: str
    last_seen: str
    source: str = SOURCE_IDS
    id: str = ""
    protected: bool | None = None
    evidence: str | None = None
    frame_start: int | None = None
    frame_end: int | None = None
    schema_version: int = SCHEMA_VERSION
    tool: str = "wyrm"
    vendor: str | None = None

    def __post_init__(self) -> None:
        if not self.source:
            self.source = SOURCE_IDS
        if not self.id:
            self.id = stable_id(self.source, "alert", alert_identity(self))

    def to_dict(self) -> dict:
        return asdict(self)


def append_jsonl(rows: Iterable[dict], path: str | os.PathLike[str]) -> int:
    rows = list(rows)
    if not rows:
        return 0
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(p, os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o640)
    try:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_EX)
        elif os.name == "nt":
            try:
                import msvcrt

                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
            except (ImportError, OSError):
                pass
        with os.fdopen(fd, "a", encoding="utf-8", closefd=False) as fh:
            for row in rows:
                fh.write(json.dumps(row, separators=(",", ":"), sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fd)
    finally:
        if fcntl is not None:
            fcntl.flock(fd, fcntl.LOCK_UN)
        elif os.name == "nt":
            try:
                import msvcrt

                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            except Exception:
                pass
        os.close(fd)
    return len(rows)


def append_alerts(alerts: Iterable[Alert], path: str | os.PathLike[str]) -> int:
    return append_jsonl((a.to_dict() for a in alerts), path)


def iter_alerts(path: str | os.PathLike[str]) -> Iterator[dict]:
    p = Path(path)
    try:
        os.stat(p)
    except FileNotFoundError:
        return
    except PermissionError:
        # Path.exists() returns False on some Python versions for an
        # unreadable path; never turn that into an empty, "clean" alert log.
        raise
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
                yield obj


def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def filter_alerts(
    alerts: Iterable[dict],
    *,
    since: str | None = None,
    type_: str | None = None,
    min_severity: str | None = None,
    source: str | None = None,
    limit: int | None = None,
) -> list[dict]:
    cutoff = None
    if since:
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=parse_duration(since))
    min_rank = SEVERITY_ORDER.get(min_severity or "", -1)
    type_upper = type_.upper() if type_ else None
    source_filter = SOURCE_ALIASES.get(source or "", {source}) if source else None

    out: list[dict] = []
    for row in alerts:
        ts = _parse_ts(row.get("timestamp"))
        if cutoff and (ts is None or ts < cutoff):
            continue
        if type_upper and str(row.get("type", "")).upper() != type_upper:
            continue
        if min_rank >= 0 and SEVERITY_ORDER.get(str(row.get("severity", "")).lower(), -1) < min_rank:
            continue
        # Legacy rows written before source existed are treated as wyrm.
        row_source = str(row.get("source") or "wyrm")
        if source_filter is not None and row_source not in source_filter:
            continue
        out.append(row)

    out.sort(key=lambda r: str(r.get("timestamp", "")), reverse=True)
    if limit is not None:
        out = out[:limit]
    return out


def load_alerts(path: str | os.PathLike[str], **kwargs) -> list[dict]:
    return filter_alerts(iter_alerts(path), **kwargs)
