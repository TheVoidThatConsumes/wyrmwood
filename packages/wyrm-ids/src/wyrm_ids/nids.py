"""Suricata and Zeek log tailing into the Oculi outbox.

Both engines write newline-delimited JSON. Suricata's ``eve.json`` is JSONL
natively; Zeek must be configured with ``LogAscii::use_json=T`` so every log
is JSONL too. The tailer keeps per-file inode/offset/size state, so restarts
resume exactly where the previous pass stopped and in-place truncation or
rotation restarts at byte zero.

Only metadata is copied into events. Payloads, HTTP bodies, headers, and
credentials are never read into an outbox event.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import socket
import stat
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from wyrm.config import Config
from wyrm.contracts import NIDS_FINGERPRINT_FIELDS, nids_event, nsm_event
from .outbox import Outbox

LOG = logging.getLogger("wyrm_ids.nids")

OFFSET_FILENAME = "nids-offsets.json"
ZEEK_NOTICE_LOG = "notice.log"
ZEEK_FLOW_LOGS = ("conn.log", "dns.log", "http.log", "ssl.log")
SURICATA_FLOW_TYPES = {"flow", "dns", "tls", "http"}
ZEEK_FLOW_LOG_TYPES = {
    "conn.log": "flow",
    "dns.log": "dns",
    "http.log": "http",
    "ssl.log": "tls",
}
ZEEK_PRIORITY_SEVERITY = {
    "info": 5,
    "notice": 4,
    "warning": 3,
    "error": 2,
    "critical": 1,
}
ZEEK_SIGNATURE_BASE = 914000


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _as_int(value: Any, *, low: int | None = None, high: int | None = None) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        number = value
    elif isinstance(value, float) and value.is_integer():
        number = int(value)
    elif isinstance(value, str):
        text = value.strip()
        try:
            number = int(text)
        except ValueError:
            return None
    else:
        return None
    if low is not None and number < low:
        return None
    if high is not None and number > high:
        return None
    return number


def _key_part(value: Any) -> str:
    return "" if value is None else str(value)


def _iso_timestamp(value: Any) -> str | None:
    """Convert a Zeek epoch timestamp, or keep an already-ISO timestamp."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        number = float(value)
    elif isinstance(value, str):
        try:
            number = float(value)
        except ValueError:
            return value or None
    else:
        return None
    try:
        return (
            datetime.fromtimestamp(number, tz=timezone.utc)
            .isoformat()
            .replace("+00:00", "Z")
        )
    except (OverflowError, OSError, ValueError):
        return None


def _zeek_severity(payload: dict[str, Any]) -> int:
    for field in ("severity", "priority"):
        raw = payload.get(field)
        number = _as_int(raw, low=1, high=5)
        if number is not None:
            return number
        if isinstance(raw, str):
            mapped = ZEEK_PRIORITY_SEVERITY.get(raw.lower())
            if mapped is not None:
                return mapped
    return 3


def _zeek_signature_id(note: str) -> int:
    digest = hashlib.sha256(note.encode("utf-8")).digest()
    return ZEEK_SIGNATURE_BASE + int.from_bytes(digest[:4], "big") % 100000


def _fingerprint_fields(payload: dict[str, Any]) -> dict[str, str]:
    fields: dict[str, str] = {}
    for key in NIDS_FINGERPRINT_FIELDS:
        value = payload.get(key)
        if isinstance(value, str) and value:
            fields[key] = value
    return fields


# Suricata EVE files written by the packaged plaintext-chokepoint instances
# (packaging/suricata-wg0.yaml and suricata-xfrmi.yaml). The mirror preset
# expects a normal Suricata instance on the SPAN NIC writing the standard EVE
# path; --suricata-eve overrides either preset.
SURICATA_VPN_EVE = {
    "wireguard": "/var/log/suricata/wg0-eve.json",
    "strongswan": "/var/log/suricata/xfrmi-eve.json",
}
SURICATA_MIRROR_EVE = "/var/log/suricata/eve.json"


class NidsSourceError(ValueError):
    """A chokepoint preset cannot be resolved from the current config."""


def resolve_source_preset(
    config: Config,
    source: str,
    explicit_eve_paths: list[str] | None = None,
) -> list[str]:
    """Resolve and apply one plaintext-chokepoint NIDS preset in memory.

    ``vpn`` requires an enabled VPN and records the tunnel Suricata interface
    when unset; ``mirror`` requires an enabled mirror capture with a NIC.
    Returns the final Suricata EVE path list (explicit paths replace the
    preset default). Flow metadata is enabled because that is the point of a
    chokepoint preset.
    """
    if source == "vpn":
        if not config.vpn.enabled:
            raise NidsSourceError(
                "VPN chokepoint is not enabled; run `wyrm vpn enable-l7` "
                "(or `wyrm vpn up --l7`) first"
            )
        provider = config.vpn.provider
        default_path = SURICATA_VPN_EVE.get(provider)
        if default_path is None:
            raise NidsSourceError(f"unsupported VPN provider: {provider}")
        if not config.vpn.suricata_interface:
            if provider == "strongswan":
                if config.vpn.strongswan.xfrm_if_id is None:
                    config.vpn.strongswan.xfrm_if_id = 42
                config.vpn.suricata_interface = (
                    f"xfrmi{config.vpn.strongswan.xfrm_if_id}"
                )
            else:
                config.vpn.suricata_interface = config.vpn.interface
        paths = [default_path]
    elif source == "mirror":
        if not config.mirror.enabled or not config.mirror.interface:
            raise NidsSourceError(
                "mirror chokepoint is not enabled; run "
                "`wyrm mirror enable --interface <iface>` first"
            )
        paths = [SURICATA_MIRROR_EVE]
    else:
        raise NidsSourceError(f"unknown chokepoint source: {source}")

    if explicit_eve_paths:
        final = list(explicit_eve_paths)
    else:
        final = []
        for path in [*config.nids.suricata_eve_paths, *paths]:
            if path and path not in final:
                final.append(path)
    config.nids.include_flows = True
    return final


def _source_entries(config: Config) -> list[tuple[Path, str]]:
    """Enabled log files in tail order, with their engine label."""
    if not config.nids.enabled:
        return []
    entries: list[tuple[Path, str]] = []
    for raw_path in config.nids.suricata_eve_paths:
        if raw_path:
            entries.append((Path(raw_path), "suricata"))
    if config.nids.zeek_log_dir:
        base = Path(config.nids.zeek_log_dir)
        entries.append((base / ZEEK_NOTICE_LOG, "zeek"))
        if config.nids.include_flows:
            entries.extend((base / name, "zeek") for name in ZEEK_FLOW_LOGS)
    unique: list[tuple[Path, str]] = []
    seen: set[str] = set()
    for path, engine in entries:
        key = str(path)
        if key in seen:
            continue
        seen.add(key)
        unique.append((path, engine))
    return unique


def nids_enabled_paths(config: Config) -> list[str]:
    """Return the log paths this config would tail; empty while disabled."""
    return [str(path) for path, _engine in _source_entries(config)]


def _offset_path(config: Config) -> Path:
    if config.nids.offset_file:
        return Path(config.nids.offset_file)
    return Path(config.state_dir) / OFFSET_FILENAME


def _load_offsets(path: Path) -> dict[str, dict[str, int]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    offsets: dict[str, dict[str, int]] = {}
    for key, value in data.items():
        if not isinstance(key, str) or not isinstance(value, dict):
            continue
        inode = value.get("inode")
        offset = value.get("offset")
        size = value.get("size")
        if not (_is_int(inode) and _is_int(offset) and _is_int(size)):
            continue
        entry = {
            "inode": int(inode),
            "offset": max(0, int(offset)),
            "size": max(0, int(size)),
        }
        malformed = value.get("malformed")
        if _is_int(malformed) and malformed >= 0:
            entry["malformed"] = int(malformed)
        offsets[key] = entry
    return offsets


def _save_offsets(path: Path, offsets: dict[str, dict[str, int]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent),
        prefix=".nids-offsets.",
        suffix=".tmp",
    )
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(offsets, fh, indent=2, sort_keys=True)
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


def _suricata_observation(
    payload: dict[str, Any],
    config: Config,
    host: str,
    sensor_id: str | None,
) -> dict[str, Any] | None:
    eve_event_type = payload.get("event_type")
    if not isinstance(eve_event_type, str) or not eve_event_type:
        raise ValueError("Suricata event is missing event_type")

    if eve_event_type == "alert":
        alert = payload.get("alert")
        if not isinstance(alert, dict):
            raise ValueError("Suricata alert event has no alert object")
        timestamp = payload.get("timestamp")
        if not isinstance(timestamp, str) or not timestamp:
            raise ValueError("Suricata alert event has no timestamp")
        signature = alert.get("signature")
        if not isinstance(signature, str) or not signature:
            signature = "Suricata alert"
        signature_id = _as_int(alert.get("signature_id"), low=0)
        if signature_id is None:
            signature_id = 0
        category = alert.get("category")
        if not isinstance(category, str) or not category:
            category = "nids"
        severity = _as_int(alert.get("severity"), low=1, high=5)
        if severity is None:
            severity = 3
        flow_id = payload.get("flow_id")
        community_id = payload.get("community_id")
        stable_key = f"{_key_part(community_id or flow_id)}|{timestamp}"
        tls = payload.get("tls")
        fingerprint = _fingerprint_fields(tls if isinstance(tls, dict) else payload)
        return nids_event(
            host=host,
            timestamp=timestamp,
            event_type="alert",
            engine="suricata",
            sensor_id=sensor_id,
            src_ip=payload.get("src_ip"),
            dst_ip=payload.get("dest_ip"),
            src_port=_as_int(payload.get("src_port"), low=0, high=65535),
            dst_port=_as_int(payload.get("dest_port"), low=0, high=65535),
            proto=payload.get("proto"),
            app_proto=payload.get("app_proto"),
            community_id=community_id,
            flow_id=flow_id,
            eve_event_type=eve_event_type,
            signature=signature,
            signature_id=signature_id,
            category=category,
            severity=severity,
            stable_key=stable_key,
            **fingerprint,
        )

    if eve_event_type in SURICATA_FLOW_TYPES:
        if not config.nids.include_flows:
            return None
        timestamp = payload.get("timestamp")
        if not isinstance(timestamp, str) or not timestamp:
            raise ValueError("Suricata flow event has no timestamp")
        flow = payload.get("flow")
        if not isinstance(flow, dict):
            flow = {}
        flow_id = payload.get("flow_id")
        stable_key = f"{_key_part(flow_id)}|{eve_event_type}|{timestamp}"
        tls = payload.get("tls")
        fingerprint = _fingerprint_fields(tls if isinstance(tls, dict) else payload)
        return nids_event(
            host=host,
            timestamp=timestamp,
            event_type=eve_event_type,
            engine="suricata",
            sensor_id=sensor_id,
            src_ip=payload.get("src_ip"),
            dst_ip=payload.get("dest_ip"),
            src_port=_as_int(payload.get("src_port"), low=0, high=65535),
            dst_port=_as_int(payload.get("dest_port"), low=0, high=65535),
            proto=payload.get("proto"),
            app_proto=payload.get("app_proto"),
            community_id=payload.get("community_id"),
            flow_id=flow_id,
            eve_event_type=eve_event_type,
            bytes_toserver=_as_int(flow.get("bytes_toserver"), low=0),
            bytes_toclient=_as_int(flow.get("bytes_toclient"), low=0),
            stable_key=stable_key,
            **fingerprint,
        )

    # stats, fileinfo, anomaly, and other eve records are valid but not events.
    return None


def _zeek_observation(
    payload: dict[str, Any],
    log_name: str,
    config: Config,
    host: str,
    sensor_id: str | None,
) -> dict[str, Any] | None:
    if log_name == ZEEK_NOTICE_LOG:
        timestamp = _iso_timestamp(payload.get("ts"))
        if timestamp is None:
            raise ValueError("Zeek notice has no usable ts")
        uid = payload.get("uid")
        uid = uid if isinstance(uid, str) and uid else None
        note = payload.get("note")
        if not isinstance(note, str) or not note:
            note = payload.get("msg")
        if not isinstance(note, str) or not note:
            note = "Zeek notice"
        signature_id = _as_int(payload.get("signature_id"), low=0)
        if signature_id is None:
            signature_id = _zeek_signature_id(note)
        identity = payload.get("id")
        ids = identity if isinstance(identity, dict) else {}
        src_ip = ids.get("orig_h") or payload.get("src")
        dst_ip = ids.get("resp_h") or payload.get("dst")
        src_port = _as_int(ids.get("orig_p"), low=0, high=65535)
        dst_port = _as_int(
            ids.get("resp_p") or payload.get("p"), low=0, high=65535
        )
        stable_key = f"{uid or note}|alert|{timestamp}"
        return nsm_event(
            host=host,
            timestamp=timestamp,
            event_type="alert",
            engine="zeek",
            sensor_id=sensor_id,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            proto=payload.get("proto"),
            app_proto=None,
            community_id=payload.get("community_id"),
            flow_id=uid,
            eve_event_type="notice",
            signature=note,
            signature_id=signature_id,
            category="zeek-notice",
            severity=_zeek_severity(payload),
            stable_key=stable_key,
            **_fingerprint_fields(payload),
        )

    event_type = ZEEK_FLOW_LOG_TYPES.get(log_name)
    if event_type is None or not config.nids.include_flows:
        return None
    timestamp = _iso_timestamp(payload.get("ts"))
    if timestamp is None:
        raise ValueError("Zeek observation has no usable ts")
    uid = payload.get("uid")
    uid = uid if isinstance(uid, str) and uid else None
    identity = payload.get("id")
    ids = identity if isinstance(identity, dict) else {}
    app_proto = payload.get("service")
    if not isinstance(app_proto, str) or not app_proto:
        app_proto = {
            "dns": "dns",
            "http": "http",
            "tls": "ssl",
        }.get(event_type)
    stable_key = f"{uid or timestamp}|{event_type}"
    return nsm_event(
        host=host,
        timestamp=timestamp,
        event_type=event_type,
        engine="zeek",
        sensor_id=sensor_id,
        src_ip=ids.get("orig_h") or payload.get("src"),
        dst_ip=ids.get("resp_h") or payload.get("dst"),
        src_port=_as_int(ids.get("orig_p"), low=0, high=65535),
        dst_port=_as_int(ids.get("resp_p"), low=0, high=65535),
        proto=payload.get("proto"),
        app_proto=app_proto,
        community_id=payload.get("community_id"),
        flow_id=uid,
        eve_event_type=Path(log_name).stem,
        bytes_toserver=(
            _as_int(payload.get("orig_bytes"), low=0)
            if event_type == "flow"
            else None
        ),
        bytes_toclient=(
            _as_int(payload.get("resp_bytes"), low=0)
            if event_type == "flow"
            else None
        ),
        stable_key=stable_key,
        **_fingerprint_fields(payload),
    )


def _parse_line(
    engine: str,
    log_name: str,
    text: str,
    config: Config,
    host: str,
    sensor_id: str | None,
) -> dict[str, Any] | None:
    payload = json.loads(text)
    if not isinstance(payload, dict):
        raise ValueError("NIDS log line is not a JSON object")
    if engine == "suricata":
        return _suricata_observation(payload, config, host, sensor_id)
    return _zeek_observation(payload, log_name, config, host, sensor_id)


def _tail_file(
    path: Path,
    engine: str,
    config: Config,
    saved: dict[str, int],
    *,
    limit: int,
    host: str,
    sensor_id: str | None,
) -> tuple[list[dict[str, Any]], dict[str, int] | None, int]:
    """Read at most ``limit`` events from one file; return (events, state, bad)."""
    try:
        st = os.stat(path)
    except OSError:
        return [], None, 0
    if not stat.S_ISREG(st.st_mode):
        return [], None, 0

    saved_inode = saved.get("inode")
    saved_offset = saved.get("offset", 0)
    started_at_zero = not (
        _is_int(saved_inode)
        and saved_inode == st.st_ino
        and _is_int(saved_offset)
        and 0 <= saved_offset <= st.st_size
    )
    offset = 0 if started_at_zero else int(saved_offset)
    previous_malformed = 0 if started_at_zero else int(saved.get("malformed", 0))

    events: list[dict[str, Any]] = []
    malformed = 0
    try:
        fh = path.open("rb")
    except OSError:
        return [], None, 0
    with fh:
        try:
            fh.seek(offset)
        except OSError:
            return [], None, 0
        while len(events) < limit:
            line_start = fh.tell()
            line = fh.readline()
            if not line:
                break
            if not line.endswith(b"\n"):
                # Leave a partially written trailing record for the next pass.
                fh.seek(line_start)
                break
            text = line.decode("utf-8", errors="replace").strip()
            if not text:
                continue
            try:
                event = _parse_line(engine, path.name, text, config, host, sensor_id)
            except (KeyError, OverflowError, TypeError, ValueError):
                malformed += 1
                continue
            if event is not None:
                events.append(event)
        end_offset = fh.tell()
        end_size = os.fstat(fh.fileno()).st_size

    state = {
        "inode": int(st.st_ino),
        "offset": int(end_offset),
        "size": int(end_size),
        "malformed": previous_malformed + malformed,
    }
    return events, state, malformed


def _run_pass(config: Config) -> int:
    entries = _source_entries(config)
    if not entries:
        return 0
    offset_path = _offset_path(config)
    offsets = _load_offsets(offset_path)
    host = config.outputs.oculi_host or socket.gethostname()
    sensor_id = config.outputs.sensor_id
    limit = int(config.nids.max_events_per_pass)
    events: list[dict[str, Any]] = []
    updates: dict[str, dict[str, int]] = {}
    malformed_total = 0

    for path, engine in entries:
        if len(events) >= limit:
            break
        key = str(path)
        saved = offsets.get(key, {})
        file_events, state, malformed = _tail_file(
            path,
            engine,
            config,
            saved,
            limit=limit - len(events),
            host=host,
            sensor_id=sensor_id,
        )
        malformed_total += malformed
        if state is not None and saved != state:
            updates[key] = state
        events.extend(file_events)

    if malformed_total:
        LOG.warning("nids: skipped %d malformed log line(s)", malformed_total)
    queued = 0
    if events:
        outbox = Outbox.from_config(config)
        try:
            queued = outbox.enqueue_events(events, config)
        finally:
            outbox.close()
    if updates:
        # Advance only after enqueue so a failed outbox write replays these
        # lines next pass; stable ids make the replay a duplicate.
        offsets.update(updates)
        _save_offsets(offset_path, offsets)
    return queued


def run_nids(config: Config, *, once: bool = False, interval: float = 2.0) -> int:
    """Tail enabled NIDS logs once or forever; return the number queued.

    A disabled config returns immediately without opening any log or offset
    file. In loop mode the return value is the total queued before SIGINT.
    """
    if not config.nids.enabled:
        return 0
    if once:
        return _run_pass(config)
    total = 0
    try:
        while True:
            try:
                total += _run_pass(config)
            except Exception:  # keep the worker alive across transient I/O
                LOG.exception("nids pass failed; retrying")
            time.sleep(max(0.1, float(interval)))
    except KeyboardInterrupt:
        return total


def nids_status(config: Config) -> dict[str, Any]:
    """Report source counts, log ages, and per-file offset lag."""
    offset_path = _offset_path(config)
    if not config.nids.enabled:
        return {
            "enabled": False,
            "source_counts": {"suricata": 0, "zeek": 0},
            "youngest_log_age_s": None,
            "oldest_log_age_s": None,
            "offsets_lag_bytes": 0,
            "malformed_lines": 0,
            "offset_file": str(offset_path),
            "paths": [],
            "sources": {"suricata": [], "zeek": []},
        }

    entries = _source_entries(config)
    offsets = _load_offsets(offset_path)
    now = time.time()
    sources: dict[str, list[dict[str, Any]]] = {"suricata": [], "zeek": []}
    ages: list[int] = []
    total_lag = 0
    malformed_total = 0

    for path, engine in entries:
        key = str(path)
        saved = offsets.get(key, {})
        record: dict[str, Any] = {
            "path": key,
            "exists": False,
            "inode": saved.get("inode"),
            "offset": saved.get("offset", 0),
            "size": None,
            "lag_bytes": None,
            "age_s": None,
            "malformed": int(saved.get("malformed", 0)),
        }
        try:
            st = os.stat(path)
        except OSError:
            pass
        else:
            same_file = (
                _is_int(saved.get("inode"))
                and saved.get("inode") == st.st_ino
                and _is_int(saved.get("offset"))
                and 0 <= int(saved.get("offset", 0)) <= st.st_size
            )
            offset = int(saved.get("offset", 0)) if same_file else 0
            lag = max(0, st.st_size - offset)
            age = max(0, int(now - st.st_mtime))
            record.update(
                {
                    "exists": True,
                    "inode": int(st.st_ino),
                    "offset": offset,
                    "size": int(st.st_size),
                    "lag_bytes": lag,
                    "age_s": age,
                }
            )
            ages.append(age)
            total_lag += lag
            if not same_file:
                record["malformed"] = 0
        malformed_total += int(record["malformed"])
        sources[engine].append(record)

    return {
        "enabled": True,
        "source_counts": {
            "suricata": len(sources["suricata"]),
            "zeek": len(sources["zeek"]),
        },
        "youngest_log_age_s": min(ages) if ages else None,
        "oldest_log_age_s": max(ages) if ages else None,
        "offsets_lag_bytes": total_lag,
        "malformed_lines": malformed_total,
        "offset_file": str(offset_path),
        "paths": [str(path) for path, _engine in entries],
        "sources": sources,
    }
