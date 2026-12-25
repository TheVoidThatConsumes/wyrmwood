"""Opt-in host active response with hard safety rails.

This is the first IPS slice: a policy engine that decides whether an alert may
trigger a block, records every decision, and applies an nftables element only
when explicitly enabled and not in dry-run. There is no over-the-air
containment, no automatic action, and no blocking of allowlisted targets.

The block is effective only where the traffic actually crosses this host
(gateway, bridge or VPN concentrator). It is not a wireless jammer.
"""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from wyrm.config import Config
from wyrm.util import write_private_atomic

TABLE = "wyrm_response"
_RANK = {"info": 0, "low": 1, "medium": 2, "warning": 2, "high": 3, "critical": 4}
_MAC = r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$"


class ResponseError(ValueError):
    pass


@dataclass
class Decision:
    allowed: bool
    reason: str
    target: str | None = None
    action: str = "none"
    dry_run: bool = True


def _field(alert: Any, key: str) -> Any:
    if isinstance(alert, dict):
        return alert.get(key)
    return getattr(alert, key, None)


def _is_mac(value: str) -> bool:
    import re

    return bool(re.fullmatch(_MAC, value))


# Gateway/management MACs an active response must never block, resolved with a
# short TTL so the guard does not re-run `ip` on every alert.
_gateway_cache: tuple[float, set[str]] = (0.0, set())
_GATEWAY_TTL = 60.0


def _resolve_gateway_macs() -> set[str]:
    macs: set[str] = set()
    try:
        proc = subprocess.run(
            ["ip", "route", "show", "default"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        match = re.search(r"via ([0-9a-fA-F:.]+)", proc.stdout)
        if not match:
            return macs
        gateway = match.group(1)
        neigh = subprocess.run(
            ["ip", "neigh", "show", gateway],
            capture_output=True,
            text=True,
            timeout=5,
        ).stdout
        mac = re.search(r"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", neigh)
        if mac:
            macs.add(mac.group(0).lower())
    except (OSError, subprocess.SubprocessError):
        pass
    return macs


def _management_macs(now: float | None = None) -> set[str]:
    global _gateway_cache
    when = time.time() if now is None else now
    cached_at, cached = _gateway_cache
    if when - cached_at < _GATEWAY_TTL:
        return cached
    macs = _resolve_gateway_macs()
    _gateway_cache = (when, macs)
    return macs


def _state_path(config: Config) -> Path:
    return Path(config.state_dir) / "response-state.json"


def _audit_path(config: Config) -> Path:
    return Path(config.state_dir) / "response-audit.jsonl"


def _load_state(config: Config) -> dict:
    try:
        data = json.loads(_state_path(config).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"version": 1, "actions": {}}
    if not isinstance(data, dict) or not isinstance(data.get("actions"), dict):
        return {"version": 1, "actions": {}}
    return data


def _save_state(config: Config, state: dict) -> None:
    write_private_atomic(
        _state_path(config),
        (json.dumps(state, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )


def _canonical(value: dict) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _last_hash_from(raw: str) -> str:
    last = ""
    for line in raw.splitlines():
        if line.strip():
            last = line
    try:
        return str(json.loads(last).get("hash") or "")
    except ValueError:
        return ""


def audit(config: Config, entry: dict) -> None:
    """Append a hash-chained audit row under an exclusive lock."""
    path = _audit_path(config)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        **entry,
    }
    fd = os.open(
        path,
        os.O_RDWR | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        size = os.fstat(fd).st_size
        os.lseek(fd, 0, os.SEEK_SET)
        previous = _last_hash_from(os.read(fd, size).decode("utf-8", "replace"))
        digest = hashlib.sha256(
            (previous + _canonical(payload)).encode("utf-8")
        ).hexdigest()
        record = {**payload, "prev": previous, "hash": digest}
        os.write(fd, (_canonical(record) + "\n").encode("utf-8"))
        os.fsync(fd)
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def verify_audit_chain(path: str | os.PathLike[str]) -> dict:
    """Verify the audit hash chain; legacy unchained rows are counted."""
    prev = ""
    checked = 0
    legacy = 0
    try:
        handle = open(path, "r", encoding="utf-8", errors="replace")
    except OSError as exc:
        return {"ok": False, "checked": 0, "legacy": 0, "error": str(exc)}
    with handle:
        for lineno, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except ValueError:
                return {
                    "ok": False, "checked": checked, "legacy": legacy,
                    "broken_at": lineno, "error": "invalid JSON",
                }
            stored = row.pop("hash", None)
            row_prev = row.pop("prev", None)
            if stored is None:
                if checked:
                    return {
                        "ok": False, "checked": checked, "legacy": legacy,
                        "broken_at": lineno, "error": "unchained row after chain",
                    }
                legacy += 1
                continue
            digest = hashlib.sha256(
                (prev + _canonical(row)).encode("utf-8")
            ).hexdigest()
            if row_prev != prev or digest != stored:
                return {
                    "ok": False, "checked": checked, "legacy": legacy,
                    "broken_at": lineno, "error": "chain mismatch",
                }
            prev = stored
            checked += 1
    return {"ok": True, "checked": checked, "legacy": legacy, "last_hash": prev}


def decide(
    alert: Any,
    config: Config,
    *,
    now: float | None = None,
    state: dict | None = None,
) -> Decision:
    """Apply allowlist, severity, type and rate-limit policy to one alert."""
    cfg = config.response
    if not cfg.enabled:
        return Decision(False, "active response is disabled")
    severity = str(_field(alert, "severity") or "").lower()
    if _RANK.get(severity, -1) < _RANK.get(cfg.min_severity, 3):
        return Decision(False, f"severity {severity or 'unknown'} below {cfg.min_severity}")
    alert_type = str(_field(alert, "type") or "").upper()
    if alert_type not in {item.upper() for item in cfg.alert_types}:
        return Decision(False, f"alert type {alert_type or 'unknown'} not enabled")
    target = _field(alert, "src_mac") or _field(alert, "bssid")
    if not target:
        return Decision(False, "alert has no blockable MAC")
    target = str(target).lower()
    if not _is_mac(target):
        return Decision(False, "target is not a MAC address")
    if target in _management_macs():
        # An injected deauth flood with a spoofed src_mac must not be able to
        # block the upstream gateway MAC (or any management MAC) and drop the
        # whole LAN's traffic on a gateway/bridge/VPN concentrator.
        return Decision(False, "refusing to block a gateway or management MAC")
    allow = {item.lower() for item in cfg.allowlist}
    if target in allow:
        return Decision(False, f"target {target} is allowlisted")
    when = time.time() if now is None else now
    actions = (state or {}).get("actions", {})
    recent = [ts for ts in actions.get(target, []) if when - float(ts) < 60]
    if len(recent) >= cfg.max_actions_per_minute:
        return Decision(False, f"rate limit reached for {target}")
    return Decision(
        True,
        "policy allows a block",
        target=target,
        action="block",
        dry_run=cfg.dry_run,
    )


def ensure_script() -> str:
    """Idempotent nftables table/chain/set/rules for the blocklist."""
    return "\n".join(
        [
            f"add table inet {TABLE}",
            f"add chain inet {TABLE} input {{ type filter hook input priority -5; policy accept; }}",
            f"add chain inet {TABLE} forward {{ type filter hook forward priority -5; policy accept; }}",
            f"add set inet {TABLE} blocklist_mac {{ type ether_addr; flags timeout; }}",
            f"add rule inet {TABLE} input ether saddr @blocklist_mac drop",
            f"add rule inet {TABLE} forward ether saddr @blocklist_mac drop",
            "",
        ]
    )


def block_script(target: str, seconds: int) -> str:
    if not _is_mac(target):
        raise ResponseError("only MAC targets are supported")
    if not 1 <= int(seconds) <= 7 * 86400:
        raise ResponseError("block duration must be 1..604800 seconds")
    return (
        f"add element inet {TABLE} blocklist_mac "
        f"{{ {target.lower()} timeout {int(seconds)}s }}\n"
    )


def _nft_table_exists() -> bool:
    proc = subprocess.run(
        ["nft", "list", "table", "inet", TABLE],
        capture_output=True,
        text=True,
        timeout=20,
    )
    return proc.returncode == 0


def _nft(script: str) -> None:
    proc = subprocess.run(
        ["nft", "-f", "-"],
        input=script,
        capture_output=True,
        text=True,
        timeout=20,
    )
    if proc.returncode != 0:
        raise ResponseError(
            "nft failed: " + (proc.stderr or proc.stdout or "").strip()[:300]
        )


def respond(
    alert: Any,
    config: Config,
    *,
    state: dict | None = None,
    now: float | None = None,
    apply_override: bool = False,
) -> dict:
    """Decide, audit and (unless dry-run) apply one active response."""
    current = _load_state(config) if state is None else state
    decision = decide(alert, config, now=now, state=current)
    entry = {
        "alert_type": _field(alert, "type"),
        "severity": _field(alert, "severity"),
        "target": decision.target,
        "allowed": decision.allowed,
        "reason": decision.reason,
        "action": decision.action,
        "dry_run": decision.dry_run and not apply_override,
        "result": "skipped",
    }
    if not decision.allowed:
        audit(config, entry)
        return entry
    if decision.dry_run and not apply_override:
        entry["result"] = "dry-run"
        audit(config, entry)
        return entry
    try:
        if not _nft_table_exists():
            _nft(ensure_script())
        _nft(block_script(str(decision.target), config.response.block_seconds))
    except (OSError, subprocess.SubprocessError, ResponseError) as exc:
        entry["result"] = "error"
        entry["error"] = str(exc)[:300]
    else:
        entry["result"] = "applied"
        when = time.time() if now is None else now
        bucket = current.setdefault("actions", {}).setdefault(
            str(decision.target), []
        )
        bucket.append(when)
        current["actions"][str(decision.target)] = [
            ts for ts in bucket if when - float(ts) <= 3600
        ]
        _save_state(config, current)
    audit(config, entry)
    return entry


def unblock_script(target: str) -> str:
    if not _is_mac(target):
        raise ResponseError("only MAC targets are supported")
    return f"delete element inet {TABLE} blocklist_mac {{ {target.lower()} }}\n"


def flush_script() -> str:
    return f"flush set inet {TABLE} blocklist_mac\n"


def unblock(target: str) -> dict:
    """Remove a single active-response block (idempotent)."""
    if not _nft_table_exists():
        return {"status": "absent", "target": target}
    _nft(unblock_script(target))
    return {"status": "unblocked", "target": target}


def flush_blocklist() -> dict:
    """Remove every active-response block (idempotent)."""
    if not _nft_table_exists():
        return {"status": "absent"}
    _nft(flush_script())
    return {"status": "flushed"}
