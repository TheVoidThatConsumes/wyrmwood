"""Opt-in host active response with hard safety rails.

This is the first IPS slice: a policy engine that decides whether an alert may
trigger a block, records every decision, and applies an nftables element only
when explicitly enabled and not in dry-run. There is no over-the-air
containment, no automatic action, and no blocking of allowlisted targets.

The block is effective only where the traffic actually crosses this host
(gateway, bridge or VPN concentrator). It is not a wireless jammer.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from wyrm.config import Config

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

    return bool(re.match(_MAC, value))


def _is_ipv4(value: str) -> bool:
    parts = value.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(part) <= 255 for part in parts)
    except ValueError:
        return False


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
    path = _state_path(config)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(state, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except Exception:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def _canonical(value: dict) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _last_audit_hash(path: Path) -> str:
    try:
        last = ""
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if line.strip():
                    last = line
        return str(json.loads(last).get("hash") or "")
    except (OSError, ValueError):
        return ""


def audit(config: Config, entry: dict) -> None:
    """Append a hash-chained audit row (tamper-evident, append-only)."""
    path = _audit_path(config)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        **entry,
    }
    previous = _last_audit_hash(path)
    digest = hashlib.sha256(
        (previous + _canonical(payload)).encode("utf-8")
    ).hexdigest()
    record = {**payload, "prev": previous, "hash": digest}
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, (_canonical(record) + "\n").encode("utf-8"))
        os.fsync(fd)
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
