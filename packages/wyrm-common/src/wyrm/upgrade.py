"""Config schema inspection, migration, and rollback."""
from __future__ import annotations

import json
import os
import shutil
import stat
from datetime import datetime, timezone
from pathlib import Path

from .config import CONFIG_SCHEMA_VERSION, Config


def _read(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise ValueError(f"config must be a JSON object: {path}")
    return data


def inspect_config(path: str | Path) -> dict:
    p = Path(path)
    data = _read(p)
    raw_version = data.get("schema_version", CONFIG_SCHEMA_VERSION)
    result = {
        "path": str(p),
        "schema_version": raw_version,
        "target_schema_version": CONFIG_SCHEMA_VERSION,
    }
    try:
        normalized = Config.from_dict(data).to_dict()
    except ValueError as exc:
        result.update({"compatible": False, "needs_upgrade": True, "error": str(exc)})
    else:
        result.update({"compatible": True, "needs_upgrade": data != normalized})
    return result


def _backup_path(path: Path) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    candidate = path.with_name(f"{path.name}.bak-{stamp}")
    counter = 1
    while candidate.exists():
        candidate = path.with_name(f"{path.name}.bak-{stamp}-{counter}")
        counter += 1
    return candidate


def _prune_backups(path: Path, keep: int = 5) -> None:
    backups = sorted(path.parent.glob(path.name + ".bak-*"))
    for old in backups[:-keep]:
        try:
            old.unlink()
        except OSError:
            pass


def _copy_preserving_owner(source: Path, target: Path) -> None:
    shutil.copy2(source, target)
    st = source.stat()
    if os.geteuid() == 0:
        try:
            os.chown(target, st.st_uid, st.st_gid)
        except OSError:
            pass
    # Backups carry the same SIEM token as the live config; never leave them
    # group/world-readable.
    os.chmod(target, 0o600)


def upgrade_config(path: str | Path, *, check: bool = False) -> dict:
    """Normalize a config to the current schema, preserving mode/owner."""
    p = Path(path)
    raw = _read(p)
    config = Config.from_dict(raw)
    normalized = config.to_dict()
    changed = raw != normalized
    if check or not changed:
        return {
            "path": str(p),
            "changed": changed,
            "schema_version": CONFIG_SCHEMA_VERSION,
            "backup": None,
        }

    backup = _backup_path(p)
    _copy_preserving_owner(p, backup)
    _prune_backups(p)
    config.save(p)
    return {
        "path": str(p),
        "changed": True,
        "schema_version": CONFIG_SCHEMA_VERSION,
        "backup": str(backup),
    }


def rollback_config(path: str | Path, backup: str | Path) -> dict:
    """Restore a previously saved config backup, validating it first."""
    p = Path(path)
    b = Path(backup)
    data = _read(b)
    config = Config.from_dict(data)
    config.validate()
    current_backup = None
    if p.exists():
        current_backup = _backup_path(p)
        _copy_preserving_owner(p, current_backup)
    config.save(p)
    return {
        "path": str(p),
        "restored_from": str(b),
        "safety_backup": str(current_backup) if current_backup else None,
        "schema_version": config.schema_version,
    }
