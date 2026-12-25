"""Per-device IKEv2 PSK identities and strongSwan secret synchronization.

The control API runs as the unprivileged ``wyrm`` user, so it cannot write
``/etc/swanctl``. It writes a 0600 map of profile identities; a root timer
validates that map, renders a managed secrets file, reloads swanctl, and
terminates SAs whose identity was revoked.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path

from wyrm.config import Config
from wyrm.util import write_private_atomic

STATE_NAME = "ikev2-peers.json"
SECRETS_NAME = "wyrm-profile-secrets.conf"
# Records the hash of the secrets content that strongSwan last reloaded
# successfully. It lets sync() distinguish "file already loaded" from "file
# was written but the reload failed", so a transient swanctl failure cannot
# permanently suppress a revocation.
RELOADED_NAME = SECRETS_NAME + ".reloaded"
SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")
SAFE_SECRET = re.compile(r"^[A-Za-z0-9_-]{20,128}$")
MARKER = "# managed-by: wyrm"


class IkePeerError(ValueError):
    pass


def _state_path(config: Config) -> Path:
    return Path(config.state_dir) / STATE_NAME


def _load_raw(config: Config) -> dict:
    path = _state_path(config)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"version": 1, "peers": {}}
    if not isinstance(data, dict) or not isinstance(data.get("peers"), dict):
        return {"version": 1, "peers": {}}
    return data


def load(config: Config) -> dict[str, dict]:
    peers = _load_raw(config).get("peers", {})
    return {
        str(name): dict(entry)
        for name, entry in peers.items()
        if isinstance(name, str) and isinstance(entry, dict)
    }


def _save(config: Config, peers: dict[str, dict]) -> None:
    payload = (
        json.dumps({"version": 1, "peers": peers}, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    write_private_atomic(_state_path(config), payload)


def upsert(config: Config, name: str, secret: str) -> None:
    if not SAFE_ID.fullmatch(name):
        raise IkePeerError("profile name must be letters, digits, dot, dash or underscore")
    if not SAFE_SECRET.fullmatch(secret):
        raise IkePeerError("profile secret has an invalid shape")
    peers = load(config)
    peers[name] = {"id": name, "secret": secret}
    _save(config, peers)


def remove(config: Config, name: str) -> None:
    peers = load(config)
    if peers.pop(name, None) is not None:
        _save(config, peers)


def _secrets_path(config: Config) -> Path:
    return Path(config.vpn.strongswan.config_dir) / SECRETS_NAME


def _reloaded_path(config: Config) -> Path:
    return _secrets_path(config).with_name(RELOADED_NAME)


def _last_reloaded_hash(config: Config) -> str | None:
    try:
        return _reloaded_path(config).read_text(encoding="utf-8").strip() or None
    except OSError:
        return None


def _mark_reloaded(config: Config, digest: str) -> None:
    write_private_atomic(_reloaded_path(config), (digest + "\n").encode("utf-8"))


def _existing_secrets(path: Path) -> dict[str, str]:
    secrets: dict[str, str] = {}
    current: str | None = None
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return secrets
    for line in lines:
        id_match = re.match(r"\s*id\s*=\s*([A-Za-z0-9_.-]+)\s*$", line)
        if id_match:
            current = id_match.group(1)
            continue
        secret_match = re.match(r'\s*secret\s*=\s*"([A-Za-z0-9_-]+)"\s*$', line)
        if secret_match and current is not None:
            secrets[current] = secret_match.group(1)
            current = None
    return secrets


def render_secrets(peers: dict[str, dict]) -> str:
    lines = [MARKER, "secrets {"]
    for name in sorted(peers):
        entry = peers[name]
        secret = str(entry.get("secret") or "")
        if not SAFE_ID.fullmatch(name) or not SAFE_SECRET.fullmatch(secret):
            continue
        lines.extend(
            [
                f"    ike-{name} {{",
                f"        id = {name}",
                f'        secret = "{secret}"',
                "    }",
            ]
        )
    lines.extend(["}", ""])
    return "\n".join(lines)


def _sa_ids_for_identity(raw: str, identity: str) -> list[int]:
    """Return IKE unique IDs whose remote identity matches ``identity``.

    Parses the human-readable ``swanctl --list-sas`` output. Top-level
    IKE_SA blocks start at column zero (``name: #id, ...``); their
    ``remote '<id>' @ ...`` line carries the authenticated identity. Child
    SAs are indented and have their own IDs, so they are never mistaken for
    the IKE_SA.
    """
    ids: list[int] = []
    current: int | None = None
    for line in raw.splitlines():
        if not line.strip():
            current = None
            continue
        if not line[0].isspace():
            match = re.match(r"\S+:\s*#(\d+)", line)
            current = int(match.group(1)) if match else None
            continue
        if current is None:
            continue
        match = re.match(r"\s*remote\s+'([^']+)'", line)
        if match and match.group(1) == identity:
            if current not in ids:
                ids.append(current)
            current = None
    return ids


def _terminate_identity(swanctl: str, identity: str) -> list[int]:
    proc = subprocess.run(
        [swanctl, "--list-sas"],
        capture_output=True,
        text=True,
        timeout=20,
    )
    if proc.returncode != 0:
        return []
    ids = _sa_ids_for_identity(proc.stdout, identity)
    for unique_id in ids:
        subprocess.run(
            [swanctl, "--terminate", "--ike-id", str(unique_id)],
            capture_output=True,
            text=True,
            timeout=10,
        )
    return ids


def sync(config: Config) -> dict:
    """Write the managed secrets file and reload swanctl (root only)."""
    if os.geteuid() != 0:
        raise IkePeerError("secret synchronization requires root")
    path = _secrets_path(config)
    old_secrets = _existing_secrets(path)
    peers = {
        name: entry
        for name, entry in load(config).items()
        if SAFE_ID.fullmatch(name)
        and SAFE_SECRET.fullmatch(str(entry.get("secret") or ""))
    }
    rendered = render_secrets(peers)
    new_secrets = {name: str(entry["secret"]) for name, entry in peers.items()}
    removed = set(old_secrets) - set(new_secrets)
    changed = {
        name
        for name, secret in new_secrets.items()
        if name in old_secrets and old_secrets[name] != secret
    }
    digest = hashlib.sha256(rendered.encode("utf-8")).hexdigest()
    try:
        current = path.read_text(encoding="utf-8")
    except OSError:
        current = None
    if (
        current == rendered
        and not removed
        and not changed
        and _last_reloaded_hash(config) == digest
    ):
        # The timer runs frequently; reloading strongSwan when the secret set
        # is unchanged creates needless connection churn and can race a
        # client's IKE_AUTH. A no-op sync is a success. The reloaded-hash check
        # is essential: after a failed --load-all the file is already advanced
        # (written below before the reload), so without it a transient failure
        # would permanently skip the reload and leave a revoked identity live.
        return {
            "peers": len(peers),
            "removed": [],
            "secrets_file": str(path),
            "reloaded": False,
        }
    path.parent.mkdir(parents=True, exist_ok=True)
    # A predictable "<name>.tmp" could be pre-created or symlinked by a local
    # principal; write_private_atomic uses a unique O_EXCL temp so the name
    # cannot be raced, then fsync + rename.
    write_private_atomic(path, rendered.encode("utf-8"))

    swanctl = shutil.which("swanctl")
    if not swanctl:
        raise IkePeerError("swanctl is not installed")
    proc = subprocess.run(
        [swanctl, "--load-all"], capture_output=True, text=True, timeout=20
    )
    if proc.returncode != 0:
        raise IkePeerError(
            "swanctl reload failed: " + (proc.stderr or "").strip()[:300]
        )
    _mark_reloaded(config, digest)
    terminated: list[int] = []
    for name in sorted(removed | changed):
        terminated.extend(_terminate_identity(swanctl, name))
    return {
        "peers": len(peers),
        "removed": sorted(removed),
        "terminated": terminated,
        "secrets_file": str(path),
        "reloaded": True,
    }
