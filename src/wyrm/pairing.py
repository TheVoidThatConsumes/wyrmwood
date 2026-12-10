"""One-action pairing between Wyrmwood's local control API and Ocelli.

The control token is generated locally, written 0600 to Ocelli's token file,
and stored in root:wyrm-owned Wyrmwood config. It is never printed, passed on
a command line, or written to a log.
"""
from __future__ import annotations

import json
import os
import pwd
import secrets
import socket
import stat
from pathlib import Path

from .config import Config


class PairingError(Exception):
    """A user-actionable pairing failure."""


def _config_owner(path: Path) -> tuple[int, int]:
    try:
        info = path.stat()
    except OSError:
        info = None
    if info is not None:
        return info.st_uid, info.st_gid
    sudo_user = os.environ.get("SUDO_USER")
    if os.geteuid() == 0 and sudo_user:
        try:
            entry = pwd.getpwnam(sudo_user)
            return entry.pw_uid, entry.pw_gid
        except KeyError:
            pass
    return os.getuid(), os.getgid()


def _ocelli_process_owner() -> tuple[int, int] | None:
    """Return the running Ocelli process owner, if one can be found."""
    import subprocess

    try:
        proc = subprocess.run(
            ["pgrep", "-f", "[o]celli.cli server"], capture_output=True, text=True
        )
    except OSError:
        return None
    for raw in proc.stdout.splitlines():
        try:
            pid = int(raw.strip())
        except ValueError:
            continue
        try:
            status = Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
        except OSError:
            continue
        uid = gid = None
        for line in status.splitlines():
            if line.startswith("Uid:"):
                uid = int(line.split()[1])
            elif line.startswith("Gid:"):
                gid = int(line.split()[1])
        if uid is not None and gid is not None:
            return uid, gid
    return None


def _owner(path: Path) -> tuple[int, int]:
    """Prefer the Ocelli runtime user; fall back to the config owner."""
    return _ocelli_process_owner() or _config_owner(path)


def _atomic_write(path: Path, data: bytes, mode: int, uid: int, gid: int) -> None:
    if path.is_symlink():
        raise PairingError(f"refusing to write through a symlink: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        if os.geteuid() == 0:
            try:
                os.chown(tmp, uid, gid)
            except PermissionError:
                pass
        os.replace(tmp, path)
    except Exception:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def discover_ocelli_config(explicit: str | None = None) -> Path:
    if explicit:
        path = Path(explicit).expanduser()
        if path.is_file():
            return path
        raise PairingError(f"Ocelli config not found: {path}")
    env = os.environ.get("WYRM_OCELLI_CONFIG")
    if env:
        path = Path(env).expanduser()
        if path.is_file():
            return path
        raise PairingError(f"Ocelli config not found: {path}")
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user:
        try:
            home = Path(pwd.getpwnam(sudo_user).pw_dir)
        except KeyError:
            home = Path("/home") / sudo_user
        path = home / ".config/ocelli/server.json"
        if path.is_file():
            return path
    system = Path("/etc/ocelli/server.json")
    if system.is_file():
        return system
    # Generic fallback: any account with a user Ocelli config. Do not assume
    # /home or a particular username. Ambiguity is an error, not a guess.
    homes: list[Path] = []
    for entry in pwd.getpwall():
        if entry.pw_dir and entry.pw_dir.startswith("/"):
            path = Path(entry.pw_dir) / ".config/ocelli/server.json"
            if path.is_file():
                homes.append(path)
    if len(homes) == 1:
        return homes[0]
    if len(homes) > 1:
        raise PairingError(
            "multiple Ocelli configs found; pass --ocelli-config"
        )
    raise PairingError(
        "Ocelli server.json not found; start Ocelli once or pass --ocelli-config"
    )


def _free_loopback_port(preferred: int = 6666) -> int:
    for port in (preferred, 0):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            try:
                sock.bind(("127.0.0.1", port))
            except OSError:
                continue
            return int(sock.getsockname()[1])
    raise PairingError("no loopback port available")


def _default_token_file(ocelli_config: Path, explicit: str | None) -> Path:
    if explicit:
        return Path(explicit).expanduser()
    try:
        data = json.loads(ocelli_config.read_text(encoding="utf-8"))
        configured = (
            data.get("wyrm", {}).get("token_file") if isinstance(data, dict) else None
        )
        if isinstance(configured, str) and configured.strip():
            path = Path(configured).expanduser()
            return path if path.is_absolute() else ocelli_config.parent / path
    except (OSError, ValueError):
        pass
    return ocelli_config.parent / "wyrm-control.token"


def pair_ocelli(
    config: Config,
    config_path: str | os.PathLike[str],
    *,
    ocelli_config: str | None = None,
    ocelli_token_file: str | None = None,
) -> dict:
    """Generate a token, enable control, and write both sides atomically."""
    ocelli_path = discover_ocelli_config(ocelli_config)
    try:
        ocelli_data = json.loads(ocelli_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise PairingError(f"cannot read Ocelli config: {exc}") from exc
    if not isinstance(ocelli_data, dict):
        raise PairingError("Ocelli config must be a JSON object")

    token_file = _default_token_file(ocelli_path, ocelli_token_file)
    token = secrets.token_urlsafe(48)
    uid, gid = _owner(ocelli_path)
    _atomic_write(
        token_file,
        (token + "\n").encode("utf-8"),
        0o600,
        uid,
        gid,
    )

    wyrm = ocelli_data.get("wyrm")
    if not isinstance(wyrm, dict):
        wyrm = {}
    # Do not impose a prototype port. Pick a free loopback port now and
    # persist it in both configs; the port is stable across restarts.
    port = _free_loopback_port()
    wyrm["base_url"] = f"http://127.0.0.1:{port}/api/v1"
    wyrm["enabled"] = True
    wyrm["token_file"] = str(token_file)
    wyrm.setdefault("timeout", 10)
    ocelli_data["wyrm"] = wyrm
    ocelli_mode = stat.S_IMODE(ocelli_path.stat().st_mode)
    _atomic_write(
        ocelli_path,
        (json.dumps(ocelli_data, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        ocelli_mode,
        uid,
        gid,
    )

    config.control.enabled = True
    config.control.bind = "127.0.0.1"
    config.control.port = port
    config.control.token = token
    config.save(config_path)

    return {
        "control_enabled": True,
        "bind": "127.0.0.1",
        "port": port,
        "ocelli_config": str(ocelli_path),
        "ocelli_token_file": str(token_file),
        "ocelli_user_uid": uid,
        "ocelli_user_gid": gid,
    }


def ocelli_running(uid: int | None = None) -> bool:
    import subprocess

    command = ["pgrep", "-f", "[o]celli.cli server"]
    if uid is not None:
        command[1:1] = ["-u", str(uid)]
    try:
        return subprocess.run(command, capture_output=True).returncode == 0
    except OSError:
        return False
