"""One-action pairing between Wyrmwood's local control API and Oculi.

The control token is generated locally, written 0600 to Oculi's token file,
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
import tempfile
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


def _owner(path: Path) -> tuple[int, int]:
    """Owner for paired files: the Oculi config's owner, never a pgrep match."""
    return _config_owner(path)


def _atomic_write(path: Path, data: bytes, mode: int, uid: int, gid: int) -> None:
    if path.is_symlink():
        raise PairingError(f"refusing to write through a symlink: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=path.name + ".", suffix=".tmp", dir=path.parent
    )
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        if os.geteuid() == 0:
            os.fchown(fd, uid, gid)
        os.write(fd, data)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp, path)
    except Exception:
        if fd >= 0:
            os.close(fd)
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


CONTROL_TOKEN_FILE = Path("/etc/wyrm/control.token")


def _wyrm_control_gid() -> int:
    import grp

    try:
        return grp.getgrnam("wyrm-control").gr_gid
    except KeyError:
        return -1


def _store_control_token(config: Config, token: str) -> None:
    """Store the control token where only the control service can read it.

    The control service runs with primary group ``wyrm-control``; the
    packet-parsing wyrm children run with group ``wyrm``. Writing the token to
    a ``0640 root:wyrm-control`` file keeps it out of the group-wyrm-readable
    ``config.json``, so a compromised parser child cannot read the bearer
    token and drive enforcement. Falls back to the inline config field when
    the group has not been created yet (e.g. first bootstrap).
    """
    gid = _wyrm_control_gid()
    if gid < 0:
        config.control.token = token
        config.control.token_file = None
        return
    CONTROL_TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write(
        CONTROL_TOKEN_FILE, (token + "\n").encode("utf-8"), 0o640, 0, gid
    )
    config.control.token = None
    config.control.token_file = str(CONTROL_TOKEN_FILE)


def discover_oculi_config(explicit: str | None = None) -> Path:
    if explicit:
        path = Path(explicit).expanduser()
        if path.is_file():
            return path
        raise PairingError(f"Oculi config not found: {path}")
    env = os.environ.get("WYRM_OCULI_CONFIG")
    if env:
        path = Path(env).expanduser()
        if path.is_file():
            return path
        raise PairingError(f"Oculi config not found: {path}")
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user:
        try:
            home = Path(pwd.getpwnam(sudo_user).pw_dir)
        except KeyError:
            home = Path("/home") / sudo_user
        path = home / ".config/oculi/server.json"
        if path.is_file():
            return path
    system = Path("/etc/oculi/server.json")
    if system.is_file():
        return system
    # Generic fallback: any account with a user Oculi config. Do not assume
    # /home or a particular username. Ambiguity is an error, not a guess.
    # A config owned by some other account is not the operator's to adopt: a
    # local user who plants ~/.config/oculi/server.json must not become the
    # owner of the token this pairing later writes. Only root's configs and
    # the invoking user's configs are trusted here.
    allowed = {0, os.getuid()}
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user:
        try:
            allowed.add(pwd.getpwnam(sudo_user).pw_uid)
        except KeyError:
            pass
    homes: list[Path] = []
    for entry in pwd.getpwall():
        if entry.pw_dir and entry.pw_dir.startswith("/"):
            path = Path(entry.pw_dir) / ".config/oculi/server.json"
            if path.is_file():
                try:
                    if path.stat().st_uid not in allowed:
                        continue
                except OSError:
                    continue
                homes.append(path)
    if len(homes) == 1:
        return homes[0]
    if len(homes) > 1:
        raise PairingError(
            "multiple Oculi configs found; pass --oculi-config"
        )
    raise PairingError(
        "Oculi server.json not found; start Oculi once or pass --oculi-config"
    )


def _reserve_loopback_port(preferred: int = 6666):
    """Bind and keep the port so no local process can steal it mid-write."""
    for port in (preferred, 0):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            sock.close()
            continue
        return sock, int(sock.getsockname()[1])
    raise PairingError("no loopback port available")


def _free_loopback_port(preferred: int = 6666) -> int:
    sock, port = _reserve_loopback_port(preferred)
    sock.close()
    return port


def _default_token_file(oculi_config: Path, explicit: str | None) -> Path:
    if explicit:
        return Path(explicit).expanduser()
    try:
        data = json.loads(oculi_config.read_text(encoding="utf-8"))
        configured = (
            data.get("wyrm", {}).get("token_file") if isinstance(data, dict) else None
        )
        if isinstance(configured, str) and configured.strip():
            path = Path(configured).expanduser()
            return path if path.is_absolute() else oculi_config.parent / path
    except (OSError, ValueError):
        pass
    return oculi_config.parent / "wyrm-control.token"


def _oculi_ingest_url(oculi: dict) -> str | None:
    """Best-effort ingest URL from Oculi's listen address."""
    listen = oculi.get("listen")
    if not isinstance(listen, str) or ":" not in listen:
        return None
    host, _, port = listen.rpartition(":")
    if not port.isdigit():
        return None
    host = host.strip("[]")
    # Rewrite a wildcard listen address to loopback; this is not a bind.
    if host in {"", "0.0.0.0", "::"}:  # nosec B104
        host = "127.0.0.1"
    # Pairing may only point the sensor at a loopback ingest endpoint; a
    # user-writable Oculi config must not redirect event delivery off-host.
    if host not in {"127.0.0.1", "::1", "localhost"}:
        return None
    if ":" in host:
        host = f"[{host}]"
    return f"https://{host}:{port}"


def pair_oculi(
    config: Config,
    config_path: str | os.PathLike[str],
    *,
    oculi_config: str | None = None,
    oculi_token_file: str | None = None,
) -> dict:
    """Generate a token, enable control, and write both sides atomically."""
    oculi_path = discover_oculi_config(oculi_config)
    try:
        oculi_data = json.loads(oculi_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise PairingError(f"cannot read Oculi config: {exc}") from exc
    if not isinstance(oculi_data, dict):
        raise PairingError("Oculi config must be a JSON object")

    token_file = _default_token_file(oculi_path, oculi_token_file)
    if oculi_token_file is None:
        try:
            token_file.resolve().relative_to(oculi_path.parent.resolve())
        except ValueError as exc:
            raise PairingError(
                "default token file escapes the Oculi config directory"
            ) from exc
    token = secrets.token_urlsafe(48)
    uid, gid = _owner(oculi_path)
    _atomic_write(
        token_file,
        (token + "\n").encode("utf-8"),
        0o600,
        uid,
        gid,
    )

    wyrm = oculi_data.get("wyrm")
    if not isinstance(wyrm, dict):
        wyrm = {}
    # Do not impose a prototype port. Pick a free loopback port now and
    # persist it in both configs; the port is stable across restarts.
    reservation, port = _reserve_loopback_port()
    wyrm["base_url"] = f"http://127.0.0.1:{port}/api/v1"
    wyrm["enabled"] = True
    wyrm["token_file"] = str(token_file)
    wyrm.setdefault("timeout", 10)
    oculi_data["wyrm"] = wyrm
    oculi_mode = stat.S_IMODE(oculi_path.stat().st_mode)
    _atomic_write(
        oculi_path,
        (json.dumps(oculi_data, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        oculi_mode,
        uid,
        gid,
    )

    config.control.enabled = True
    config.control.bind = "127.0.0.1"
    config.control.port = port
    _store_control_token(config, token)
    ingest = _oculi_ingest_url(oculi_data)
    if ingest and not config.outputs.oculi_url:
        config.outputs.oculi_url = ingest
    config.save(config_path)
    reservation.close()

    return {
        "control_enabled": True,
        "bind": "127.0.0.1",
        "port": port,
        "oculi_config": str(oculi_path),
        "oculi_token_file": str(token_file),
        "oculi_url": config.outputs.oculi_url,
        "oculi_user_uid": uid,
        "oculi_user_gid": gid,
    }


def oculi_running(uid: int | None = None) -> bool:
    import subprocess

    command = ["pgrep", "-f", "[o]culi.cli server"]
    if uid is not None:
        command[1:1] = ["-u", str(uid)]
    try:
        return subprocess.run(command, capture_output=True).returncode == 0
    except OSError:
        return False
