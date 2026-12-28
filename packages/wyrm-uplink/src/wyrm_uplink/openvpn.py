"""Strict OpenVPN client profile import/rendering.

OpenVPN configs can execute hooks and write files.  Imported configs are
parsed against an allowlist; script/hook/management directives are rejected,
referenced files must stay inside the profile directory, and rendered configs
plus credential files are written 0600 under the uplink state directory.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import stat
from datetime import datetime, timezone
from pathlib import Path

from wyrm.util import write_private_atomic

from .uplink import (
    UplinkError,
    ensure_private_dir,
    uplink_base,
    validate_dns_servers,
)

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")
INLINE_TAGS = {"ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2"}
FILE_DIRECTIVES = {"ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2"}
FORBIDDEN = {
    "up", "down", "route-up", "route-pre-down", "ipchange", "plugin",
    "script-security", "management", "management-client", "management-query-passwords",
    "management-hold", "log", "log-append", "writepid", "daemon", "writable",
    "chroot", "user", "group", "cd", "setenv", "setenv-safe", "tmp-dir",
    "auth-user-pass-verify", "client-connect", "client-disconnect", "learn-address",
    "tls-verify", "status", "status-version", "ifconfig-pool-persist",
}
ALLOWED = {
    "client", "dev", "dev-type", "proto", "remote", "resolv-retry", "nobind",
    "persist-key", "persist-tun", "cipher", "data-ciphers",
    "data-ciphers-fallback", "auth", "auth-nocache", "verb",
    "remote-cert-tls", "tls-client", "key-direction", "mute-replay-warnings",
    "reneg-sec", "tun-mtu", "mssfix", "tls-version-min", "tls-cipher",
    "auth-user-pass", "pull", "auth", "float", "nice", "topology", "disable-dco",
    "ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2",
}
SAFE_TOKEN = re.compile(r"^[A-Za-z0-9_.:+/-]+$")
WEAK_CIPHERS = {
    "none", "bf-cbc", "des-cfb", "des-ede3-cbc", "rc2-cbc", "rc4", "cast5-cbc",
}
WEAK_AUTHS = {"none", "md5", "sha1"}
WEAK_TLS_VERSIONS = {"1.0", "1.1"}


def _read_referenced(base_dir: Path, raw: str, label: str) -> tuple[Path, bytes]:
    if not raw or ".." in Path(raw).parts or os.path.isabs(raw):
        raise UplinkError(f"{label} must be a relative path inside the profile directory")
    root = base_dir.resolve()
    candidate = base_dir / raw
    try:
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(root)
    except (OSError, ValueError) as exc:
        raise UplinkError(f"{label} escapes the profile directory or is unavailable") from exc
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(candidate, flags)
    except OSError as exc:
        raise UplinkError(f"{label} file unavailable: {exc}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise UplinkError(f"{label} must be a regular file, not a symlink")
        if info.st_size > 1024 * 1024:
            raise UplinkError(f"{label} file is too large")
        with os.fdopen(fd, "rb") as fh:
            return resolved, fh.read()
    except UplinkError:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    except OSError as exc:
        raise UplinkError(f"{label} file unavailable: {exc}") from exc


def parse_ovpn(text: str, base_dir: str | os.PathLike[str]) -> dict:
    """Parse an OpenVPN client config into allowlisted fields + inline/file material."""
    base = Path(base_dir)
    inline: dict[str, str] = {}
    directives: list[list[str]] = []
    files: dict[str, bytes] = {}
    auth_user_pass = False
    auth_path: str | None = None
    dns_servers: list[str] = []
    lines = str(text).splitlines()
    index = 0
    while index < len(lines):
        raw = lines[index]
        index += 1
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue
        if stripped.startswith("<") and stripped.endswith(">") and not stripped.startswith("</"):
            tag = stripped[1:-1].strip().lower()
            if tag not in INLINE_TAGS:
                raise UplinkError(f"inline block <{tag}> is not allowed")
            if tag in files or any(d[0] == tag for d in directives if d[0] in FILE_DIRECTIVES):
                raise UplinkError(f"{tag} given both inline and by path")
            body: list[str] = []
            closing = f"</{tag}>"
            found = False
            while index < len(lines):
                line = lines[index]
                index += 1
                if line.strip().lower() == closing:
                    found = True
                    break
                body.append(line)
            if not found:
                raise UplinkError(f"unterminated inline block <{tag}>")
            if tag in inline:
                raise UplinkError(f"duplicate inline block <{tag}>")
            inline[tag] = "\n".join(body).strip() + "\n"
            continue
        try:
            parts = shlex.split(stripped, comments=True)
        except ValueError as exc:
            raise UplinkError(f"invalid OpenVPN directive line: {exc}") from exc
        if not parts:
            continue
        key = parts[0].lower()
        args = parts[1:]
        if key in FORBIDDEN:
            raise UplinkError(f"OpenVPN directive {key!r} is not allowed")
        if key == "dhcp-option":
            # Keep only DNS metadata for dns_policy=tunnel; never render the
            # server-pushed DHCP option (pull-filter ignores those too).
            if len(args) < 2 or args[0].lower() != "dns":
                raise UplinkError(
                    "OpenVPN dhcp-option is only supported for DNS metadata"
                )
            for server in validate_dns_servers(args[1:], label="OpenVPN DNS"):
                if server not in dns_servers:
                    dns_servers.append(server)
            continue
        if key not in ALLOWED:
            raise UplinkError(f"unsupported OpenVPN directive: {key}")
        if not args and key not in {"client", "nobind", "persist-key", "persist-tun", "auth-nocache", "tls-client", "pull", "auth-user-pass", "disable-dco"}:
            raise UplinkError(f"OpenVPN directive {key} needs an argument")
        if key in FILE_DIRECTIVES:
            if not args:
                raise UplinkError(f"{key} requires a path")
            if key in inline or key in files:
                raise UplinkError(f"{key} given both inline and by path")
            if args == ["[inline]"]:
                raise UplinkError(f"{key} [inline] requires an inline <{key}> block")
            if key in files:
                raise UplinkError(f"duplicate {key} file directive")
            resolved, data = _read_referenced(base, args[0], key)
            direction: list[str] = []
            if len(args) > 1:
                if key != "tls-auth" or args[1] not in {"0", "1"}:
                    raise UplinkError(f"unexpected argument to {key}")
                direction = [args[1]]
            files[key] = data
            directives.append([key, str(resolved), *direction])
            continue
        if key == "auth-user-pass":
            auth_user_pass = True
            if args:
                resolved, _ = _read_referenced(base, args[0], "auth-user-pass")
                auth_path = str(resolved)
                directives.append(["auth-user-pass", str(resolved)])
            else:
                directives.append(["auth-user-pass"])
            continue
        if key == "remote":
            if not 1 <= len(args) <= 2:
                raise UplinkError("remote must be HOST [PORT]")
            host = args[0]
            if not re.fullmatch(r"[A-Za-z0-9_.:-]+", host):
                raise UplinkError("invalid OpenVPN remote host")
            if len(args) == 2:
                try:
                    port = int(args[1])
                except ValueError as exc:
                    raise UplinkError("OpenVPN remote port must be an integer") from exc
                if not 1 <= port <= 65535:
                    raise UplinkError("OpenVPN remote port out of range")
                args = [host, str(port)]
            directives.append(["remote", *args])
            continue
        if key == "proto":
            if not args or args[0].lower() not in {"udp", "tcp", "udp4", "tcp4"}:
                raise UplinkError("OpenVPN proto must be udp or tcp")
            directives.append(["proto", args[0].lower()])
            continue
        if key == "dev":
            if not args or not args[0].lower().startswith("tun"):
                raise UplinkError("OpenVPN import supports dev tun only")
            directives.append(["dev", args[0]])
            continue
        if key == "remote-cert-tls":
            if not args or args[0].lower() != "server":
                raise UplinkError("remote-cert-tls must be server")
            directives.append([key, "server"])
            continue
        if key in {"key-direction"}:
            if not args or args[0] not in {"0", "1"}:
                raise UplinkError("key-direction must be 0 or 1")
            directives.append([key, args[0]])
            continue
        if key == "cipher":
            if not args or args[0].lower() in WEAK_CIPHERS:
                raise UplinkError("OpenVPN cipher is missing or cryptographically weak")
            directives.append([key, args[0]])
            continue
        if key == "data-ciphers":
            if not args:
                raise UplinkError("data-ciphers needs a value")
            tokens = args[0].split(":")
            if any(t.lower() in WEAK_CIPHERS for t in tokens):
                raise UplinkError("data-ciphers includes a weak cipher")
            directives.append([key, *args])
            continue
        if key == "auth":
            if not args or args[0].lower() in WEAK_AUTHS:
                raise UplinkError("OpenVPN auth digest is missing or weak")
            directives.append([key, args[0]])
            continue
        if key == "tls-version-min":
            if not args or args[0].lower() in WEAK_TLS_VERSIONS:
                raise UplinkError("tls-version-min must be at least 1.2")
            directives.append([key, *args])
            continue
        if key in {"verb", "reneg-sec", "tun-mtu", "mssfix", "nice"}:
            if not args or not args[0].isdigit():
                raise UplinkError(f"{key} must be a non-negative integer")
            directives.append([key, args[0]])
            continue
        for token in args:
            if not SAFE_TOKEN.fullmatch(token):
                raise UplinkError(f"invalid token in OpenVPN directive {key}")
        directives.append([key, *args])
        continue
    if not any(d[0] == "remote" for d in directives):
        raise UplinkError("OpenVPN config has no remote")
    if not any(d[0] == "remote-cert-tls" for d in directives):
        raise UplinkError("OpenVPN config must include remote-cert-tls server")
    return {
        "directives": directives,
        "inline": inline,
        "files": files,
        "auth_user_pass": auth_user_pass,
        "auth_path": auth_path,
        "dns": dns_servers,
    }


def _read_auth_file(auth_file: str | os.PathLike[str]) -> bytes:
    path = Path(auth_file)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise UplinkError(f"auth file unavailable: {exc}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise UplinkError("auth file must be a regular file, not a symlink")
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise UplinkError("auth file permissions must be 0600")
        if info.st_size > 64 * 1024:
            raise UplinkError("auth file is too large")
        with os.fdopen(fd, "rb") as fh:
            data = fh.read(64 * 1024 + 1)
    except UplinkError:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    except OSError as exc:
        raise UplinkError(f"auth file unavailable: {exc}") from exc
    if len(data) > 64 * 1024:
        raise UplinkError("auth file is too large")
    if not data.strip():
        raise UplinkError("auth file is empty")
    return data


def render_ovpn(
    parsed: dict,
    *,
    target_dir: str | os.PathLike[str],
    interface: str = "wyrmup0",
    auth_file: str | os.PathLike[str] | None = None,
) -> Path:
    """Write a sanitized 0600 OpenVPN config (+ material) into target_dir."""
    target = Path(target_dir)
    ensure_private_dir(target.parent)
    ensure_private_dir(target)
    for name, data in parsed.get("files", {}).items():
        p = target / f"file-{name}"
        write_private_atomic(p, data)
    auth_target = None
    if parsed.get("auth_user_pass"):
        if auth_file is None:
            raise UplinkError("this OpenVPN profile requires --auth-file (0600 credentials)")
        auth_target = target / "auth.txt"
        write_private_atomic(auth_target, _read_auth_file(auth_file))

    inline = parsed.get("inline", {})
    lines = [
        "client",
        f"dev {interface}",
        "dev-type tun",
        "nobind",
        "persist-key",
        "persist-tun",
        "route-nopull",
        'pull-filter ignore "route"',
        'pull-filter ignore "route-ipv6"',
        'pull-filter ignore "redirect-gateway"',
        'pull-filter ignore "dhcp-option"',
    ]
    has_auth = False
    for key, *args in parsed.get("directives", []):
        if key in FILE_DIRECTIVES:
            if key in inline:
                continue  # emitted below as an inline block
            path = target / f"file-{key}"
            lines.append(f"{key} {path}")
            if key == "tls-auth" and len(args) > 1:
                lines.append(f"key-direction {args[1]}")
            continue
        if key == "auth-user-pass":
            if auth_target is not None:
                lines.append(f"auth-user-pass {auth_target}")
            has_auth = True
            continue
        if key == "dev":
            continue
        if key in {"client", "nobind", "persist-key"}:
            continue
        lines.append(" ".join([key, *args]))
    if parsed.get("auth_user_pass") and not has_auth:
        lines.append(f"auth-user-pass {auth_target}")
    for tag, body in inline.items():
        lines.append(f"<{tag}>")
        lines.extend(body.rstrip("\n").splitlines())
        lines.append(f"</{tag}>")
    config_path = target / "client.ovpn"
    write_private_atomic(config_path, ("\n".join(lines) + "\n").encode("utf-8"))
    return config_path


class OpenVpnStore:
    """Store for imported OpenVPN uplink profiles (metadata + sanitized config)."""

    INDEX = "openvpn.json"

    def __init__(self, config) -> None:
        self.base = uplink_base(config)
        self.index = self.base / self.INDEX
        self.dir = self.base / "openvpn"

    def _ensure_base(self) -> Path:
        return ensure_private_dir(self.base)

    def _load(self) -> dict:
        try:
            data = json.loads(self.index.read_text(encoding="utf-8"))
        except PermissionError:
            raise
        except (OSError, ValueError):
            data = {}
        if not isinstance(data, dict):
            data = {}
        data.setdefault("version", 1)
        data.setdefault("selected", None)
        data.setdefault("profiles", {})
        return data

    def _save(self, data: dict) -> None:
        self._ensure_base()
        write_private_atomic(
            self.index,
            (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        )

    def list(self) -> list[dict]:
        return sorted(self._load()["profiles"].values(), key=lambda r: r["name"])

    def selected(self) -> dict | None:
        data = self._load()
        row = data["profiles"].get(data.get("selected") or "")
        return row if isinstance(row, dict) else None

    def use(self, name: str) -> dict:
        data = self._load()
        if name not in data["profiles"]:
            raise UplinkError(f"unknown uplink: {name}")
        data["selected"] = name
        self._save(data)
        return data["profiles"][name]

    def clear_selected(self) -> None:
        data = self._load()
        if data.get("selected"):
            data["selected"] = None
            self._save(data)

    def config_path(self, profile: dict) -> Path:
        raw = profile.get("config")
        if not isinstance(raw, str) or not raw:
            raise UplinkError("OpenVPN config path is missing")
        rel = Path(raw)
        if rel.is_absolute() or ".." in rel.parts:
            raise UplinkError("OpenVPN config path escapes the uplink store")
        root = self.base.resolve()
        candidate = (self.base / rel)
        try:
            resolved = candidate.resolve(strict=False)
            resolved.relative_to(root)
        except (OSError, ValueError) as exc:
            raise UplinkError("OpenVPN config path escapes the uplink store") from exc
        return candidate

    def verify_config(self, profile: dict) -> Path:
        """Return the rendered config path only after integrity checks.

        The config is re-opened no-follow and its hash must match the hash
        recorded at import time, so a stale/swapped file cannot be launched.
        """
        path = self.config_path(profile)
        self._ensure_base()
        try:
            info = os.lstat(path)
        except OSError as exc:
            raise UplinkError(f"OpenVPN config unavailable: {exc}") from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise UplinkError("OpenVPN config must be a regular file, not a symlink")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(path, flags)
        except OSError as exc:
            raise UplinkError(f"OpenVPN config unavailable: {exc}") from exc
        try:
            with os.fdopen(fd, "rb") as fh:
                data = fh.read()
        except OSError as exc:
            raise UplinkError(f"OpenVPN config unavailable: {exc}") from exc
        expected = profile.get("config_sha256")
        if not isinstance(expected, str) or not expected:
            raise UplinkError("OpenVPN config is missing its integrity hash")
        if hashlib.sha256(data).hexdigest() != expected:
            raise UplinkError("OpenVPN config failed integrity check")
        return path

    def import_profile(
        self,
        text: str,
        *,
        name: str,
        base_dir: str | os.PathLike[str],
        auth_file: str | os.PathLike[str] | None = None,
        provider: str | None = None,
    ) -> dict:
        if not NAME_RE.fullmatch(name):
            raise UplinkError(
                "name must be 1-32 characters: letters, digits, dot, dash, underscore"
            )
        if name in self._load()["profiles"]:
            raise UplinkError(f"uplink {name} already exists; choose another name")
        parsed = parse_ovpn(text, base_dir)
        self._ensure_base()
        ensure_private_dir(self.dir)
        target = self.dir / name
        config_path = render_ovpn(
            parsed, target_dir=target, auth_file=auth_file
        )
        config_sha256 = hashlib.sha256(config_path.read_bytes()).hexdigest()
        remotes = [" ".join(d[1:]) for d in parsed["directives"] if d[0] == "remote"]
        remote = remotes[0]
        proto = next((d[1] for d in parsed["directives"] if d[0] == "proto"), "udp")
        record = {
            "name": name,
            "kind": "openvpn",
            "provider": provider or "openvpn",
            "remote": remote,
            "remotes": remotes,
            "proto": proto,
            "dns": list(parsed.get("dns") or []),
            "config": str(config_path.relative_to(self.base)),
            "config_sha256": config_sha256,
            "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
        data = self._load()
        data["profiles"][name] = record
        if not data.get("selected"):
            data["selected"] = name
        self._save(data)
        return record

    def remove(self, name: str) -> bool:
        data = self._load()
        if name not in data["profiles"]:
            return False
        profile = data["profiles"].pop(name)
        if data.get("selected") == name:
            data["selected"] = None
        self._save(data)
        try:
            cfg = self.config_path(profile)
        except UplinkError:
            cfg = self.base
        target = cfg.parent
        try:
            store_root = self.dir.resolve()
            resolved_target = target.resolve()
            if (
                target.is_dir()
                and resolved_target != store_root
                and store_root in resolved_target.parents
            ):
                for child in target.iterdir():
                    child.unlink(missing_ok=True)
                target.rmdir()
        except OSError:
            pass
        return True
