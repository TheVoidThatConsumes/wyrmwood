"""Strict OpenVPN client profile import/rendering.

OpenVPN configs can execute hooks and write files.  Imported configs are
parsed against an allowlist; script/hook/management directives are rejected,
referenced files must stay inside the profile directory, and rendered configs
plus credential files are written 0600 under the uplink state directory.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import stat
from datetime import datetime, timezone
from pathlib import Path

from wyrm.util import write_private_atomic

from .uplink import UplinkError

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")
INLINE_TAGS = {"ca", "cert", "key", "tls-auth", "tls-crypt"}
FILE_DIRECTIVES = {"ca", "cert", "key", "tls-auth", "tls-crypt"}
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
}
SAFE_TOKEN = re.compile(r"^[A-Za-z0-9_.:+/-]+$")


def _check_referenced(base_dir: Path, raw: str, label: str) -> Path:
    if not raw or ".." in Path(raw).parts or os.path.isabs(raw):
        raise UplinkError(f"{label} must be a relative path inside the profile directory")
    root = base_dir.resolve()
    candidate = (base_dir / raw)
    try:
        info = os.lstat(candidate)
    except OSError as exc:
        raise UplinkError(f"{label} file unavailable: {exc}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise UplinkError(f"{label} must be a regular file, not a symlink")
    resolved = candidate.resolve()
    try:
        resolved.relative_to(root)
    except ValueError as exc:
        raise UplinkError(f"{label} escapes the profile directory") from exc
    return resolved


def parse_ovpn(text: str, base_dir: str | os.PathLike[str]) -> dict:
    """Parse an OpenVPN client config into allowlisted fields + inline/file material."""
    base = Path(base_dir)
    inline: dict[str, str] = {}
    directives: list[list[str]] = []
    files: dict[str, bytes] = {}
    auth_user_pass = False
    auth_path: str | None = None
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
        if key not in ALLOWED:
            raise UplinkError(f"unsupported OpenVPN directive: {key}")
        if not args and key not in {"client", "nobind", "persist-key", "persist-tun", "auth-nocache", "tls-client", "pull", "auth-user-pass", "disable-dco"}:
            raise UplinkError(f"OpenVPN directive {key} needs an argument")
        if key in FILE_DIRECTIVES:
            if not args:
                raise UplinkError(f"{key} requires a path")
            if key in inline:
                raise UplinkError(f"{key} given both inline and by path")
            if args == ["[inline]"]:
                raise UplinkError(f"{key} [inline] requires an inline <{key}> block")
            resolved = _check_referenced(base, args[0], key)
            direction: list[str] = []
            if len(args) > 1:
                if key not in {"tls-auth", "tls-crypt"} or args[1] not in {"0", "1"}:
                    raise UplinkError(f"unexpected argument to {key}")
                direction = [args[1]]
            files[key] = resolved.read_bytes()
            directives.append([key, str(resolved), *direction])
            continue
        if key == "auth-user-pass":
            auth_user_pass = True
            if args:
                resolved = _check_referenced(base, args[0], "auth-user-pass")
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
    return {
        "directives": directives,
        "inline": inline,
        "files": files,
        "auth_user_pass": auth_user_pass,
        "auth_path": auth_path,
    }


def _read_auth_file(auth_file: str | os.PathLike[str]) -> bytes:
    path = Path(auth_file)
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise UplinkError(f"auth file unavailable: {exc}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise UplinkError("auth file must be a regular file, not a symlink")
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise UplinkError("auth file permissions must be 0600")
    data = path.read_bytes()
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
    target.mkdir(parents=True, exist_ok=True)
    os.chmod(target, 0o700)
    for name, data in parsed.get("inline", {}).items():
        p = target / f"inline-{name}.pem"
        write_private_atomic(p, data.encode("utf-8"))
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
        "route-nopull",
        'pull-filter ignore "route"',
        'pull-filter ignore "route-ipv6"',
        'pull-filter ignore "redirect-gateway"',
        'pull-filter ignore "dhcp-option"',
    ]
    has_auth = False
    for key, *args in parsed.get("directives", []):
        if key in FILE_DIRECTIVES:
            src = inline.get(key)
            if src is not None:
                path = target / f"inline-{key}.pem"
            else:
                path = target / f"file-{key}"
            lines.append(f"{key} {path}")
            if key in {"tls-auth", "tls-crypt"} and len(args) > 1:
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
        self.base = Path(config.state_dir) / "uplink"
        self.index = self.base / self.INDEX
        self.dir = self.base / "openvpn"

    def _load(self) -> dict:
        try:
            data = json.loads(self.index.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        if not isinstance(data, dict):
            data = {}
        data.setdefault("version", 1)
        data.setdefault("selected", None)
        data.setdefault("profiles", {})
        return data

    def _save(self, data: dict) -> None:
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
        return self.base / str(profile["config"])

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
        target = self.dir / name
        config_path = render_ovpn(
            parsed, target_dir=target, auth_file=auth_file
        )
        remote = next(d for d in parsed["directives"] if d[0] == "remote")
        proto = next((d[1] for d in parsed["directives"] if d[0] == "proto"), "udp")
        record = {
            "name": name,
            "kind": "openvpn",
            "provider": provider or "openvpn",
            "remote": " ".join(remote[1:]),
            "proto": proto,
            "config": str(config_path.relative_to(self.base)),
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
        cfg = self.base / str(profile.get("config") or "")
        target = cfg.parent
        try:
            if target.is_dir() and self.dir in target.resolve().parents:
                for child in target.iterdir():
                    child.unlink(missing_ok=True)
                target.rmdir()
        except OSError:
            pass
        return True
