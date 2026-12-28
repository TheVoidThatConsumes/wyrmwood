"""Strict WireGuard uplink profile import and sticky endpoint selection.

The uplink is the host's connection to an upstream VPN. It is intentionally
separate from the downstream server (devices -> Wyrmwood): different keys,
interface, store and routing table.

Import never calls wg-quick and never executes hooks from a config file. The
private key is stored in its own 0600 file; endpoint metadata is public.
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import os
import re
import socket
import stat
from dataclasses import asdict, dataclass
from pathlib import Path

from wyrm.config import Config
from wyrm.util import now_iso, write_private_atomic

INDEX_NAME = "endpoints.json"
KEY_DIR = "keys"
UPLINK_DIR_NAME = "wyrm-uplink"
MAX_ENDPOINTS = 100
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")

_INTERFACE_KEYS = {
    "privatekey", "address", "dns", "mtu", "listenport", "fwmark", "table",
}
_PEER_KEYS = {"publickey", "allowedips", "endpoint", "persistentkeepalive", "presharedkey"}
_FORBIDDEN = {"preup", "postup", "predown", "postdown", "saveconfig"}


class UplinkError(ValueError):
    pass


@dataclass
class UplinkEndpoint:
    name: str
    endpoint: str
    resolved_endpoint: str | None
    public_key: str
    allowed_ips: list[str]
    addresses: list[str]
    dns: list[str]
    mtu: int | None
    listen_port: int | None
    fwmark: int | None
    persistent_keepalive: int | None
    provider: str | None
    imported_at: str

    def public(self) -> dict:
        return asdict(self)


def uplink_base(config: Config) -> Path:
    """Root-private uplink state directory, outside the group-writable state root.

    Default config: /var/lib/wyrm/state -> /var/lib/wyrm/wyrm-uplink.  The
    parent directory must not be group/world writable by a lower-privileged
    service user, so a compromised wyrm child cannot rename/replace this tree.
    """
    return Path(config.state_dir).parent / UPLINK_DIR_NAME


def ensure_private_dir(path: str | os.PathLike[str]) -> Path:
    """Create/verify a 0700 directory owned by root or the current euid.

    Rejects symlinks and group/world-writable parents instead of following them.
    """
    target = Path(path)
    parent = target.parent
    try:
        parent_info = os.lstat(parent)
    except FileNotFoundError:
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(parent, 0o700)
        parent_info = os.lstat(parent)
    except OSError as exc:
        raise UplinkError(f"uplink state parent unavailable: {exc}") from exc
    if stat.S_ISLNK(parent_info.st_mode) or not stat.S_ISDIR(parent_info.st_mode):
        raise UplinkError("uplink state parent must be a real directory")
    if parent_info.st_mode & 0o022:
        raise UplinkError("uplink state parent must not be group/world writable")
    if parent_info.st_uid not in {0, os.geteuid()}:
        raise UplinkError("uplink state parent has an unexpected owner")
    try:
        info = os.lstat(target)
    except FileNotFoundError:
        try:
            os.mkdir(target, 0o700)
        except OSError as exc:
            raise UplinkError(f"cannot create uplink state directory: {exc}") from exc
        info = os.lstat(target)
    except OSError as exc:
        raise UplinkError(f"uplink state directory unavailable: {exc}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise UplinkError("uplink state directory must be a real directory, not a symlink")
    if info.st_uid not in {0, os.geteuid()}:
        raise UplinkError("uplink state directory has an unexpected owner")
    if stat.S_IMODE(info.st_mode) & 0o077:
        try:
            os.chmod(target, 0o700)
        except OSError as exc:
            raise UplinkError(f"uplink state directory is not private: {exc}") from exc
    return target


def validate_dns_servers(values, *, label: str = "DNS server") -> list[str]:
    """Validate resolver IPs for uplink.dns_policy=tunnel (no hostnames)."""
    servers: list[str] = []
    for raw in values:
        text = str(raw).strip()
        try:
            addr = ipaddress.ip_address(text)
        except ValueError as exc:
            raise UplinkError(f"invalid {label}: {text}") from exc
        if addr.is_unspecified or addr.is_multicast or addr.is_loopback:
            raise UplinkError(
                f"{label} must be a unicast non-loopback address: {text}"
            )
        normalized = str(addr)
        if normalized not in servers:
            servers.append(normalized)
    return servers


def _key(value: str, label: str) -> str:
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise UplinkError(f"{label} is not valid base64") from exc
    if len(raw) != 32:
        raise UplinkError(f"{label} must decode to 32 bytes")
    return value


def _values(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def _endpoint(value: str) -> tuple[str, int]:
    if value.startswith("["):
        host, _, rest = value[1:].partition("]")
        if not rest.startswith(":"):
            raise UplinkError("Endpoint IPv6 must be [address]:port")
        port_text = rest[1:]
    else:
        host, _, port_text = value.rpartition(":")
    if not host:
        raise UplinkError("Endpoint host is required")
    try:
        port = int(port_text)
    except ValueError as exc:
        raise UplinkError("Endpoint port must be an integer") from exc
    if not 1 <= port <= 65535:
        raise UplinkError("Endpoint port must be 1..65535")
    return host, port


def _resolve(host: str, port: int) -> str | None:
    try:
        ipaddress.ip_address(host)
        address = host
    except ValueError:
        try:
            info = socket.getaddrinfo(
                host, port, socket.AF_INET, socket.SOCK_DGRAM
            )
        except OSError:
            return None
        if not info:
            return None
        address = info[0][4][0]
    return f"{address}:{port}"


def parse_config(text: str, *, resolve: bool = True) -> dict:
    """Parse one WireGuard client config into validated fields.

    Exactly one [Interface] and one [Peer] are accepted. wg-quick hooks and
    PresharedKey are rejected, as are unknown keys.
    """
    interface: dict[str, str] = {}
    peer: dict[str, str] = {}
    section: str | None = None
    peers = 0
    for lineno, raw in enumerate(str(text).splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            if section == "peer":
                peers += 1
                if peers > 1:
                    raise UplinkError("only one [Peer] is supported")
            elif section != "interface":
                raise UplinkError(f"line {lineno}: unknown section [{section}]")
            continue
        if "=" not in line:
            raise UplinkError(f"line {lineno}: expected key = value")
        key, value = (part.strip() for part in line.split("=", 1))
        key = key.lower()
        if section is None:
            raise UplinkError(f"line {lineno}: key outside a section")
        target = interface if section == "interface" else peer
        allowed = _INTERFACE_KEYS if section == "interface" else _PEER_KEYS
        if key in _FORBIDDEN:
            raise UplinkError(f"{key} is not allowed in an imported profile")
        if key not in allowed:
            raise UplinkError(f"line {lineno}: unknown key {key}")
        if key in {"address", "dns", "allowedips"} and key in target:
            target[key] = target[key] + "," + value
        elif key in target:
            raise UplinkError(f"line {lineno}: duplicate key {key}")
        else:
            target[key] = value

    if peers != 1:
        raise UplinkError("exactly one [Peer] is required")
    for key in ("privatekey", "publickey", "endpoint"):
        pool = interface if key == "privatekey" else peer
        if not pool.get(key):
            raise UplinkError(f"{key} is required")
    if not interface.get("address"):
        raise UplinkError("Address is required")
    if not peer.get("allowedips"):
        raise UplinkError("AllowedIPs is required")

    addresses = []
    for item in _values(interface["address"]):
        try:
            addresses.append(str(ipaddress.ip_interface(item)))
        except ValueError as exc:
            raise UplinkError(f"invalid Address: {item}") from exc
    allowed = []
    for item in _values(peer["allowedips"]):
        try:
            allowed.append(str(ipaddress.ip_network(item, strict=False)))
        except ValueError as exc:
            raise UplinkError(f"invalid AllowedIPs: {item}") from exc
    dns = _values(interface.get("dns", ""))
    for name in dns:
        try:
            ipaddress.ip_address(name)
        except ValueError:
            if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", name):
                raise UplinkError(f"invalid DNS entry: {name}")
    mtu = None
    if interface.get("mtu"):
        try:
            mtu = int(interface["mtu"])
        except ValueError as exc:
            raise UplinkError("MTU must be an integer") from exc
        if not 576 <= mtu <= 9000:
            raise UplinkError("MTU must be 576..9000")
    listen_port = None
    if interface.get("listenport"):
        try:
            listen_port = int(interface["listenport"])
        except ValueError as exc:
            raise UplinkError("ListenPort must be an integer") from exc
        if not 1 <= listen_port <= 65535:
            raise UplinkError("ListenPort must be 1..65535")
    fwmark = None
    if interface.get("fwmark"):
        try:
            fwmark = int(interface["fwmark"], 0)
        except ValueError as exc:
            raise UplinkError("FwMark must be an integer") from exc
        if not 0 <= fwmark <= 0xFFFFFFFF:
            raise UplinkError("FwMark out of range")
    if interface.get("table") and interface["table"].lower() != "off":
        raise UplinkError("Table is managed by Wyrmwood; remove it or set Table = off")
    keepalive = None
    if peer.get("persistentkeepalive"):
        try:
            keepalive = int(peer["persistentkeepalive"])
        except ValueError as exc:
            raise UplinkError("PersistentKeepalive must be an integer") from exc
        if not 0 <= keepalive <= 65535:
            raise UplinkError("PersistentKeepalive out of range")
    host, port = _endpoint(peer["endpoint"])
    resolved = _resolve(host, port) if resolve else None
    return {
        "private_key": _key(interface["privatekey"], "PrivateKey"),
        "public_key": _key(peer["publickey"], "PublicKey"),
        "preshared_key": (
            _key(peer["presharedkey"], "PresharedKey")
            if peer.get("presharedkey")
            else None
        ),
        "endpoint": peer["endpoint"],
        "resolved_endpoint": resolved,
        "allowed_ips": allowed,
        "addresses": addresses,
        "dns": dns,
        "mtu": mtu,
        "listen_port": listen_port,
        "fwmark": fwmark,
        "persistent_keepalive": keepalive,
    }


def render_config(
    *,
    private_key: str,
    public_key: str,
    endpoint: str,
    allowed_ips: list[str],
    fwmark: int,
    listen_port: int | None = None,
    persistent_keepalive: int | None = None,
    preshared_key: str | None = None,
) -> str:
    """Render a wg setconf payload from validated profile fields.

    Emits only wg(8) setconf keys (no wg-quick Table/hooks/DNS).  The caller
    passes this text over stdin to ``wg setconf`` so the private key never
    appears in argv.
    """
    lines = ["[Interface]", f"PrivateKey = {private_key}"]
    if listen_port is not None:
        lines.append(f"ListenPort = {int(listen_port)}")
    lines.append(f"FwMark = 0x{int(fwmark):x}")
    lines.extend(
        [
            "",
            "[Peer]",
            f"PublicKey = {public_key}",
        ]
    )
    if preshared_key:
        lines.append(f"PresharedKey = {preshared_key}")
    lines.extend(
        [
            f"Endpoint = {endpoint}",
            "AllowedIPs = " + ", ".join(allowed_ips),
        ]
    )
    if persistent_keepalive is not None:
        lines.append(f"PersistentKeepalive = {int(persistent_keepalive)}")
    return "\n".join(lines) + "\n"


class UplinkStore:
    def __init__(self, config: Config) -> None:
        self.base = uplink_base(config)
        self.index = self.base / INDEX_NAME
        self.keys = self.base / KEY_DIR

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
        data.setdefault("settings", {"selection": "sticky"})
        data.setdefault("endpoints", {})
        return data

    def _save(self, data: dict) -> None:
        self._ensure_base()
        write_private_atomic(
            self.index,
            (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        )

    def _key_path(self, name: str) -> Path:
        return self.keys / f"{name}.key"

    def _write_key(
        self, name: str, private_key: str, preshared_key: str | None = None
    ) -> None:
        self._ensure_base()
        ensure_private_dir(self.keys)
        text = private_key + "\n"
        if preshared_key:
            text += preshared_key + "\n"
        write_private_atomic(self._key_path(name), text.encode("ascii"))

    def read_keys(self, name: str) -> tuple[str, str | None]:
        """Read stored private/preshared keys after lstat/owner/mode/symlink checks."""
        if name not in self._load()["endpoints"]:
            raise UplinkError(f"unknown uplink: {name}")
        self._ensure_base()
        ensure_private_dir(self.keys)
        path = self._key_path(name)
        try:
            info = os.lstat(path)
        except OSError as exc:
            raise UplinkError(f"uplink key unavailable: {exc}") from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise UplinkError("uplink key must be a regular file, not a symlink")
        if stat.S_IMODE(info.st_mode) & 0o077:
            raise UplinkError("uplink key permissions must be 0600")
        if info.st_uid not in {0, os.geteuid()}:
            raise UplinkError("uplink key has an unexpected owner")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(path, flags)
        except OSError as exc:
            raise UplinkError(f"uplink key unavailable: {exc}") from exc
        try:
            with os.fdopen(fd, "r", encoding="ascii") as fh:
                lines = [line.strip() for line in fh.read().splitlines() if line.strip()]
        except (OSError, UnicodeDecodeError) as exc:
            raise UplinkError(f"uplink key unavailable: {exc}") from exc
        if not 1 <= len(lines) <= 2:
            raise UplinkError("uplink key file has an unexpected format")
        try:
            private = _key(lines[0], "PrivateKey")
            psk = _key(lines[1], "PresharedKey") if len(lines) == 2 else None
        except UplinkError as exc:
            raise UplinkError(str(exc)) from None
        return private, psk

    def read_private_key(self, name: str) -> str:
        return self.read_keys(name)[0]

    def list(self) -> list[dict]:
        data = self._load()
        rows = []
        for row in data["endpoints"].values():
            if isinstance(row, dict):
                clean = {k: v for k, v in row.items() if k != "country"}
                rows.append(clean)
        return sorted(rows, key=lambda row: row["name"])

    def selected(self) -> dict | None:
        data = self._load()
        row = data["endpoints"].get(data.get("selected") or "")
        return row

    def import_config(
        self,
        text: str,
        *,
        name: str,
        provider: str | None = None,
    ) -> UplinkEndpoint:
        if not NAME_RE.fullmatch(name):
            raise UplinkError(
                "name must be 1-32 characters: letters, digits, dot, dash, underscore"
            )
        parsed = parse_config(text)
        data = self._load()
        if name in data["endpoints"]:
            raise UplinkError(f"uplink {name} already exists; choose another name")
        if len(data["endpoints"]) >= MAX_ENDPOINTS:
            raise UplinkError(f"uplink profile limit reached ({MAX_ENDPOINTS})")
        self._write_key(
            name,
            parsed.pop("private_key"),
            parsed.pop("preshared_key", None),
        )
        record = UplinkEndpoint(
            name=name,
            provider=provider,
            imported_at=now_iso(),
            **parsed,
        ).public()
        data["endpoints"][name] = record
        if not data.get("selected"):
            data["selected"] = name
        self._save(data)
        return UplinkEndpoint(**record)

    def use(self, name: str) -> dict:
        data = self._load()
        if name not in data["endpoints"]:
            raise UplinkError(f"unknown uplink: {name}")
        data["selected"] = name
        self._save(data)
        return data["endpoints"][name]

    def clear_selected(self) -> None:
        data = self._load()
        if data.get("selected"):
            data["selected"] = None
            self._save(data)

    def remove(self, name: str) -> bool:
        data = self._load()
        if name not in data["endpoints"]:
            return False
        del data["endpoints"][name]
        if data.get("selected") == name:
            data["selected"] = None
        self._save(data)
        try:
            self._key_path(name).unlink()
        except OSError:
            pass
        return True

    def status(self) -> dict:
        data = self._load()
        selected = data["endpoints"].get(data.get("selected") or "")
        if isinstance(selected, dict):
            selected = {k: v for k, v in selected.items() if k != "country"}
        return {
            "selected": selected,
            "settings": data.get("settings", {}),
            "endpoints": self.list(),
            "index_mode": (
                oct(self.index.stat().st_mode & 0o777)
                if self.index.exists()
                else None
            ),
        }
