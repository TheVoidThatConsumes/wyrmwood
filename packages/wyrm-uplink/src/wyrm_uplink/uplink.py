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
from dataclasses import asdict, dataclass
from pathlib import Path

from wyrm.config import Config
from wyrm.util import now_iso, write_private_atomic

INDEX_NAME = "endpoints.json"
KEY_DIR = "keys"
MAX_ENDPOINTS = 100
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")
COUNTRIES_RE = re.compile(r"^[A-Za-z]{2}$")

_INTERFACE_KEYS = {
    "privatekey", "address", "dns", "mtu", "listenport", "fwmark", "table",
}
_PEER_KEYS = {"publickey", "allowedips", "endpoint", "persistentkeepalive"}
_FORBIDDEN = {"preup", "postup", "predown", "postdown", "saveconfig"}


class UplinkError(ValueError):
    pass


@dataclass
class UplinkEndpoint:
    name: str
    country: str | None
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
        if key == "presharedkey":
            raise UplinkError("PresharedKey is not supported yet")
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


class UplinkStore:
    def __init__(self, config: Config) -> None:
        self.base = Path(config.state_dir) / "uplink"
        self.index = self.base / INDEX_NAME
        self.keys = self.base / KEY_DIR

    def _load(self) -> dict:
        try:
            data = json.loads(self.index.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        if not isinstance(data, dict):
            data = {}
        data.setdefault("version", 1)
        data.setdefault("selected", None)
        data.setdefault("settings", {"selection": "sticky", "country": None})
        data.setdefault("endpoints", {})
        return data

    def _save(self, data: dict) -> None:
        write_private_atomic(
            self.index,
            (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        )

    def _key_path(self, name: str) -> Path:
        return self.keys / f"{name}.key"

    def _write_key(self, name: str, private_key: str) -> None:
        self.keys.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.keys, 0o700)
        write_private_atomic(self._key_path(name), (private_key + "\n").encode())

    def list(self) -> list[dict]:
        data = self._load()
        rows = list(data["endpoints"].values())
        return sorted(rows, key=lambda row: (row.get("country") or "zz", row["name"]))

    def selected(self) -> dict | None:
        data = self._load()
        row = data["endpoints"].get(data.get("selected") or "")
        return row

    def import_config(
        self,
        text: str,
        *,
        name: str,
        country: str | None = None,
        provider: str | None = None,
    ) -> UplinkEndpoint:
        if not NAME_RE.fullmatch(name):
            raise UplinkError(
                "name must be 1-32 characters: letters, digits, dot, dash, underscore"
            )
        country = country.upper() if country else None
        if country and not COUNTRIES_RE.fullmatch(country):
            raise UplinkError("country must be a two-letter code")
        parsed = parse_config(text)
        data = self._load()
        if name in data["endpoints"]:
            raise UplinkError(f"uplink {name} already exists; choose another name")
        if len(data["endpoints"]) >= MAX_ENDPOINTS:
            raise UplinkError(f"uplink profile limit reached ({MAX_ENDPOINTS})")
        self._write_key(name, parsed.pop("private_key"))
        record = UplinkEndpoint(
            name=name,
            country=country,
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

    def use_country(self, country: str) -> dict:
        country = country.upper()
        if not COUNTRIES_RE.fullmatch(country):
            raise UplinkError("country must be a two-letter code")
        data = self._load()
        candidates = sorted(
            (row for row in data["endpoints"].values() if row.get("country") == country),
            key=lambda row: row["name"],
        )
        if not candidates:
            raise UplinkError(f"no uplink endpoint tagged {country}")
        current = data["endpoints"].get(data.get("selected") or "")
        chosen = (
            current
            if current in candidates
            else candidates[0]
        )
        data["selected"] = chosen["name"]
        data["settings"]["country"] = country
        self._save(data)
        return chosen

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
        countries: dict[str, int] = {}
        for row in data["endpoints"].values():
            key = row.get("country") or "any"
            countries[key] = countries.get(key, 0) + 1
        return {
            "selected": selected,
            "settings": data.get("settings", {}),
            "counts_by_country": dict(sorted(countries.items())),
            "endpoints": self.list(),
            "index_mode": (
                oct(self.index.stat().st_mode & 0o777)
                if self.index.exists()
                else None
            ),
        }
