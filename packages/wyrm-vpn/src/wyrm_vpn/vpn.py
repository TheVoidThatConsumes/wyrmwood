"""WireGuard provider and peer lifecycle store.

Nothing here runs unless ``vpn.enabled=true`` and an operator explicitly calls
``wyrm vpn apply`` (or starts the opt-in unit). Apply uses explicit ``ip`` and
``wg`` operations only: no ``wg-quick``, routes, NAT, forwarding, DNS, or
default-interface changes. Firewall scoping (UDP listen_port to RFC1918) is
opt-in by the presence of an ``inet filter input`` chain and is always
comment-tagged so it can be removed idempotently.

Private keys are generated locally and written once to ``0600`` files inside a
``0700`` peer directory. They are never returned by the public API, printed,
placed in metadata, passed on a command line, or sent to Oculi. The WireGuard
config is fed to ``wg setconf`` over stdin, not argv.

Each peer also gets a 256-bit pre-shared key (``wg genpsk`` format), mixed into
the ChaCha20 key schedule as a post-quantum hedge until WireGuard v2. The PSK
lives only in the 0600 peer metadata and the rendered server/client configs;
it is excluded from ``Peer.to_dict()``, ``repr``, and CLI output.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import logging
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from wyrm.config import Config, StrongSwanConfig
from wyrm.contracts import public_key_fingerprint
from wyrm.wireguard_runtime import WireguardRuntimeError, ensure_wireguard

PEER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")
LAN_CLIENT_RANGES = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
LOG = logging.getLogger("wyrm_vpn.vpn")
VPN_CONNECTED_WITHIN_SECONDS = 180
# Runtime tmpfs for the rendered swanctl secrets conf (RAM only; cleared on
# reboot). The conf.d entry is a managed symlink to this file.
_RUN_SECRETS_DIR = Path("/run/wyrm")
# Sealed PSK/EAP credentials live here (systemd-creds ciphertext).
_SEALED_CRED_DIR = Path("/etc/credstore.encrypted")


class VpnError(ValueError):
    """Invalid VPN configuration or peer operation."""


class UnifiedVpnError(VpnError):
    """Failure while coordinating outbound uplink and downstream VPN."""


def apply_all(config: Config) -> dict:
    """Apply the enabled outbound uplink then the downstream VPN.

    Uplink first (devices need egress); downstream second. If downstream apply
    fails after an uplink was applied, tear the uplink back down before raising.
    """
    if not config.uplink.enabled and not config.vpn.enabled:
        raise UnifiedVpnError(
            "both VPN and uplink are disabled; set vpn.enabled or uplink.enabled"
        )
    uplink_result = None
    if config.uplink.enabled:
        from .engine import UplinkEngine
        from .store import UplinkError

        try:
            uplink_result = UplinkEngine(config).apply()
        except UplinkError as exc:
            raise UnifiedVpnError(f"uplink apply failed: {exc}") from exc
    vpn_result = None
    if config.vpn.enabled:
        try:
            vpn_result = get_provider(config).apply()
        except Exception as exc:
            if uplink_result is not None:
                from .engine import UplinkEngine

                try:
                    UplinkEngine(config).down()
                except Exception:
                    pass
            raise UnifiedVpnError(f"downstream VPN apply failed: {exc}") from exc
    return {"status": "applied", "vpn": vpn_result, "uplink": uplink_result}


def down_all(config: Config) -> dict:
    """Tear down downstream first, then outbound uplink; attempt both."""
    errors: list[str] = []
    vpn_result = None
    try:
        vpn_result = get_provider(config).down()
    except Exception as exc:
        errors.append(f"downstream VPN teardown failed: {exc}")
    uplink_result = None
    from .engine import UplinkEngine

    try:
        uplink_result = UplinkEngine(config).down()
    except Exception as exc:
        errors.append(f"uplink teardown failed: {exc}")
    if errors:
        raise UnifiedVpnError("; ".join(errors))
    return {"status": "down", "vpn": vpn_result, "uplink": uplink_result}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def generate_keypair() -> tuple[str, str]:
    """Return (private_key, public_key) as WireGuard base64 strings."""
    private = X25519PrivateKey.generate()
    private_raw = private.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_raw = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return _b64(private_raw), _b64(public_raw)


def generate_preshared_key() -> str:
    """Return a WireGuard pre-shared key (44-char base64, 32 random bytes)."""
    return _b64(os.urandom(32))


def _validate_name(name: str) -> str:
    if not isinstance(name, str) or not PEER_NAME_RE.fullmatch(name):
        raise VpnError(
            "peer name must be 1-32 characters: letters, digits, dot, underscore, "
            "or dash; it must start with a letter or digit"
        )
    return name


def _valid_key(value: str) -> bool:
    try:
        return len(base64.b64decode(value, validate=True)) == 32
    except (ValueError, TypeError):
        return False


def interface_state(name: str) -> tuple[bool, bool]:
    """Return (present, up) using sysfs; no subprocess or netlink access."""
    base = Path("/sys/class/net") / name
    try:
        if not base.exists():
            return False, False
        flags = int((base / "flags").read_text(encoding="ascii").strip(), 16)
    except OSError:
        return True, False
    return True, bool(flags & 1)


def _run(cmd: list[str], *, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    """Run one explicit command and convert failures into VpnError.

    ``input_text`` is never included in the error message. This is how the
    WireGuard private key reaches ``wg setconf`` without appearing in argv.
    """
    try:
        proc = subprocess.run(
            cmd,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=20,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise VpnError(f"{cmd[0]} failed: {exc}") from exc
    if proc.returncode != 0:
        # Never include stdout in errors: `wg show dump` can contain the server
        # private key if a command fails after producing partial output.
        detail = (proc.stderr or "").strip()
        raise VpnError(f"{cmd[0]} failed: {detail or 'exit ' + str(proc.returncode)}")
    return proc


def _is_wireguard_interface(ip: str, name: str) -> bool:
    proc = _run([ip, "-d", "link", "show", "dev", name])
    return "wireguard" in proc.stdout.lower()


def read_wg_peers(interface: str) -> dict[str, dict]:
    """Return live peer handshake state from ``wg show <interface> dump``.

    The first dump line carries the server private key; it is skipped and never
    returned. Only public keys, endpoints, allowed IPs, and handshake epochs
    leave this function.
    """
    wg = shutil.which("wg")
    if not wg:
        raise VpnError("wg is not installed")
    proc = _run([wg, "show", interface, "dump"])
    peers: dict[str, dict] = {}
    for line in proc.stdout.splitlines()[1:]:
        parts = line.split("\t")
        if len(parts) < 8:
            continue
        public_key = parts[0]
        endpoint = None if parts[2] in {"", "(none)"} else parts[2]
        allowed = [ip for ip in parts[3].split(",") if ip]
        try:
            handshake = int(parts[4] or 0)
        except ValueError:
            handshake = 0
        peers[public_key] = {
            "endpoint": endpoint,
            "allowed_ips": allowed,
            "latest_handshake": handshake,
        }
    return peers


@dataclass(frozen=True)
class Peer:
    """Public peer record. Secret material is kept out of the public shape."""

    name: str
    public_key: str
    allowed_ips: tuple[str, ...]
    created_at: str
    revoked_at: str | None = None
    preshared_key: str | None = field(default=None, repr=False)

    @property
    def active(self) -> bool:
        return self.revoked_at is None

    @property
    def fingerprint(self) -> str:
        return public_key_fingerprint(self.public_key)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "public_key": self.public_key,
            "public_key_fingerprint": self.fingerprint,
            "allowed_ips": list(self.allowed_ips),
            "created_at": self.created_at,
            "revoked_at": self.revoked_at,
            "active": self.active,
        }


class WireGuardPeerStore:
    """Filesystem peer store; no network or system calls."""

    def __init__(self, peer_dir: str | os.PathLike[str], subnet: str) -> None:
        self.peer_dir = Path(peer_dir)
        try:
            self.subnet = ipaddress.ip_interface(subnet)
        except (TypeError, ValueError) as exc:
            raise VpnError(f"invalid VPN subnet: {subnet}") from exc

    def _ensure_dir(self) -> None:
        path = self.peer_dir
        if path.is_symlink():
            raise VpnError(f"peer directory must not be a symlink: {path}")
        if path.exists():
            if not path.is_dir():
                raise VpnError(f"peer path is not a directory: {path}")
            mode = stat.S_IMODE(path.stat().st_mode)
            if mode & 0o077:
                raise VpnError(
                    f"peer directory is not private ({mode:04o}): {path}; "
                    "chmod 0700"
                )
            return
        path.mkdir(parents=True, mode=0o700)
        os.chmod(path, 0o700)

    def _key_path(self, name: str) -> Path:
        return self.peer_dir / f"{name}.key"

    def _meta_path(self, name: str) -> Path:
        return self.peer_dir / f"{name}.json"

    def _write_private_key(self, name: str, private_key: str) -> Path:
        path = self._key_path(name)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(path, flags, 0o600)
        except FileExistsError as exc:
            raise VpnError(f"private key already exists for peer {name}") from exc
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as fh:
                fh.write(private_key)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                path.unlink()
            except OSError:
                pass
            raise
        return path

    def _write_meta(self, peer: Peer) -> None:
        path = self._meta_path(peer.name)
        # Peer.to_dict() is the public/API shape and excludes secrets; the
        # on-disk record needs the PSK to render server and client configs.
        record = peer.to_dict()
        if peer.preshared_key is not None:
            record["preshared_key"] = peer.preshared_key
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.peer_dir),
            prefix=f".{peer.name}.",
            suffix=".tmp",
        )
        tmp = Path(tmp_name)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(record, fh, indent=2, sort_keys=True)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
            os.chmod(path, 0o600)
        except Exception:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise

    def _load_meta(self, path: Path) -> Peer:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise VpnError(f"cannot read peer metadata {path}: {exc}") from exc
        if not isinstance(data, dict):
            raise VpnError(f"invalid peer metadata: {path}")
        name = data.get("name")
        public_key = data.get("public_key")
        allowed = data.get("allowed_ips")
        created = data.get("created_at")
        if (
            not isinstance(name, str)
            or not isinstance(public_key, str)
            or not public_key
            or not isinstance(allowed, list)
            or not all(isinstance(ip, str) for ip in allowed)
            or not isinstance(created, str)
        ):
            raise VpnError(f"invalid peer metadata: {path}")
        revoked = data.get("revoked_at")
        if revoked is not None and not isinstance(revoked, str):
            raise VpnError(f"invalid peer metadata: {path}")
        preshared_key = data.get("preshared_key")
        if preshared_key is not None and not isinstance(preshared_key, str):
            raise VpnError(f"invalid peer metadata: {path}")
        return Peer(
            name=name,
            public_key=public_key,
            allowed_ips=tuple(allowed),
            created_at=created,
            revoked_at=revoked,
            preshared_key=preshared_key,
        )

    def _iter_peers(self) -> tuple[list[Peer], int]:
        if not self.peer_dir.exists():
            return [], 0
        peers: list[Peer] = []
        errors = 0
        for path in sorted(self.peer_dir.glob("*.json")):
            if path.name.startswith("."):
                continue
            try:
                peers.append(self._load_meta(path))
            except VpnError:
                errors += 1
        peers.sort(key=lambda peer: peer.name)
        return peers, errors

    def list_peers(self, include_revoked: bool = False) -> list[Peer]:
        peers, errors = self._iter_peers()
        if errors:
            raise VpnError(f"{errors} invalid peer metadata file(s) in {self.peer_dir}")
        if include_revoked:
            return peers
        return [peer for peer in peers if peer.active]

    def get(self, name: str) -> Peer | None:
        _validate_name(name)
        path = self._meta_path(name)
        if not path.exists():
            return None
        return self._load_meta(path)

    def _normalize_allowed(self, allowed_ips: Iterable[str]) -> list[str]:
        normalized: list[str] = []
        for value in allowed_ips:
            try:
                network = ipaddress.ip_network(value, strict=False)
            except (TypeError, ValueError) as exc:
                raise VpnError(f"invalid allowed IP/CIDR: {value!r}") from exc
            text = str(network)
            if text not in normalized:
                normalized.append(text)
        if not normalized:
            raise VpnError("at least one allowed IP/CIDR is required")
        return normalized

    def _next_allowed_ip(self) -> str:
        if self.subnet.network.version != 4:
            raise VpnError("automatic peer address allocation requires an IPv4 subnet")
        used_networks: list[ipaddress.IPv4Network] = []
        used_addresses: set[ipaddress.IPv4Address] = set()
        try:
            peers = self.list_peers(include_revoked=False)
        except VpnError:
            peers = []
        for peer in peers:
            for cidr in peer.allowed_ips:
                try:
                    network = ipaddress.ip_network(cidr, strict=False)
                    address = ipaddress.ip_interface(cidr).ip
                except ValueError:
                    continue
                used_networks.append(network)
                used_addresses.add(address)
        server_ip = self.subnet.ip
        for host in self.subnet.network.hosts():
            if host == server_ip or host in used_addresses:
                continue
            if any(host in network for network in used_networks):
                continue
            return f"{host}/{host.max_prefixlen}"
        raise VpnError(f"no free peer addresses in {self.subnet.network}")

    def add_peer(
        self,
        name: str,
        allowed_ips: Iterable[str] | None = None,
        public_key: str | None = None,
        preshared_key: str | None = None,
        generate_psk: bool = True,
    ) -> tuple[Peer, bool]:
        """Create a peer once. Returns (peer, created).

        Re-adding an active peer is idempotent and never regenerates its keys.
        A revoked name is not silently reactivated; choose a new name.

        When ``public_key`` is supplied (client-generated key, 32-byte
        base64), no private key is created or stored on this host — the
        recommended posture: the client generates its own keypair and only
        the public key crosses to the concentrator.

        A 256-bit WireGuard pre-shared key is generated unless ``generate_psk``
        is false or an explicit ``preshared_key`` is supplied. It is mixed into
        the tunnel's ChaCha20 key schedule as a post-quantum hedge.
        """
        _validate_name(name)
        if public_key is not None:
            if not isinstance(public_key, str) or not _valid_key(public_key):
                raise VpnError(
                    "public_key must be a valid WireGuard public key "
                    "(44-char base64, 32 bytes)"
                )
        self._ensure_dir()
        existing_path = self._meta_path(name)
        if existing_path.exists():
            existing = self._load_meta(existing_path)
            if existing.revoked_at is not None:
                raise VpnError(f"peer {name} is revoked; choose a new peer name")
            return existing, False

        if preshared_key is not None:
            if not isinstance(preshared_key, str) or not _valid_key(preshared_key):
                raise VpnError(
                    "preshared_key must be a valid WireGuard key "
                    "(44-char base64, 32 bytes)"
                )
        elif generate_psk:
            preshared_key = generate_preshared_key()

        allocated = (
            self._normalize_allowed(allowed_ips)
            if allowed_ips is not None
            else [self._next_allowed_ip()]
        )
        if public_key is not None:
            peer = Peer(
                name=name,
                public_key=public_key,
                allowed_ips=tuple(allocated),
                created_at=_now_iso(),
                preshared_key=preshared_key,
            )
            self._write_meta(peer)
            return peer, True
        private_key, generated_public = generate_keypair()
        peer = Peer(
            name=name,
            public_key=generated_public,
            allowed_ips=tuple(allocated),
            created_at=_now_iso(),
            preshared_key=preshared_key,
        )
        key_path = self._write_private_key(name, private_key)
        try:
            self._write_meta(peer)
        except Exception:
            try:
                key_path.unlink()
            except OSError:
                pass
            raise
        return peer, True

    def revoke_peer(self, name: str) -> tuple[Peer | None, bool]:
        """Revoke an active peer and delete its private key.

        Returns (peer, changed). Missing/already-revoked peers are not errors,
        which makes repeated apply/revoke operations idempotent.
        """
        _validate_name(name)
        path = self._meta_path(name)
        if not path.exists():
            return None, False
        peer = self._load_meta(path)
        if peer.revoked_at is not None:
            return peer, False
        revoked = Peer(
            name=peer.name,
            public_key=peer.public_key,
            allowed_ips=peer.allowed_ips,
            created_at=peer.created_at,
            revoked_at=_now_iso(),
            preshared_key=peer.preshared_key,
        )
        self._write_meta(revoked)
        key_path = self._key_path(name)
        try:
            key_path.unlink()
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise VpnError(f"peer revoked but private key could not be removed: {exc}") from exc
        return revoked, True


class VpnProvider:
    """Provider interface. WireGuard is the only implementation in M3."""

    engine = "wireguard"

    def __init__(self, config: Config) -> None:
        self.config = config
        self.store = WireGuardPeerStore(config.vpn.peer_dir, config.vpn.address)

    def status(self) -> dict:
        raise NotImplementedError

    def add_peer(
        self,
        name: str,
        allowed_ips: Iterable[str] | None = None,
        public_key: str | None = None,
        preshared_key: str | None = None,
        generate_psk: bool = True,
    ) -> tuple[Peer, bool]:
        raise NotImplementedError

    def list_peers(self, include_revoked: bool = False) -> list[Peer]:
        raise NotImplementedError

    def revoke_peer(self, name: str) -> tuple[Peer | None, bool]:
        raise NotImplementedError

    def apply(self) -> dict:
        raise NotImplementedError

    def down(self) -> dict:
        raise NotImplementedError


class WireGuardProvider(VpnProvider):
    engine = "wireguard"

    def status(self) -> dict:
        cfg = self.config.vpn
        peers, errors = self.store._iter_peers()
        active = [peer for peer in peers if peer.active]
        revoked = len(peers) - len(active)
        present, up = interface_state(cfg.interface)
        peer_dir_mode = None
        peer_dir_secure = False
        if self.store.peer_dir.exists():
            try:
                peer_dir_mode = stat.S_IMODE(self.store.peer_dir.stat().st_mode)
                peer_dir_secure = not (peer_dir_mode & 0o077)
            except OSError:
                pass
        server_key = Path(cfg.private_key_file)
        if not cfg.enabled:
            state = "disabled"
        elif up:
            state = "up"
        else:
            state = "down"
        return {
            "enabled": cfg.enabled,
            "provider": self.engine,
            "engine": self.engine,
            "interface": cfg.interface,
            "address": cfg.address,
            "listen_port": cfg.listen_port,
            "state": state,
            "listening": up,
            "applied": present,
            "apply_supported": True,
            "interface_present": present,
            "interface_up": up,
            "leftover": (not cfg.enabled) and present,
            "wg_available": shutil.which("wg") is not None,
            "server_key_present": server_key.exists(),
            "server_key_mode": (
                stat.S_IMODE(server_key.stat().st_mode) if server_key.exists() else None
            ),
            "peer_dir": str(self.store.peer_dir),
            "peer_dir_mode": peer_dir_mode,
            "peer_dir_secure": peer_dir_secure,
            "peer_count": len(peers),
            "active_peer_count": len(active),
            "revoked_peer_count": revoked,
            "metadata_errors": errors,
        }

    def _ensure_server_key(self) -> tuple[str, bool]:
        cfg = self.config.vpn
        path = Path(cfg.private_key_file)
        if path.exists():
            mode = stat.S_IMODE(path.stat().st_mode)
            if mode & 0o077:
                raise VpnError(
                    f"server private key permissions are too open ({mode:04o}): {path}; "
                    "chmod 0600"
                )
            key = path.read_text(encoding="ascii").strip()
            if not _valid_key(key):
                raise VpnError(f"server private key is not a valid WireGuard key: {path}")
            return key, False

        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        private_key, _ = generate_keypair()
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            fd = os.open(path, flags, 0o600)
        except FileExistsError:
            # Another apply won the race; use the key it wrote.
            return self._ensure_server_key()
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as fh:
                fh.write(private_key)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                path.unlink()
            except OSError:
                pass
            raise
        os.chmod(path, 0o600)
        return private_key, True

    def _render_config(self, server_key: str, peers: Iterable[Peer]) -> str:
        cfg = self.config.vpn
        lines = [
            "[Interface]",
            f"PrivateKey = {server_key}",
            f"ListenPort = {cfg.listen_port}",
            "",
        ]
        for peer in peers:
            if not peer.active:
                continue
            lines.append("[Peer]")
            lines.append(f"PublicKey = {peer.public_key}")
            if peer.preshared_key:
                lines.append(f"PresharedKey = {peer.preshared_key}")
            if peer.allowed_ips:
                lines.append("AllowedIPs = " + ", ".join(peer.allowed_ips))
            lines.append("")
        return "\n".join(lines)

    def apply(self) -> dict:
        cfg = self.config.vpn
        if not cfg.enabled:
            raise VpnError("VPN is disabled; set vpn.enabled=true first")
        if os.geteuid() != 0:
            raise VpnError("vpn apply requires root (CAP_NET_ADMIN)")
        try:
            runtime = ensure_wireguard(install=True)
        except WireguardRuntimeError as exc:
            raise VpnError(
                f"vpn apply requires a working WireGuard runtime: {exc}"
            ) from exc
        wg = runtime.get("wg") or shutil.which("wg")
        ip = shutil.which("ip")
        if not wg or not ip:
            raise VpnError(
                "vpn apply requires wireguard-tools (wg) and iproute2 (ip); "
                "install them or keep vpn.enabled=false"
            )

        self.store._ensure_dir()
        server_key, key_generated = self._ensure_server_key()
        peers = self.store.list_peers()
        present, _ = interface_state(cfg.interface)
        created = False
        try:
            if present:
                if not _is_wireguard_interface(ip, cfg.interface):
                    raise VpnError(
                        f"refusing to apply: {cfg.interface} exists and is not a WireGuard interface"
                    )
            else:
                _run([ip, "link", "add", "dev", cfg.interface, "type", "wireguard"])
                created = True
            # Connected-subnet address only. No route, NAT, forwarding, DNS, or
            # firewall commands are issued.
            _run([ip, "addr", "replace", cfg.address, "dev", cfg.interface])
            _run(
                [wg, "setconf", cfg.interface, "/dev/stdin"],
                input_text=self._render_config(server_key, peers),
            )
            _run([ip, "link", "set", "dev", cfg.interface, "up"])
        except Exception:
            if created:
                try:
                    subprocess.run(
                        [ip, "link", "del", "dev", cfg.interface],
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                except Exception:
                    pass
            raise

        nat = apply_nat(self.config) if cfg.nat else None
        firewall = None
        try:
            firewall = _apply_wireguard_firewall(self.config)
        except VpnError as exc:
            LOG.warning("wireguard firewall not applied: %s", exc)
            firewall = f"error: {exc}"

        return {
            "status": "applied",
            "engine": self.engine,
            "interface": cfg.interface,
            "address": cfg.address,
            "listen_port": cfg.listen_port,
            "peers": len(peers),
            "created_interface": created,
            "server_key_generated": key_generated,
            "nat": nat,
            "firewall": firewall,
        }

    def down(self) -> dict:
        cfg = self.config.vpn
        if os.geteuid() != 0:
            raise VpnError("vpn down requires root (CAP_NET_ADMIN)")
        ip = shutil.which("ip")
        if not ip:
            raise VpnError("vpn down requires iproute2 (ip)")
        present, _ = interface_state(cfg.interface)
        if not present:
            return {"status": "absent", "interface": cfg.interface}
        if not _is_wireguard_interface(ip, cfg.interface):
            raise VpnError(
                f"refusing to delete {cfg.interface}: it is not a WireGuard interface"
            )
        _run([ip, "link", "del", "dev", cfg.interface])
        try:
            _nft_delete_commented("inet", "filter", "input", "wyrm-wireguard")
        except VpnError:
            pass
        return {"status": "down", "interface": cfg.interface}

    def add_peer(
        self,
        name: str,
        allowed_ips: Iterable[str] | None = None,
        public_key: str | None = None,
        preshared_key: str | None = None,
        generate_psk: bool = True,
    ) -> tuple[Peer, bool]:
        return self.store.add_peer(
            name,
            allowed_ips,
            public_key,
            preshared_key=preshared_key,
            generate_psk=generate_psk,
        )

    def list_peers(self, include_revoked: bool = False) -> list[Peer]:
        return self.store.list_peers(include_revoked=include_revoked)

    def revoke_peer(self, name: str) -> tuple[Peer | None, bool]:
        peer, changed = self.store.revoke_peer(name)
        if changed and peer is not None:
            # Revocation must reach the kernel, not just disk: remove the peer
            # from the live interface so a client holding its issued key+PSK
            # stops authenticating immediately. If the interface is absent
            # there is nothing to remove and the next apply() excludes it.
            self._remove_from_interface(peer.public_key)
        return peer, changed

    def _remove_from_interface(self, public_key: str) -> None:
        cfg = self.config.vpn
        wg = shutil.which("wg")
        if not wg:
            return
        present, _ = interface_state(cfg.interface)
        if not present:
            return
        try:
            _run([wg, "set", cfg.interface, "peer", public_key, "remove"])
        except VpnError as exc:
            LOG.warning(
                "peer revoked but not removed from %s: %s", cfg.interface, exc
            )


def _secret_status(path: str | None) -> dict:
    if not path:
        return {"present": False, "mode": None, "secure": False}
    try:
        st = os.lstat(path)
    except OSError:
        return {"present": False, "mode": None, "secure": False}
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return {"present": False, "mode": None, "secure": False}
    mode = stat.S_IMODE(st.st_mode)
    return {"present": True, "mode": mode, "secure": not (mode & 0o077)}


class StrongSwanPeerStore(WireGuardPeerStore):
    """Peer records for strongSwan.

    IPsec has no WireGuard-style raw public keys: a peer's identity is its
    certificate. Wyrmwood manages the records (name, key reference, allowed
    IPs, revocation); certificate provisioning stays with the trust plane
    (internal CA). A client-supplied key reference is required — Wyrmwood
    never generates IPsec private material.
    """

    def add_peer(
        self,
        name: str,
        allowed_ips: Iterable[str] | None = None,
        public_key: str | None = None,
        preshared_key: str | None = None,
        generate_psk: bool = True,
    ) -> tuple[Peer, bool]:
        if public_key is None:
            raise VpnError(
                "strongSwan peers require --public-key (the client's key "
                "reference); Wyrmwood never generates IPsec private keys"
            )
        # A WireGuard PSK is meaningless for IPsec; never mint one here.
        return super().add_peer(
            name,
            allowed_ips,
            public_key=public_key,
            preshared_key=None,
            generate_psk=False,
        )


class StrongSwanProvider(VpnProvider):
    """strongSwan provider.

    M6.2.1 renders an explicit Wyrm-owned connection file and invokes
    ``swanctl`` only from the explicit apply/down commands. It never starts or
    enables a daemon, writes routes, or touches unrelated charon config.
    """

    engine = "strongswan"
    marker = "# managed-by: wyrm"

    def __init__(self, config: Config) -> None:
        self.config = config
        self.store = StrongSwanPeerStore(config.vpn.peer_dir, config.vpn.address)

    def _config_path(self) -> Path:
        return Path(self.config.vpn.strongswan.config_dir) / "wyrm.conf"

    def _secrets_path(self) -> Path:
        return Path(self.config.vpn.strongswan.config_dir) / "wyrm-secrets.conf"

    def _resolve_psk_secret(self) -> str:
        """Resolve the PSK/EAP secret without ever printing it.

        Order: $CREDENTIALS_DIRECTORY (systemd, ramfs), sealed credential via
        systemd-creds decrypt, legacy psk_file/eap_password_file.
        """
        strong = self.config.vpn.strongswan
        creds_dir = os.environ.get("CREDENTIALS_DIRECTORY")
        if strong.psk_credential and creds_dir:
            cred_file = Path(creds_dir) / strong.psk_credential
            if cred_file.is_file():
                return cred_file.read_text(encoding="utf-8").strip()
        if strong.psk_credential:
            creds = shutil.which("systemd-creds")
            sealed = _SEALED_CRED_DIR / f"{strong.psk_credential}.cred"
            if creds and sealed.is_file():
                proc = subprocess.run(
                    [
                        creds,
                        "decrypt",
                        "--no-ask-password",
                        f"--name={strong.psk_credential}",
                        str(sealed),
                        "-",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    return proc.stdout.strip()
                raise VpnError("cannot decrypt the sealed PSK credential")
            raise VpnError(
                f"sealed PSK credential {strong.psk_credential} is not available"
            )
        secret_file = (
            strong.eap_password_file
            if strong.eap_username
            else strong.psk_file
        )
        if not secret_file:
            raise VpnError("no PSK/EAP secret configured")
        try:
            return Path(secret_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise VpnError(f"cannot read secret file: {exc}") from exc

    def _write_secrets(self, secret: str) -> tuple[bool, Path | None]:
        """Render the swanctl secrets conf.

        Prefers a tmpfs target (/run/wyrm) exposed through a managed symlink
        in conf.d so the plaintext never touches persistent storage. Falls
        back to a 0600 managed file when /run is unavailable.
        """
        content = self.render_secrets(secret)
        secrets_path = self._secrets_path()
        target = _RUN_SECRETS_DIR / "wyrm-secrets.conf"
        try:
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(
                dir=str(target.parent), prefix=".wyrm.", suffix=".tmp"
            )
            tmp = Path(tmp_name)
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(content)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp, target)
                os.chmod(target, 0o600)
            except Exception:
                try:
                    tmp.unlink()
                except OSError:
                    pass
                raise
            had_previous = secrets_path.exists() or secrets_path.is_symlink()
            backup = None
            if had_previous and not secrets_path.is_symlink():
                try:
                    first = secrets_path.read_text(encoding="utf-8").splitlines()[0]
                except (OSError, IndexError):
                    first = ""
                if first != self.marker:
                    raise VpnError(f"refusing to overwrite a non-Wyrm file: {secrets_path}")
                backup = Path(self.config.state_dir) / f"{secrets_path.name}.bak"
                backup.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(secrets_path, backup)
                os.chmod(backup, 0o600)
            secrets_path.unlink(missing_ok=True)
            secrets_path.symlink_to(target)
            return had_previous, backup
        except VpnError:
            raise
        except OSError:
            return self._write_managed(secrets_path, content)

    def render_config(self, peers: Iterable[Peer] | None = None) -> str:
        strong = self.config.vpn.strongswan
        if peers is None:
            peers = self.store.list_peers()
        if strong.eap_username:
            return self._render_eap_road_warrior(strong)
        if (
            not strong.private_key_file
            and not strong.certificate_file
            and not strong.remote_gateway
        ):
            # PSK road-warrior mode, including per-device PSKs. A global PSK is
            # optional; the root profile-sync timer owns per-device secrets.
            return self._render_psk_road_warrior(strong)
        lines = [
            self.marker,
            "connections {",
            f"    {strong.connection} {{",
            "        version = 2",
            f"        remote_addrs = {strong.remote_gateway}",
            f"        proposals = {strong.ike_proposal}",
            "        unique = replace",
            "        mobike = no",
            "        dpd_delay = 30s",
        ]
        auth = "psk" if (strong.psk_file or strong.psk_credential) else "pubkey"
        lines.append("        local {")
        lines.append(f"            auth = {auth}")
        if strong.certificate_file:
            lines.append(f"            certs = {strong.certificate_file}")
        lines.append("        }")
        lines.append("        remote {")
        lines.append(f"            auth = {auth}")
        if strong.ca_file:
            lines.append(f"            cacerts = {strong.ca_file}")
        lines.append("        }")
        lines.append("        children {")
        lines.append(f"            {strong.connection} {{")
        lines.append(f"                local_ts = {', '.join(strong.local_ts)}")
        lines.append(f"                remote_ts = {', '.join(strong.remote_ts)}")
        lines.append(f"                esp_proposals = {strong.esp_proposal}")
        lines.append("                policies = no")
        lines.append("                start_action = start")
        lines.append("                dpd_action = clear")
        lines.append("            }")
        lines.append("        }")
        lines.append("    }")
        for peer in sorted(peers, key=lambda p: p.name):
            if not peer.active:
                continue
            conn = f"{strong.connection}-{peer.name}"
            lines.append(f"    {conn} {{")
            lines.append("        version = 2")
            lines.append("        remote_addrs = %any")
            lines.append(f"        proposals = {strong.ike_proposal}")
            lines.append("        unique = replace")
            lines.append("        mobike = no")
            lines.append("        dpd_delay = 30s")
            lines.append("        local {")
            lines.append("            auth = pubkey")
            if strong.certificate_file:
                lines.append(f"            certs = {strong.certificate_file}")
            lines.append("        }")
            lines.append("        remote {")
            lines.append("            auth = pubkey")
            lines.append("        }")
            lines.append("        children {")
            lines.append(f"            {conn} {{")
            lines.append(
                f"                local_ts = {', '.join(strong.local_ts or ['dynamic'])}"
            )
            lines.append(f"                remote_ts = {', '.join(peer.allowed_ips)}")
            lines.append(f"                esp_proposals = {strong.esp_proposal}")
            lines.append("                policies = no")
            lines.append("                start_action = start")
            lines.append("                dpd_action = clear")
            lines.append("            }")
            lines.append("        }")
            lines.append("    }")
        lines.append("}")
        lines.append("")
        lines.append("# Secret material is loaded from validated 0600 files;")
        lines.append("# no secret contents or file paths are embedded here.")
        lines.append("# Peer connections use pubkey auth: certificates must be")
        lines.append("# provisioned via the trust plane (internal CA).")
        return "\n".join(lines) + "\n"

    def _render_eap_road_warrior(self, strong: StrongSwanConfig) -> str:
        """Connection for phones using the BUILT-IN IKEv2 client (no app):
        username/password via EAP-MSCHAPv2, server auth by certificate, and
        a virtual-IP pool for clients."""
        lines = [
            self.marker,
            "connections {",
            f"    {strong.connection} {{",
            "        version = 2",
            "        remote_addrs = %any",
            f"        proposals = {strong.ike_proposal}",
            "        unique = replace",
            "        mobike = yes",
            "        dpd_delay = 30s",
            "        pools = wyrm-road-warriors",
            "        local {",
            "            auth = pubkey",
            f"            certs = {strong.certificate_file}",
            "        }",
            "        remote {",
            "            auth = eap-mschapv2",
            f"            id = {strong.eap_username}",
            "        }",
            "        children {",
            f"            {strong.connection} {{",
            "                local_ts = 0.0.0.0/0",
            "                remote_ts = dynamic",
            f"                esp_proposals = {strong.esp_proposal}",
            *(
                [
                    f"                if_id_in = {strong.xfrm_if_id}",
                    f"                if_id_out = {strong.xfrm_if_id}",
                ]
                if strong.xfrm_if_id
                else []
            ),
            "                start_action = trap",
            "            }",
            "        }",
            "    }",
            "}",
            "",
            "pools {",
            "    wyrm-road-warriors {",
            f"        addrs = {strong.eap_pool}",
            "    }",
            "}",
            "",
            "authorities { }",
            "",
        ]
        return "\n".join(lines) + "\n"

    def _render_psk_road_warrior(self, strong: StrongSwanConfig) -> str:
        """Connection for the built-in Android/iOS "IKEv2/IPsec PSK" client:
        no certificates, no app — just server address + PSK + identifier."""
        lines = [
            self.marker,
            "connections {",
            f"    {strong.connection} {{",
            "        version = 2",
            "        remote_addrs = %any",
            f"        proposals = {strong.ike_proposal}",
            "        unique = replace",
            "        mobike = yes",
            "        dpd_delay = 30s",
            "        pools = wyrm-road-warriors",
            "        local {",
            # No explicit local id: built-in clients (Android) derive the
            # server identity from the address, so IDr = the server IP must
            # match; an explicit id here rejects every such client.
            "            auth = psk",
            "        }",
            "        remote {",
            "            auth = psk",
            "        }",
            "        children {",
            f"            {strong.connection} {{",
            "                local_ts = 0.0.0.0/0",
            "                remote_ts = dynamic",
            f"                esp_proposals = {strong.esp_proposal}",
            *(
                [
                    f"                if_id_in = {strong.xfrm_if_id}",
                    f"                if_id_out = {strong.xfrm_if_id}",
                ]
                if strong.xfrm_if_id
                else []
            ),
            "                start_action = trap",
            "            }",
            "        }",
            "    }",
            "}",
            "",
            "pools {",
            "    wyrm-road-warriors {",
            f"        addrs = {strong.eap_pool}",
            "    }",
            "}",
            "",
            "authorities { }",
            "",
        ]
        return "\n".join(lines) + "\n"

    def render_secrets(self, password: str) -> str:
        """swanctl secrets conf for EAP or PSK (0600, wyrm-managed).

        For PSK the id is %any: every client sharing the pre-shared key
        matches it (the built-in client's identifier field is arbitrary).
        """
        strong = self.config.vpn.strongswan
        if strong.eap_username:
            escaped = password.replace("\\", "\\\\").replace('"', '\\"')
            return (
                f"{self.marker}\n"
                "secrets {\n"
                "    eap-wyrm {\n"
                f"        id = {strong.eap_username}\n"
                f'        secret = "{escaped}"\n'
                "    }\n"
                "}\n"
            )
        escaped = password.replace("\\", "\\\\").replace('"', '\\"')
        # Canonical wildcard PSK: an ike-… section with NO id matches any
        # client identity (Android's identifier field can be anything).
        return (
            f"{self.marker}\n"
            "secrets {\n"
            "    ike-wyrm {\n"
            f'        secret = "{escaped}"\n'
            "    }\n"
            "}\n"
        )

    def _write_managed(self, path: Path, content: str) -> tuple[bool, Path | None]:
        """Write a wyrm-managed file in config_dir with marker/backup logic.

        Returns (had_previous, backup). Refuses to overwrite non-wyrm files.
        """
        if path.is_symlink():
            raise VpnError(f"refusing to write a symlinked wyrm file: {path}")
        backup = None
        had_previous = path.exists()
        if had_previous:
            try:
                first = path.read_text(encoding="utf-8").splitlines()[0]
            except (OSError, IndexError):
                first = ""
            if first != self.marker:
                raise VpnError(f"refusing to overwrite a non-Wyrm file: {path}")
            backup = Path(self.config.state_dir) / f"{path.name}.bak"
            backup.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, backup)
            os.chmod(backup, 0o600)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(path.parent), prefix=".wyrm.", suffix=".tmp"
        )
        tmp = Path(tmp_name)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
            os.chmod(path, 0o600)
        except Exception:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise
        return had_previous, backup

    def _charon_ready(self) -> bool:
        """Is the strongSwan daemon running (VICI socket up)?"""
        if Path("/var/run/charon.vici").exists():
            return True
        if shutil.which("systemctl"):
            try:
                proc = subprocess.run(
                    ["systemctl", "is-active", "strongswan.service"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                return proc.stdout.strip() == "active"
            except (OSError, subprocess.TimeoutExpired):
                pass
        return False

    def _ensure_xfrmi(self) -> str | None:
        """Create/raise the xfrmi<id> netdev and route the VIP pool to it.

        Route-based mode: the official strongSwan recipe is
        ``ip link add xfrmiN type xfrm if_id N`` (the netdev kind is
        ``xfrm``; iproute2 does not accept ``type xfrmi``), then a route
        for the VIP pool. XFRM policies are still installed by charon —
        the interface does not replace them.
        """
        strong = self.config.vpn.strongswan
        if_id = strong.xfrm_if_id
        if not if_id:
            return None
        ip = shutil.which("ip")
        if not ip:
            raise VpnError("iproute2 is required for vpn.strongswan.xfrm_if_id")
        name = f"xfrmi{if_id}"
        self._xfrmi_created = False
        probe = subprocess.run(
            [ip, "link", "show", name], capture_output=True, text=True, timeout=10
        )
        if probe.returncode != 0:
            _run([ip, "link", "add", name, "type", "xfrm", "if_id", str(if_id)])
            self._xfrmi_created = True
        _run([ip, "link", "set", name, "mtu", "1360", "up"])
        # Loose reverse-path filtering: the VIP pool is routed via the xfrm
        # netdev; strict rp_filter can reject the decrypted return direction
        # on distros that default it to 1.
        try:
            Path(f"/proc/sys/net/ipv4/conf/{name}/rp_filter").write_text(
                "2\n", encoding="ascii"
            )
        except OSError:
            pass
        try:
            pool = str(ipaddress.ip_network(strong.eap_pool, strict=False))
        except (TypeError, ValueError) as exc:
            raise VpnError(f"invalid eap_pool for xfrmi routing: {exc}") from exc
        _run([ip, "route", "replace", pool, "dev", name])
        return name

    def _remove_xfrmi(self) -> None:
        """Remove our xfrm netdev (and its connected route) on vpn down."""
        strong = self.config.vpn.strongswan
        if not strong.xfrm_if_id:
            return
        ip = shutil.which("ip")
        if not ip:
            return
        name = f"xfrmi{strong.xfrm_if_id}"
        probe = subprocess.run(
            [ip, "-d", "link", "show", name],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if probe.returncode != 0 or "xfrm" not in probe.stdout:
            return
        subprocess.run(
            [ip, "link", "del", name],
            capture_output=True,
            text=True,
            timeout=10,
        )

    def _run_swanctl(self, args: list[str]) -> None:
        swanctl = shutil.which("swanctl")
        if not swanctl:
            raise VpnError(
                "strongSwan swanctl is not installed; install strongSwan-tools "
                "or keep vpn.enabled=false"
            )
        try:
            proc = subprocess.run(
                [swanctl, *args],
                capture_output=True,
                text=True,
                timeout=30,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise VpnError(f"swanctl invocation failed: {type(exc).__name__}") from exc
        if proc.returncode != 0:
            # strongSwan diagnostics can echo secret values or secret file
            # paths, so redact them before surfacing the parse error.
            detail = (proc.stderr or "").strip() or f"(no stderr; exit {proc.returncode})"
            secret_paths = {
                str(path)
                for path in (
                    self.config.vpn.strongswan.psk_file,
                    self.config.vpn.strongswan.eap_password_file,
                    self.config.vpn.strongswan.private_key_file,
                )
                if path
            }
            redacted: list[str] = []
            for line in detail.splitlines():
                if "secret" in line.lower():
                    continue
                for path in secret_paths:
                    line = line.replace(path, "<secret-file>")
                redacted.append(line)
            raise VpnError(
                f"swanctl {args[0]} failed (exit {proc.returncode}): "
                + "\n".join(redacted)[:2000]
            )

    def apply(self) -> dict:
        cfg = self.config.vpn
        if not cfg.enabled or cfg.provider != "strongswan":
            raise VpnError(
                "strongSwan apply requires vpn.enabled=true and provider=strongswan"
            )
        if os.geteuid() != 0:
            raise VpnError("strongSwan apply requires root")
        self.config.validate()
        if not shutil.which("swanctl"):
            raise VpnError(
                "strongSwan swanctl is not installed; install strongSwan-tools "
                "or keep vpn.enabled=false"
            )
        if not self._charon_ready():
            raise VpnError(
                "strongSwan daemon (charon) is not running; start it first: "
                "sudo systemctl enable --now strongswan.service"
            )
        path = self._config_path()
        config_dir = path.parent
        if not config_dir.is_dir():
            raise VpnError(f"strongSwan config directory does not exist: {config_dir}")

        secrets_path = self._secrets_path()
        had_secrets, secrets_backup = False, None
        if (
            cfg.strongswan.eap_username
            or cfg.strongswan.psk_file
            or cfg.strongswan.psk_credential
        ):
            # strongSwan needs the EAP password / PSK in its own config; read
            # the secret (never printed) and render it into a wyrm-managed
            # 0600 secrets conf (never into wyrm.conf itself).
            secret = self._resolve_psk_secret()
            had_secrets, secrets_backup = self._write_secrets(secret)

        rendered = self.render_config()
        had_previous, backup = self._write_managed(path, rendered)
        try:
            # The xfrm netdev must exist before charon installs SAs/policies
            # with if_id; then one --load-all over the whole conf.d (a second
            # "--file" call would unload the connection from the first).
            self._ensure_xfrmi()
            self._run_swanctl(["--load-all"])
        except Exception:
            if getattr(self, "_xfrmi_created", False):
                self._remove_xfrmi()
            if backup is not None:
                os.replace(backup, path)
                os.chmod(path, 0o600)
            else:
                try:
                    path.unlink()
                except OSError:
                    pass
            if secrets_backup is not None:
                try:
                    secrets_path.unlink(missing_ok=True)
                except OSError:
                    pass
                os.replace(secrets_backup, secrets_path)
                os.chmod(secrets_path, 0o600)
            else:
                try:
                    secrets_path.unlink(missing_ok=True)
                except OSError:
                    pass
            raise
        nat = apply_nat(self.config) if cfg.nat else None
        firewall = _apply_vpn_firewall(self.config)
        # The backups hold plaintext PSK/EAP material. Drop them now that the
        # write is committed, so a rotated or removed secret does not persist
        # at rest in state_dir.
        for leftover in (backup, secrets_backup):
            if leftover is not None:
                try:
                    leftover.unlink(missing_ok=True)
                except OSError:
                    pass
        return {
            "status": "applied",
            "provider": "strongswan",
            "connection": cfg.strongswan.connection,
            "eap": cfg.strongswan.eap_username,
            "psk": bool(cfg.strongswan.psk_file or cfg.strongswan.psk_credential),
            "nat": nat,
            "firewall": firewall,
        }

    def down(self) -> dict:
        cfg = self.config.vpn
        if not cfg.enabled or cfg.provider != "strongswan":
            raise VpnError(
                "strongSwan down requires vpn.enabled=true and provider=strongswan"
            )
        if os.geteuid() != 0:
            raise VpnError("strongSwan down requires root")
        path = self._config_path()
        if not path.exists():
            self._remove_xfrmi()
            return {"status": "absent", "provider": "strongswan"}
        if path.is_symlink():
            raise VpnError("refusing to remove a symlinked Wyrm strongSwan config")
        try:
            first = path.read_text(encoding="utf-8").splitlines()[0]
        except (OSError, IndexError):
            first = ""
        if first != self.marker:
            raise VpnError("refusing to remove a non-Wyrm strongSwan config file")
        try:
            self._run_swanctl(["--terminate", "--ike", cfg.strongswan.connection])
        except VpnError as exc:
            # `swanctl --terminate` exits non-zero when no SA matches. `down`
            # is idempotent: a clean shutdown with no tunnel is success.
            if "no matching SAs" not in str(exc):
                raise
        path.unlink()
        secrets_path = self._secrets_path()
        if secrets_path.is_symlink():
            # Wyrm-managed: conf.d symlink -> /run/wyrm tmpfs (RAM-only).
            # Remove both; refuse any symlink pointing elsewhere.
            try:
                target = secrets_path.resolve()
            except OSError:
                target = None
            if target is None or target.parent != _RUN_SECRETS_DIR:
                raise VpnError("refusing to remove a symlinked Wyrm secrets file")
            secrets_path.unlink()
            if target is not None:
                target.unlink(missing_ok=True)
        elif secrets_path.exists():
            try:
                first = secrets_path.read_text(encoding="utf-8").splitlines()[0]
            except (OSError, IndexError):
                first = ""
            if first != self.marker:
                raise VpnError("refusing to remove a non-Wyrm secrets file")
            secrets_path.unlink()
        # Drop any leftover plaintext backups (write rollback copies) too.
        for name in (path.name, secrets_path.name):
            bak = Path(self.config.state_dir) / f"{name}.bak"
            try:
                bak.unlink(missing_ok=True)
            except OSError:
                pass
        self._remove_xfrmi()
        return {
            "status": "down",
            "provider": "strongswan",
            "connection": cfg.strongswan.connection,
        }

    def status(self) -> dict:
        cfg = self.config.vpn
        strong = cfg.strongswan
        private = _secret_status(strong.private_key_file)
        if strong.psk_credential:
            cred_file = _SEALED_CRED_DIR / f"{strong.psk_credential}.cred"
            if cred_file.is_file():
                try:
                    secure = (cred_file.stat().st_mode & 0o077) == 0
                except OSError:
                    secure = False
                psk = {
                    "present": True,
                    "mode": "systemd-creds",
                    "secure": secure,
                }
            else:
                psk = {"present": False, "mode": "-", "secure": False}
        else:
            psk = _secret_status(strong.psk_file)
        applied = self._config_path().exists()
        return {
            "enabled": cfg.enabled,
            "provider": self.engine,
            "engine": self.engine,
            "state": "disabled" if not cfg.enabled else "configured",
            # No process/socket calls in status (health runs frequently).
            # "listening" means the managed connection is applied; charon
            # liveness is a separate doctor check.
            "listening": bool(cfg.enabled and applied),
            "applied": applied,
            "apply_supported": True,
            "swanctl_available": shutil.which("swanctl") is not None,
            "ipsec_available": shutil.which("ipsec") is not None,
            "connection": strong.connection,
            "remote_gateway": strong.remote_gateway,
            "certificate_present": bool(
                strong.certificate_file and Path(strong.certificate_file).exists()
            ),
            "ca_present": bool(strong.ca_file and Path(strong.ca_file).exists()),
            "private_key_present": private["present"],
            "private_key_mode": private["mode"],
            "private_key_secure": private["secure"],
            "psk_present": psk["present"],
            "psk_mode": psk["mode"],
            "psk_secure": psk["secure"],
        }

    def add_peer(
        self,
        name: str,
        allowed_ips: Iterable[str] | None = None,
        public_key: str | None = None,
        preshared_key: str | None = None,
        generate_psk: bool = True,
    ) -> tuple[Peer, bool]:
        return self.store.add_peer(
            name,
            allowed_ips,
            public_key=public_key,
            preshared_key=preshared_key,
            generate_psk=generate_psk,
        )

    def list_peers(self, include_revoked: bool = False) -> list[Peer]:
        return self.store.list_peers(include_revoked=include_revoked)

    def revoke_peer(self, name: str) -> tuple[Peer | None, bool]:
        return self.store.revoke_peer(name)


def collect_vpn_health(config: Config) -> dict:
    """Read-only VPN health for the heartbeat; provider metadata included."""
    cfg = config.vpn
    if cfg.provider == "strongswan":
        return StrongSwanProvider(config).status()
    if not cfg.enabled:
        return {
            "enabled": False,
            "provider": "wireguard",
            "engine": "wireguard",
            "state": "disabled",
            "listening": False,
            "applied": False,
        }

    present, up = interface_state(cfg.interface)
    wg = shutil.which("wg")
    wg_peers: dict[str, dict] = {}
    query_error = None
    if wg and present:
        try:
            wg_peers = read_wg_peers(cfg.interface)
        except VpnError as exc:
            query_error = str(exc)

    store_peers: list[Peer] = []
    store_error = None
    try:
        store_peers = WireGuardPeerStore(cfg.peer_dir, cfg.address).list_peers()
    except (VpnError, OSError) as exc:
        store_error = str(exc)

    now = int(time.time())
    rows: list[dict] = []
    ages: list[int] = []
    seen: set[str] = set()
    for peer in store_peers:
        seen.add(peer.public_key)
        live = wg_peers.get(peer.public_key, {})
        handshake = live.get("latest_handshake", 0)
        age = max(0, now - handshake) if handshake else None
        if age is not None:
            ages.append(age)
        rows.append(
            {
                "name": peer.name,
                "public_key_fingerprint": peer.fingerprint,
                "connected": age is not None and age <= VPN_CONNECTED_WITHIN_SECONDS,
                "latest_handshake_age_s": age,
                "endpoint": live.get("endpoint"),
                "allowed_ips": list(peer.allowed_ips),
            }
        )
    for public_key, live in wg_peers.items():
        if public_key in seen:
            continue
        handshake = live["latest_handshake"]
        age = max(0, now - handshake) if handshake else None
        if age is not None:
            ages.append(age)
        rows.append(
            {
                "name": None,
                "public_key_fingerprint": public_key_fingerprint(public_key),
                "connected": age is not None and age <= VPN_CONNECTED_WITHIN_SECONDS,
                "latest_handshake_age_s": age,
                "endpoint": live["endpoint"],
                "allowed_ips": live["allowed_ips"],
            }
        )
    rows.sort(key=lambda row: (row["name"] or "", row["public_key_fingerprint"]))

    return {
        "enabled": True,
        "provider": "wireguard",
        "engine": "wireguard",
        "interface": cfg.interface,
        "state": "up" if up else "down",
        "listening": up,
        "wg_available": wg is not None,
        "peer_count": len(rows),
        "connected_peer_count": sum(1 for row in rows if row["connected"]),
        "last_handshake_age_s": min(ages) if ages else None,
        "query_error": query_error,
        "store_error": store_error,
        "peers": rows,
    }


class VpnVerificationUnavailable(VpnError):
    """Live VPN verification tooling is not available on this host."""


def _strongswan_probe() -> tuple[int, list[str]]:
    """Installed child SA count plus authenticated remote identities."""
    tools = []
    if shutil.which("swanctl"):
        tools.append(["swanctl", "--list-sas"])
    if shutil.which("ipsec"):
        tools.append(["ipsec", "status"])
    if not tools:
        raise VpnVerificationUnavailable("swanctl/ipsec not installed")
    errors: list[str] = []
    for command in tools:
        try:
            proc = _run(command)
        except VpnError as exc:
            errors.append(str(exc))
            continue
        text = proc.stdout or ""
        installed = len(re.findall(r"state:\s*INSTALLED", text, re.IGNORECASE))
        established = len(re.findall(r"\bESTABLISHED\b", text))
        peers: list[str] = []
        # Top-level IKE_SA blocks start in column zero. Only established SAs
        # with an installed child are connected peers.
        for block in re.split(r"(?m)^(?=\S)", text):
            upper = block.upper()
            if "ESTABLISHED" not in upper or "INSTALLED" not in upper:
                continue
            match = re.search(r"(?m)^\s*remote\s+'([^']+)'", block)
            if not match:
                continue
            peer = "".join(
                ch for ch in match.group(1) if 32 <= ord(ch) < 127
            )[:64]
            if peer and peer not in peers:
                peers.append(peer)
        return (installed if installed else established), peers[:32]
    raise VpnError(errors[0] if errors else "strongSwan probe failed")


def verify_vpn_live(config: Config) -> dict:
    """Probe live VPN state, metadata only.

    Never returns peer keys, endpoints, allowed IPs, SA ids or credentials.
    """
    cfg = config.vpn
    checked_at = _now_iso()
    result = {
        "state": "unknown",
        "live_state": "unknown",
        "provider": cfg.provider,
        "peer_count": None,
        "connected_peer_count": None,
        "sa_count": None,
        "checked_at": checked_at,
        "error": None,
    }
    if not cfg.enabled:
        result["error"] = "vpn disabled"
        return result
    if cfg.provider == "strongswan":
        try:
            count, peers = _strongswan_probe()
        except VpnVerificationUnavailable:
            raise
        except VpnError as exc:
            raise VpnError(str(exc)) from exc
        result["sa_count"] = count
        result["connected_peers"] = peers
        result["connected_peer_count"] = len(peers)
        result["state"] = "up" if count else "down"
        result["live_state"] = result["state"]
        return result

    present, up = interface_state(cfg.interface)
    if not present:
        result["state"] = "down"
        result["live_state"] = "down"
        result["peer_count"] = 0
        result["connected_peer_count"] = 0
        result["error"] = "interface absent"
        return result
    if not up:
        result["state"] = "down"
        result["live_state"] = "down"
        result["peer_count"] = 0
        result["connected_peer_count"] = 0
        result["error"] = "interface down"
        return result
    if not shutil.which("wg"):
        raise VpnVerificationUnavailable("wg is not installed")
    peers = read_wg_peers(cfg.interface)
    now = int(time.time())
    names: dict[str, str] = {}
    try:
        for peer in WireGuardPeerStore(cfg.peer_dir, cfg.address).list_peers():
            names[peer.public_key] = peer.name
    except Exception:
        names = {}
    connected = 0
    connected_names: list[str] = []
    for public_key, live in peers.items():
        handshake = int(live.get("latest_handshake", 0) or 0)
        if handshake and now - handshake <= VPN_CONNECTED_WITHIN_SECONDS:
            connected += 1
            name = names.get(public_key)
            if name and name not in connected_names:
                connected_names.append(name)
    result["state"] = "up"
    result["live_state"] = "up"
    result["peer_count"] = len(peers)
    result["connected_peer_count"] = connected
    result["connected_peers"] = sorted(connected_names)[:32]
    return result


def write_vpn_live_state(config: Config, payload: dict) -> None:
    """Write the root probe result for the unprivileged control API."""
    _write_state_file(Path(config.state_dir) / "vpn-live.json", payload)


def read_vpn_live_state(config: Config) -> dict | None:
    """Read the latest root probe result, metadata only.

    A missing or stale snapshot is returned as unknown so the UI cannot show a
    stale green. The control API turns a missing snapshot into 501.
    """
    path = Path(config.state_dir) / "vpn-live.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    fields = (
        "state", "live_state", "provider", "peer_count",
        "connected_peer_count", "sa_count", "checked_at", "error",
    )
    result = {field: data.get(field) for field in fields}
    if isinstance(data.get("uplink"), dict):
        result["uplink"] = data["uplink"]
    peers = data.get("connected_peers")
    if isinstance(peers, list):
        # Metadata only, bounded like the producer contract.
        result["connected_peers"] = [
            "".join(ch for ch in str(peer) if 32 <= ord(ch) < 127)[:64]
            for peer in peers[:32]
            if peer
        ]
    checked = data.get("checked_at")
    age = None
    if isinstance(checked, str):
        try:
            when = datetime.fromisoformat(checked.replace("Z", "+00:00"))
            age = (datetime.now(timezone.utc) - when).total_seconds()
        except ValueError:
            age = None
    if age is None or age > 90:
        result["state"] = "unknown"
        result["live_state"] = "unknown"
        result["error"] = "live verification stale"
    return result


def get_provider(config: Config) -> VpnProvider:
    """Return the selected VPN provider."""
    if config.vpn.provider == "strongswan":
        return StrongSwanProvider(config)
    if config.vpn.provider == "wireguard":
        return WireGuardProvider(config)
    raise VpnError(f"unknown VPN provider: {config.vpn.provider}")


def lan_ip() -> str | None:
    """This host's LAN address (the endpoint phones should dial).

    Reads the main table's default route so an applied outbound uplink's
    policy-routed interface never masquerades as the LAN.
    """
    from wyrm.network import lan_ip as _lan_ip

    return _lan_ip()


def lan_cidr() -> str | None:
    """The LAN subnet containing :func:`lan_ip`, read from the kernel.

    Used to scope IKEv2 firewall rules to the local network instead of
    assuming a /24 or a particular interface name.
    """
    from wyrm.network import lan_cidr as _lan_cidr

    return _lan_cidr()


def lan_interface() -> str | None:
    """The physical/LAN interface carrying the main-table default route."""
    from wyrm.network import lan_interface as _lan_interface

    return _lan_interface()


def endpoint_host(config: Config, override: str | None = None) -> str | None:
    """Stable endpoint clients dial: override, public endpoint, then mDNS/name."""
    value = override or config.vpn.public_endpoint or config.vpn.endpoint_name
    if not value or (isinstance(value, str) and value.strip() == "auto"):
        from .mdns import local_name

        return local_name(config)
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value or None


def endpoint_for_client(
    config: Config, override: str | None = None, *, with_port: bool = False
) -> str | None:
    """Endpoint for a generated client profile.

    A LAN IP is deliberately not a fallback: profiles must survive an uplink
    change, so callers refuse to generate one without a stable endpoint.
    """
    host = endpoint_host(config, override)
    if not host:
        return None
    if with_port and ":" not in host:
        return f"{host}:{config.vpn.listen_port}"
    return host


def _write_state_file(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def record_profile(
    config: Config, *, kind: str, endpoint: str, content: str
) -> dict:
    """Record non-secret profile metadata: never the PSK/private key."""
    data = {
        "kind": kind,
        "endpoint": endpoint,
        "generated_at": _now_iso(),
        "mode": config.vpn.endpoint_mode,
    }
    _write_state_file(Path(config.state_dir) / "vpn-profile.json", data)
    return data


def profile_state(config: Config) -> dict | None:
    try:
        return json.loads(
            (Path(config.state_dir) / "vpn-profile.json").read_text(
                encoding="utf-8"
            )
        )
    except (OSError, ValueError):
        return None


def network_state(config: Config) -> dict | None:
    try:
        return json.loads(
            (Path(config.state_dir) / "vpn-network.json").read_text(
                encoding="utf-8"
            )
        )
    except (OSError, ValueError):
        return None


def record_network_state(config: Config, payload: dict) -> None:
    _write_state_file(Path(config.state_dir) / "vpn-network.json", payload)


def build_peer_conf(
    config: Config,
    peer: Peer,
    server_public_key: str,
    *,
    endpoint: str,
    full_tunnel: bool,
) -> str | None:
    """WireGuard client config for one peer (for QR/manual setup).

    Includes the peer's pre-shared key when present so QR/setup-file
    enrollment carries the post-quantum hedge. Returns None when the peer's
    private key was never stored on this host (client-supplied key): the app
    must generate the key itself.
    """
    key_path = Path(config.vpn.peer_dir) / f"{peer.name}.key"
    try:
        private_key = key_path.read_text(encoding="ascii").strip()
    except OSError:
        return None
    address = peer.allowed_ips[0] if peer.allowed_ips else "10.8.0.2/32"
    if full_tunnel:
        # Capture IPv6 as well as IPv4 so a dual-stack client cannot bypass
        # the tunnel over its native IPv6 path. The server NAT path is
        # IPv4-only, so IPv6 is deliberately fail-closed (blackholed) rather
        # than leaked directly.
        allowed = "0.0.0.0/0, ::/0"
    else:
        allowed = ", ".join(peer.allowed_ips) or "10.8.0.0/24"
    lines = [
        "[Interface]",
        f"PrivateKey = {private_key}",
        f"Address = {address}",
        "",
        "[Peer]",
        f"PublicKey = {server_public_key}",
    ]
    if peer.preshared_key:
        lines.append(f"PresharedKey = {peer.preshared_key}")
    lines.extend(
        [
            f"Endpoint = {endpoint}",
            f"AllowedIPs = {allowed}",
            "",
        ]
    )
    return "\n".join(lines)


def server_public_key(config: Config) -> str | None:
    """This host's WireGuard server public key (requires wg)."""
    wg = shutil.which("wg")
    if not wg:
        return None
    try:
        proc = subprocess.run(
            [wg, "show", config.vpn.interface, "public-key"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return proc.stdout.strip() or None


def print_peer_qr(conf: str) -> bool:
    """Render a terminal QR for a peer config; False when qrcode is absent."""
    try:
        import qrcode  # type: ignore

        qr = qrcode.QRCode(border=1)
        qr.add_data(conf)
        qr.make()
        qr.print_ascii(invert=True)
        return True
    except ImportError:
        return False


def _run_nft(cmd_args: list[str]) -> None:
    nft = shutil.which("nft")
    if not nft:
        raise VpnError("nft is not installed (required for vpn.nat)")
    proc = subprocess.run(
        [nft, *cmd_args], capture_output=True, text=True, timeout=20
    )
    if proc.returncode != 0:
        raise VpnError(
            f"nft {' '.join(cmd_args[:2])} failed: "
            + (proc.stderr or "").strip()[:500]
        )


def _tunnel_subnets(config: Config) -> list[str]:
    subnets: list[str] = []
    for value in (config.vpn.address, config.vpn.strongswan.eap_pool):
        try:
            subnets.append(str(ipaddress.ip_network(value, strict=False)))
        except (TypeError, ValueError):
            continue
    return sorted(set(subnets))


def _nft_chain_exists(family: str, table: str, chain: str) -> bool:
    nft = shutil.which("nft")
    if not nft:
        return False
    proc = subprocess.run(
        [nft, "list", "chain", family, table, chain],
        capture_output=True,
        text=True,
        timeout=20,
    )
    return proc.returncode == 0


def _nft_delete_commented(family: str, table: str, chain: str, comment: str) -> None:
    """Remove rules previously added by apply_nat (comment-tagged).

    nft has no replace-rule primitive; handles from ``nft -a list chain``
    are the stable way to keep repeated applies idempotent.
    """
    nft = shutil.which("nft")
    if not nft:
        return
    proc = subprocess.run(
        [nft, "-a", "list", "chain", family, table, chain],
        capture_output=True,
        text=True,
        timeout=20,
    )
    if proc.returncode != 0:
        return
    handles: list[str] = []
    for line in proc.stdout.splitlines():
        if f'comment "{comment}"' not in line:
            continue
        match = re.search(r"# handle (\d+)", line)
        if match:
            handles.append(match.group(1))
    for handle in handles:
        _run_nft(["delete", "rule", family, table, chain, "handle", handle])


def _forward_chain() -> tuple[str, str, str]:
    """Pick the chain where VPN forward accepts must live.

    Docker sets the host FORWARD policy to drop and evaluates DOCKER-USER
    first. Accepts added there let VPN forwarding work without disabling
    Docker's isolation. Without Docker, use the host's existing filter
    table. If no filter table exists, create a dedicated accept chain.
    """
    for family, table, chain in (
        ("ip", "filter", "DOCKER-USER"),
        ("ip", "filter", "FORWARD"),
        ("inet", "filter", "forward"),
        ("inet", "filter", "FORWARD"),
    ):
        if _nft_chain_exists(family, table, chain):
            return family, table, chain
    try:
        _run_nft(
            [
                "add",
                "chain",
                "inet wyrmnat forward",
                "{ type filter hook forward priority filter; policy accept; }",
            ]
        )
    except VpnError:
        pass
    return "inet", "wyrmnat", "forward"


def _apply_forward_accept(
    subnets: list[str], interface: str | None = None
) -> str:
    """Accept forwarded tunnel traffic with interface/conntrack scoping.

    A separate nft base chain with ``policy accept`` cannot override a
    later drop in Docker's/iptables' FORWARD chain (accept is not final
    across base chains), so insert the rules into the chain that already
    owns forwarding. Comment-tag them for idempotent re-apply.

    New connections from the tunnel are accepted only on the tunnel
    interface. Return traffic to the tunnel must be established/related, so
    an ingress interface cannot initiate connections to tunnel addresses.
    """
    family, table, chain = _forward_chain()
    comment = "wyrm-vpn-forward"
    _nft_delete_commented(family, table, chain, comment)
    for subnet in subnets:
        outbound = ["insert", "rule", family, table, chain]
        if interface:
            outbound += ["iifname", interface]
        outbound += ["ip", "saddr", subnet, "accept", "comment", comment]
        _run_nft(outbound)
        inbound = ["insert", "rule", family, table, chain]
        if interface:
            inbound += ["oifname", interface]
        inbound += [
            "ip", "daddr", subnet,
            "ct", "state", "established,related",
            "accept", "comment", comment,
        ]
        _run_nft(inbound)
    return f"{family} {table} {chain}"


def _apply_mss_clamp(subnets: list[str]) -> None:
    """Clamp TCP MSS downward in both tunnel directions.

    Only lower an advertised MSS; raising one breaks clients whose TUN MTU
    is smaller. 1200 leaves room for TCP timestamps and a 1280-byte client
    tunnel without IP fragmentation (observed Android behavior).
    """
    chain = "inet wyrmnat mss"
    try:
        _run_nft(
            [
                "add",
                "chain",
                chain,
                "{ type filter hook forward priority mangle; policy accept; }",
            ]
        )
    except VpnError:
        pass
    _run_nft(["flush", "chain", chain])
    for subnet in subnets:
        for direction in ("saddr", "daddr"):
            _run_nft(
                [
                    "add",
                    "rule",
                    chain,
                    "ip",
                    direction,
                    subnet,
                    "tcp",
                    "flags",
                    "syn",
                    "tcp",
                    "option",
                    "maxseg",
                    "size",
                    "gt",
                    "1200",
                    "tcp",
                    "option",
                    "maxseg",
                    "size",
                    "set",
                    "1200",
                ]
            )


def _apply_udp_firewall(port: int, comment: str) -> None:
    """Insert accept-from-RFC1918 then drop for one UDP port.

    RFC1918 rather than the current LAN CIDR: a DHCP/interface change must
    not strand the VPN. Public sources remain dropped unless
    ``vpn.public_endpoint`` explicitly opens the listener.
    """
    _run_nft(
        [
            "insert",
            "rule",
            "inet",
            "filter",
            "input",
            "udp",
            "dport",
            str(port),
            "drop",
            "comment",
            comment,
        ]
    )
    for cidr in LAN_CLIENT_RANGES:
        _run_nft(
            [
                "insert",
                "rule",
                "inet",
                "filter",
                "input",
                "udp",
                "dport",
                str(port),
                "ip",
                "saddr",
                cidr,
                "accept",
                "comment",
                comment,
            ]
        )
    # The pool/NAT path is IPv4-only; close the IPv6 wildcard listener too.
    _run_nft(
        [
            "insert",
            "rule",
            "inet",
            "filter",
            "input",
            "meta",
            "nfproto",
            "ipv6",
            "udp",
            "dport",
            str(port),
            "drop",
            "comment",
            comment,
        ]
    )


def _apply_vpn_firewall(config: Config) -> str | None:
    """Restrict strongSwan IKEv2 (UDP 500/4500) to private LANs.

    Only extends an existing ``inet filter input`` chain; it never creates a
    firewall or touches unrelated rules. ``vpn.public_endpoint`` opts out
    (intentional WAN exposure) and removes any rules we previously added.
    """
    if config.vpn.provider != "strongswan":
        return None
    if not _nft_chain_exists("inet", "filter", "input"):
        return None
    _nft_delete_commented("inet", "filter", "input", "wyrm-ikev2")
    if config.vpn.public_endpoint:
        return "open (vpn.public_endpoint configured)"
    for port in (500, 4500):
        _apply_udp_firewall(port, "wyrm-ikev2")
    return "inet filter input: udp 500/4500 from RFC1918 LANs (IPv6 closed)"


def _apply_wireguard_firewall(config: Config) -> str | None:
    """Restrict WireGuard (UDP listen_port) to private LANs when nft exists."""
    if config.vpn.provider != "wireguard" or not config.vpn.enabled:
        return None
    if not _nft_chain_exists("inet", "filter", "input"):
        return None
    _nft_delete_commented("inet", "filter", "input", "wyrm-wireguard")
    if config.vpn.public_endpoint:
        return "open (vpn.public_endpoint configured)"
    port = int(config.vpn.listen_port)
    _apply_udp_firewall(port, "wyrm-wireguard")
    return f"inet filter input: udp {port} from RFC1918 LANs (IPv6 closed)"


def apply_nat(config: Config) -> dict:
    """Opt-in (vpn.nat): enable IPv4 forwarding, accept forwarded tunnel
    traffic, clamp MSS, and masquerade the tunnel subnets so VPN clients
    can reach the internet through this host."""
    subnets = _tunnel_subnets(config)
    if not subnets:
        raise VpnError("vpn.nat requires a vpn.address subnet")
    try:
        Path("/proc/sys/net/ipv4/ip_forward").write_text("1\n", encoding="ascii")
    except OSError as exc:
        raise VpnError(f"cannot enable ip_forward: {exc}") from exc
    table = "inet wyrmnat"
    chain = f"{table} postrouting"
    for args in (
        ["add", "table", table],
        [
            "add",
            "chain",
            chain,
            "{ type nat hook postrouting priority srcnat; policy accept; }",
        ],
    ):
        try:
            _run_nft(args)
        except VpnError:
            pass  # table/chain already exist
    # Flush our own NAT chain first: repeated applies used to append a
    # duplicate masquerade rule per subnet on every run.
    _run_nft(["flush", "chain", chain])
    for subnet in subnets:
        _run_nft(
            ["add", "rule", chain, "ip", "saddr", subnet, "masquerade"]
        )
    tunnel_iface = (
        config.vpn.interface
        if config.vpn.provider == "wireguard"
        else config.vpn.suricata_interface
    )
    forward_chain = _apply_forward_accept(subnets, tunnel_iface)
    _apply_mss_clamp(subnets)
    return {
        "ip_forward": True,
        "masqueraded_subnets": subnets,
        "forward_chain": forward_chain,
        "mss_clamped": True,
    }


# --- Unified outbound-uplink health (moved from wyrm-uplink) ---

def status_path(config: Config) -> Path:
    return Path(config.state_dir).parent / "uplink-status.json"


def collect_uplink_health(config: Config) -> dict:
    cfg = config.uplink
    if not cfg.enabled:
        return {
            "enabled": False,
            "state": "disabled",
            "kind": None,
            "name": None,
            "interface": None,
            "present": False,
            "up": False,
            "handshake_age_s": None,
            "kill_switch": bool(cfg.kill_switch),
            "dns_policy": cfg.dns_policy,
            "dns_servers": [],
        }
    snapshot: dict = {}
    try:
        data = json.loads(status_path(config).read_text(encoding="utf-8"))
        if isinstance(data, dict):
            snapshot = data
    except (OSError, ValueError):
        snapshot = {}
    interface = str(snapshot.get("interface") or cfg.interface)
    present, up = interface_state(interface)
    state = str(snapshot.get("state") or "unknown")
    if state == "applied":
        state = "up" if present and up else "down"
    elif state in {"up", "degraded", "applied"} and not present:
        state = "down"
    return {
        "enabled": True,
        "state": state,
        "kind": snapshot.get("kind"),
        "name": snapshot.get("name"),
        "interface": interface,
        "present": present,
        "up": up,
        "handshake_age_s": snapshot.get("handshake_age_s"),
        "rx_bytes": snapshot.get("rx_bytes"),
        "tx_bytes": snapshot.get("tx_bytes"),
        "kill_switch": bool(cfg.kill_switch),
        "dns_policy": snapshot.get("dns_policy") or cfg.dns_policy,
        "dns_servers": snapshot.get("dns_servers") or [],
        "updated_at": snapshot.get("updated_at"),
    }
