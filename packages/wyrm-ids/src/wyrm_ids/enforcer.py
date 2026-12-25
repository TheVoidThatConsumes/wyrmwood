"""Narrow root enforcement helper for Oculi admin actions.

The unprivileged control API forwards typed actions over a Unix socket; this
helper re-validates them, refuses lockout targets, applies fixed backends and
records a hash-chained audit. It never executes a shell string from a caller.

Supported in this slice:
- block/unblock an IPv4, IPv6 or MAC target with an nftables timeout
- deauth one station through hostapd_cli when a control socket exists

Quarantine is reported unsupported until a per-client VLAN/DHCP mechanism is
deployed. Capabilities are negotiated, never assumed.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import struct
import subprocess
import threading
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from wyrm.config import Config
from wyrm.util import write_private_atomic

SOCKET_PATH = Path(os.environ.get("WYRM_ENFORCER_SOCKET", "/run/wyrm-enforcer/enforcer.sock"))
# Supplementary group granted only to the control plane unit
# (wyrm-control.service); the peer gate below refuses everyone else.
CONTROL_GROUP = "wyrm-control"

LOG = logging.getLogger("wyrm.enforcer")
AUDIT_KEY_PATH = Path("/etc/wyrm/enforcer-audit.key")
# Runtime location a TPM-sealed deployment unseals the audit key to at service
# start (see wyrm tpm unseal-audit-key). _audit_key prefers this over the file.
RUNTIME_AUDIT_KEY_PATH = Path("/run/wyrm-enforcer/enforcer-audit.key")
TABLE = "wyrm_enforcer"
MAC_RE = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
IFACE_RE = re.compile(r"^[A-Za-z0-9_=+.-]{1,15}$")
MAX_ACTIONS = 500
MAX_TTL = 86400
MIN_TTL = 60
RATE_LIMIT = 30


class EnforcerError(ValueError):
    pass


@dataclass
class Step:
    step: str
    ok: bool
    detail: str = ""


@dataclass
class Action:
    action_id: str
    verb: str
    target: str
    ttl: int
    actor: str
    applied_at: str
    expires_at: str | None
    state: str
    steps: list[dict] = field(default_factory=list)
    undo: dict | None = None


def _iso(ts: float | None = None) -> str:
    when = datetime.fromtimestamp(ts, timezone.utc) if ts is not None else datetime.now(timezone.utc)
    return when.isoformat().replace("+00:00", "Z")


def _run(command: list[str], *, input_text: str | None = None, timeout: int = 20):
    return subprocess.run(
        command,
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def classify_target(value: str):
    text = str(value or "").strip()
    if MAC_RE.fullmatch(text):
        return "mac", text.lower()
    try:
        address = ipaddress.ip_address(text)
    except ValueError as exc:
        raise EnforcerError("target must be one MAC or IP address") from exc
    if address.is_multicast or address.is_unspecified:
        raise EnforcerError("refusing multicast or unspecified target")
    return "ipv6" if address.version == 6 else "ipv4", str(address)


def _ttl(value) -> int:
    try:
        ttl = int(value)
    except (TypeError, ValueError) as exc:
        raise EnforcerError("ttl must be an integer") from exc
    if not MIN_TTL <= ttl <= MAX_TTL:
        raise EnforcerError(f"ttl must be {MIN_TTL}..{MAX_TTL} seconds")
    return ttl


def _nft_table_exists() -> bool:
    try:
        proc = _run(["nft", "list", "table", "inet", TABLE])
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0


def ensure_script() -> str:
    lines = [f"add table inet {TABLE}"]
    for chain, hook in (("input", "input"), ("forward", "forward")):
        lines.append(
            f"add chain inet {TABLE} {chain} {{ type filter hook {hook} priority -10; policy accept; }}"
        )
    lines += [
        f"add set inet {TABLE} blocked_ips4 {{ type ipv4_addr; flags timeout; }}",
        f"add set inet {TABLE} blocked_ips6 {{ type ipv6_addr; flags timeout; }}",
        f"add set inet {TABLE} blocked_macs {{ type ether_addr; flags timeout; }}",
    ]
    for chain in ("input", "forward"):
        lines += [
            f"add rule inet {TABLE} {chain} ip saddr @blocked_ips4 drop",
            f"add rule inet {TABLE} {chain} ip daddr @blocked_ips4 drop",
            f"add rule inet {TABLE} {chain} ip6 saddr @blocked_ips6 drop",
            f"add rule inet {TABLE} {chain} ip6 daddr @blocked_ips6 drop",
            f"add rule inet {TABLE} {chain} ether saddr @blocked_macs drop",
            f"add rule inet {TABLE} {chain} ether daddr @blocked_macs drop",
        ]
    return "\n".join(lines) + "\n"


def block_script(kind: str, target: str, ttl: int) -> str:
    set_name = {"ipv4": "blocked_ips4", "ipv6": "blocked_ips6", "mac": "blocked_macs"}[kind]
    return (
        f"add element inet {TABLE} {set_name} {{ {target} timeout {ttl}s }}\n"
    )


def unblock_script(kind: str, target: str) -> str:
    set_name = {"ipv4": "blocked_ips4", "ipv6": "blocked_ips6", "mac": "blocked_macs"}[kind]
    return f"delete element inet {TABLE} {set_name} {{ {target} }}\n"


def _hostapd_interfaces() -> list[str]:
    root = Path("/var/run/hostapd")
    if not root.is_dir():
        return []
    return sorted(
        path.name for path in root.iterdir() if IFACE_RE.fullmatch(path.name)
    )


class Enforcer:
    def __init__(
        self,
        config: Config,
        *,
        nft=None,
        hostapd=None,
        network=None,
        clock=time.time,
        audit_key_path: str | Path | None = None,
        runtime_key_path: str | Path | None = None,
    ) -> None:
        self.config = config
        self.state_dir = Path(config.state_dir)
        self.actions_path = self.state_dir / "enforcer-actions.json"
        self.audit_path = self.state_dir / "enforcer-audit.jsonl"
        self._nft = nft or (lambda script: _run(["nft", "-f", "-"], input_text=script))
        self._hostapd = hostapd or (
            lambda iface, command: _run(["hostapd_cli", "-i", iface, *command])
        )
        self._network = network or self._network_info
        self._clock = clock
        self._audit_key_path = (
            Path(audit_key_path) if audit_key_path is not None else AUDIT_KEY_PATH
        )
        # The chain head (last hash + row count) is anchored next to the
        # root-only key, outside the wyrm-writable state dir, so a process that
        # can truncate enforcer-audit.jsonl cannot silently re-seed the chain.
        self._audit_head_path = self._audit_key_path.with_name("enforcer-audit.head")
        # Optional TPM-sealed deployments unseal the key to a runtime location
        # (see wyrm tpm seal-audit-key); absent here, _audit_key falls back to
        # the plaintext file.
        self._runtime_key_path = (
            Path(runtime_key_path)
            if runtime_key_path is not None
            else RUNTIME_AUDIT_KEY_PATH
        )
        self._lock = threading.Lock()

    # -- state ---------------------------------------------------------
    def _load(self) -> dict:
        try:
            data = json.loads(self.actions_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {"version": 1, "actions": {}, "recent": []}
        if not isinstance(data, dict) or not isinstance(data.get("actions"), dict):
            return {"version": 1, "actions": {}, "recent": []}
        data.setdefault("recent", [])
        return data

    def _save(self, data: dict) -> None:
        write_private_atomic(
            self.actions_path,
            (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        )

    def _audit_key(self) -> bytes:
        # A TPM-sealed deployment unseals the key to a runtime location at
        # service start; prefer it over the on-disk plaintext file. The runtime
        # path is best-effort: any failure falls through to the file.
        try:
            fd = os.open(
                self._runtime_key_path,
                os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
            )
        except OSError:
            fd = -1
        if fd >= 0:
            try:
                key = os.read(fd, 64)
            finally:
                os.close(fd)
            if len(key) == 32:
                return key
            raise EnforcerError("invalid audit HMAC key")

        try:
            fd = os.open(
                self._audit_key_path,
                os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
            )
        except FileNotFoundError:
            # A missing key is "first run" only when the chain is not yet
            # anchored. If a head file exists, the chain is anchored and the
            # key was lost (e.g. a TPM unseal failed at boot); silently minting
            # a fresh key would strand the existing rows under the old key and
            # make the chain unverifiable. Refuse loudly instead.
            try:
                anchored = self._audit_head_path.exists()
            except OSError:
                anchored = False
            if anchored:
                raise EnforcerError(
                    "enforcer audit key is missing but the audit chain is "
                    "anchored (TPM unseal likely failed); refusing to re-key"
                )
            key = os.urandom(32)
            write_private_atomic(self._audit_key_path, key)
            return key
        try:
            key = os.read(fd, 64)
        finally:
            os.close(fd)
        if len(key) != 32:
            raise EnforcerError("invalid audit HMAC key")
        return key

    def _read_head(self) -> dict | None:
        try:
            data = json.loads(self._audit_head_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def _write_head(self, head: dict) -> None:
        write_private_atomic(
            self._audit_head_path,
            (json.dumps(head, sort_keys=True) + "\n").encode("utf-8"),
        )

    def _audit(self, entry: dict) -> None:
        payload = {"timestamp": _iso(self._clock()), **entry}
        head = self._read_head()
        # Recover the chain head from the root-owned head file instead of
        # re-reading/re-parsing the whole audit log, which would be O(n) per
        # action and O(n²) cumulative as the log grows.
        previous = str(head.get("hash") or "") if head else ""
        head_size = int(head.get("size", 0)) if head else 0
        head_count = int(head.get("count", 0)) if head else 0
        fd = os.open(
            self.audit_path,
            os.O_RDWR | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        # The mode argument only applies on creation; a file pre-created with a
        # loose mode (e.g. by the wyrm user in the shared state dir) must be
        # tightened before audit metadata is written to it.
        os.fchmod(fd, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            size = os.fstat(fd).st_size
            if head_size and size < head_size:
                # The log shrank since the anchored head: a process that can
                # write the state dir truncated it. Refusing to re-seed keeps
                # the truncation loud instead of silently erasing history.
                raise EnforcerError(
                    "enforcer audit log was truncated; refusing to append "
                    "(restore the log or reset the audit head)"
                )
            body = json.dumps(payload, sort_keys=True, separators=(",", ":"))
            digest = hmac.new(
                self._audit_key(), (previous + body).encode(), hashlib.sha256
            ).hexdigest()
            record = {**payload, "prev": previous, "hash": digest, "alg": "hmac-sha256"}
            os.write(fd, (json.dumps(record, sort_keys=True) + "\n").encode())
            os.fsync(fd)
            new_size = os.fstat(fd).st_size
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)
        self._write_head({"hash": digest, "count": head_count + 1, "size": new_size})

    # -- environment ---------------------------------------------------
    def _network_info(self) -> dict:
        ips: set[str] = {"127.0.0.1", "::1"}
        macs: set[str] = set()
        try:
            proc = _run(["ip", "-o", "addr"])
            for line in proc.stdout.splitlines():
                match = re.search(r"\binet6? ([0-9a-fA-F:.]+)/", line)
                if match:
                    ips.add(match.group(1))
        except (OSError, subprocess.SubprocessError):
            pass
        try:
            proc = _run(["ip", "route", "show", "default"])
            match = re.search(r"via ([0-9a-fA-F:.]+)", proc.stdout)
            if match:
                ips.add(match.group(1))
                gateway = match.group(1)
                neigh = _run(["ip", "neigh", "show", gateway]).stdout
                mac = re.search(r"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", neigh)
                if mac:
                    macs.add(mac.group(0).lower())
        except (OSError, subprocess.SubprocessError):
            pass
        try:
            for line in Path("/etc/resolv.conf").read_text().splitlines():
                if line.startswith("nameserver"):
                    ips.add(line.split()[1])
        except OSError:
            pass
        return {"ips": ips, "macs": macs}

    def _refuse_lockout(self, kind: str, target: str, actor_ip: str | None) -> None:
        info = self._network
        if callable(info):
            info = info()
        ips = set(info.get("ips") or ())
        macs = set(info.get("macs") or ())
        if actor_ip:
            ips.add(actor_ip)
        if kind in {"ipv4", "ipv6"} and target in ips:
            raise EnforcerError(f"refusing to block a management address: {target}")
        if kind == "mac" and target in macs:
            raise EnforcerError(f"refusing to block the gateway MAC: {target}")

    # -- capabilities --------------------------------------------------
    def capabilities(self) -> dict:
        items = {}
        nft = bool(_which("nft")) and os.geteuid() == 0
        items["block"] = {"supported": nft, "reason": None if nft else "nftables unavailable or not root"}
        items["unblock"] = dict(items["block"])
        hostapd = _hostapd_interfaces()
        items["deauth"] = {
            "supported": bool(hostapd),
            "reason": None if hostapd else "no hostapd control interface",
            "interfaces": hostapd,
        }
        items["quarantine"] = {
            "supported": False,
            "reason": "no per-client VLAN/DHCP quarantine deployed",
        }
        return items

    # -- actions -------------------------------------------------------
    def _rate_ok(self, data: dict) -> bool:
        now = self._clock()
        recent = [ts for ts in data.get("recent", []) if now - float(ts) < 60]
        data["recent"] = recent
        return len(recent) < RATE_LIMIT

    def apply(self, verb: str, params: dict, actor: str, actor_ip: str | None = None) -> Action:
        if verb not in {"block", "unblock", "deauth", "quarantine"}:
            raise EnforcerError(f"unknown action: {verb}")
        caps = self.capabilities()
        if not caps.get(verb, {}).get("supported"):
            raise EnforcerError(caps.get(verb, {}).get("reason") or f"{verb} unsupported")
        target = str(params.get("target") or params.get("mac") or "")
        kind, normalized = classify_target(target)
        self._refuse_lockout(kind, normalized, actor_ip)
        ttl = _ttl(params.get("ttl", params.get("ttl_s", 3600))) if verb in {"block", "quarantine"} else 0
        reason = str(params.get("reason") or "")[:200]
        with self._lock:
            data = self._load()
            if not self._rate_ok(data):
                raise EnforcerError("action rate limit reached")
            data["recent"].append(self._clock())
            # Persist the rate-limit window immediately so a concurrent apply
            # (and a crash before the subprocess runs) still counts the attempt.
            self._save(data)
            action = Action(
                action_id=secrets.token_hex(8),
                verb=verb,
                target=normalized,
                ttl=ttl,
                actor=actor[:64],
                applied_at=_iso(self._clock()),
                expires_at=_iso(self._clock() + ttl) if ttl else None,
                state="failed",
            )

        # Run the backend subprocesses outside the lock: a slow or hung nft /
        # hostapd_cli (up to the 20s subprocess timeout) must not serialize
        # every other enforcement action behind it.
        steps: list[Step] = []
        if verb in {"block", "unblock"}:
            steps.extend(self._nft_action(verb, kind, normalized, ttl))
        elif verb == "deauth":
            steps.extend(self._deauth_action(normalized))
        action.steps = [asdict(step) for step in steps]
        if verb == "block":
            action.undo = {"verb": "unblock", "target": normalized}
        ok_steps = [step for step in steps if step.ok]
        action.state = (
            "applied" if steps and len(ok_steps) == len(steps)
            else "partial" if ok_steps else "failed"
        )

        with self._lock:
            # Re-load so a concurrent action recorded in between is not lost.
            data = self._load()
            data["actions"][action.action_id] = asdict(action)
            if len(data["actions"]) > MAX_ACTIONS:
                for old in sorted(
                    data["actions"],
                    key=lambda key: data["actions"][key].get("applied_at", ""),
                )[: len(data["actions"]) - MAX_ACTIONS]:
                    data["actions"].pop(old, None)
            self._save(data)
            self._audit(
                {
                    "action_id": action.action_id,
                    "verb": verb,
                    "target": normalized,
                    "ttl": ttl,
                    "actor": action.actor,
                    "actor_ip": actor_ip,
                    "reason": reason,
                    "steps": action.steps,
                }
            )
            return action

    def _nft_action(self, verb: str, kind: str, target: str, ttl: int) -> list[Step]:
        steps: list[Step] = []
        try:
            if not _nft_table_exists():
                proc = self._nft(ensure_script())
                if proc.returncode != 0:
                    return [Step("nft-ensure", False, (proc.stderr or "")[:200])]
            proc = self._nft(
                block_script(kind, target, ttl)
                if verb == "block"
                else unblock_script(kind, target)
            )
            detail = (proc.stderr or proc.stdout or "").strip()[:200]
            ok = proc.returncode == 0
            if not ok and verb == "unblock" and (
                "No such file" in detail or "does not exist" in detail
            ):
                ok, detail = True, "already absent"
            steps.append(Step(f"nft-{verb}", ok, detail))
        except (OSError, subprocess.SubprocessError) as exc:
            steps.append(Step(f"nft-{verb}", False, str(exc)[:200]))
        return steps

    def _deauth_action(self, target: str) -> list[Step]:
        if not MAC_RE.fullmatch(target):
            return [Step("hostapd-deauth", False, "deauth requires a MAC")]
        interfaces = _hostapd_interfaces()
        if not interfaces:
            return [Step("hostapd-deauth", False, "no hostapd interface")]
        steps = []
        for iface in interfaces:
            try:
                proc = self._hostapd(iface, ["deauthenticate", target])
                steps.append(
                    Step(
                        f"hostapd-{iface}",
                        proc.returncode == 0,
                        (proc.stderr or proc.stdout or "").strip()[:200],
                    )
                )
            except (OSError, subprocess.SubprocessError) as exc:
                steps.append(Step(f"hostapd-{iface}", False, str(exc)[:200]))
        return steps

    def status(self, action_id: str) -> dict | None:
        return self._load()["actions"].get(action_id)


def verify_audit_chain(path: str | Path, key_path: str | Path) -> dict:
    """Verify the HMAC-chained enforcer audit; legacy rows only at the start."""
    key = Path(key_path).read_bytes()
    if len(key) != 32:
        return {"ok": False, "error": "invalid audit HMAC key", "checked": 0}
    previous = ""
    checked = 0
    legacy = 0
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return {"ok": False, "error": str(exc), "checked": 0}
    for lineno, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError:
            return {"ok": False, "error": "invalid JSON", "checked": checked,
                    "broken_at": lineno}
        stored = row.pop("hash", None)
        row_prev = row.pop("prev", None)
        row.pop("alg", None)
        if stored is None:
            if checked:
                return {"ok": False, "error": "unchained row after chain",
                        "checked": checked, "broken_at": lineno}
            legacy += 1
            continue
        body = json.dumps(row, sort_keys=True, separators=(",", ":"))
        digest = hmac.new(
            key, (previous + body).encode(), hashlib.sha256
        ).hexdigest()
        if row_prev != previous or digest != stored:
            return {"ok": False, "error": "chain mismatch", "checked": checked,
                    "broken_at": lineno}
        previous = stored
        checked += 1
    return {"ok": True, "checked": checked, "legacy": legacy, "last_hash": previous}


def _which(name: str) -> str | None:
    for directory in os.environ.get("PATH", "").split(os.pathsep):
        candidate = Path(directory) / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def handle(enforcer: Enforcer, request: dict) -> dict:
    verb = str(request.get("verb") or "")
    actor = str(request.get("actor") or "unknown")
    actor_ip = request.get("actor_ip")
    params = request.get("params") or {}
    if not isinstance(params, dict):
        return {"ok": False, "error": "params must be an object"}
    try:
        if verb == "capabilities":
            return {"ok": True, "capabilities": enforcer.capabilities()}
        if verb == "status":
            action = enforcer.status(str(params.get("id") or ""))
            if action is None:
                return {"ok": False, "error": "unknown action"}
            return {"ok": True, "action": action}
        action = enforcer.apply(verb, params, actor, actor_ip)
        return {"ok": True, "action": asdict(action)}
    except EnforcerError as exc:
        return {"ok": False, "error": str(exc)}
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "error": str(exc)[:200]}


def _peer_authorized(
    peer_uid: int, peer_gid: int, wyrm_uid: int | None, control_gid: int | None
) -> bool:
    """Only the control plane may drive enforcement.

    The packet-parsing children run as the same uid (wyrm), so uid alone is
    not enough. wyrm-control.service runs with primary group wyrm-control
    (Group=wyrm-control, SupplementaryGroups=wyrm); SO_PEERCRED reports the
    peer's effective primary gid. Nothing else running as wyrm holds that gid,
    and the /proc lookup is avoided so ProtectProc=invisible cannot break the
    legitimate caller. Missing user/group -> fail closed.
    """
    if control_gid is None or wyrm_uid is None:
        return False
    return peer_uid == wyrm_uid and peer_gid == control_gid


def serve(config: Config) -> None:
    if os.geteuid() != 0:
        raise SystemExit("wyrm-enforcer must run as root")
    enforcer = Enforcer(config)
    path = SOCKET_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        path.unlink()
    except OSError:
        pass
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    try:
        import grp
        import pwd

        control_gid = grp.getgrnam(CONTROL_GROUP).gr_gid
        wyrm_uid = pwd.getpwnam("wyrm").pw_uid
    except (KeyError, PermissionError, OSError):
        # Fail closed: without the control group nobody may connect.
        control_gid, wyrm_uid = None, None
        LOG.error(
            "enforcer: group %s (or user wyrm) is missing; "
            "all peer requests will be refused",
            CONTROL_GROUP,
        )
    # 0660 root:wyrm-control is required for the group; the enforcer gates
    # every peer on its uid/primary gid, so this is not a world-writable mode.
    os.chmod(path, 0o660)  # nosec B103
    if control_gid is not None:
        try:
            os.chown(path, 0, control_gid)
        except (PermissionError, OSError):
            pass
    server.listen(128)
    server.settimeout(1.0)
    stop = threading.Event()
    # Bound concurrent client threads so a misbehaving control-plane client
    # cannot grow the root enforcer's thread count without limit.
    slots = threading.BoundedSemaphore(32)

    def client(conn) -> None:
        try:
            try:
                conn.settimeout(10)
                peer = conn.getsockopt(
                    socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
                )
                peer_pid, peer_uid, peer_gid = struct.unpack("3i", peer)
            except (OSError, struct.error):
                peer_pid, peer_uid, peer_gid = -1, -1, -1
            try:
                raw = b""
                while b"\n" not in raw and len(raw) < 65536:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
                request = json.loads(raw.split(b"\n", 1)[0] or b"{}")
                if not _peer_authorized(peer_uid, peer_gid, wyrm_uid, control_gid):
                    LOG.warning(
                        "enforcer: refusing unauthorized peer pid=%s uid=%s gid=%s",
                        peer_pid,
                        peer_uid,
                        peer_gid,
                    )
                    response = {"ok": False, "error": "peer not authorized for enforcement"}
                elif not isinstance(request, dict):
                    response = {"ok": False, "error": "request must be an object"}
                else:
                    response = handle(enforcer, request)
            except (OSError, ValueError) as exc:
                response = {"ok": False, "error": str(exc)[:200]}
            try:
                conn.sendall((json.dumps(response, sort_keys=True) + "\n").encode())
            except OSError:
                pass
        finally:
            conn.close()
            slots.release()

    try:
        while not stop.is_set():
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            if not slots.acquire(blocking=False):
                conn.close()
                continue
            threading.Thread(target=client, args=(conn,), daemon=True).start()
    finally:
        server.close()
        try:
            path.unlink()
        except OSError:
            pass


def request(payload: dict, *, timeout: float = 8.0) -> dict:
    """Talk to the enforcer socket (used by the control API)."""
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    client.settimeout(timeout)
    try:
        client.connect(str(SOCKET_PATH))
        client.sendall((json.dumps(payload, sort_keys=True) + "\n").encode())
        raw = b""
        while b"\n" not in raw and len(raw) < 65536:
            chunk = client.recv(4096)
            if not chunk:
                break
            raw += chunk
    finally:
        client.close()
    data = json.loads(raw.split(b"\n", 1)[0] or b"{}")
    if not isinstance(data, dict):
        raise EnforcerError("invalid enforcer response")
    return data


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="wyrm-enforcer")
    parser.add_argument("--config", default="/etc/wyrm/config.json")
    args = parser.parse_args(argv)
    config = Config.load(args.config)
    serve(config)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
