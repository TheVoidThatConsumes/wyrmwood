"""Canary/tripwire artifacts and their local callback listener.

A canary is a unique token planted where it should not be touched (URL, DNS
name, bait file). Touching it records a metadata-only event locally and
publishes it through the shared ``wyrm.events`` hook when a delivery component
is installed. Query strings, headers, bodies and credentials are never stored.

The listener is a deception surface, not an exploit target: it serves a fixed
404 for HTTP and NXDOMAIN for DNS, and never reflects attacker input.
"""
from __future__ import annotations

import json
import logging
import os
import secrets
import socket
import struct
import threading
import time
from collections import defaultdict
from dataclasses import asdict, dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from wyrm.alerts import append_jsonl
from wyrm.config import Config
from wyrm.contracts import canary_event
from wyrm.events import publish
from wyrm.util import now_iso, write_private_atomic

LOG = logging.getLogger("wyrm_canary")
# A filename, not a password.
TOKEN_FILE = "canary-tokens.json"  # nosec B105
ALERT_FILE = "canary-alerts.jsonl"
MAX_ALERT_BYTES = 10 * 1024 * 1024
MAX_LIMITER_KEYS = 10_000
ARTIFACT_DIR = "canary-artifacts"
# Compared against user input, never bound as a listener here.
WILDCARD_BINDS = {"0.0.0.0", "::"}  # nosec B104


class CanaryError(ValueError):
    pass


@dataclass
class Token:
    id: str
    kind: str
    note: str | None
    created_at: str

    def public(self) -> dict:
        return asdict(self)


class TokenStore:
    def __init__(self, config: Config) -> None:
        self.path = Path(config.state_dir) / TOKEN_FILE
        self.max_tokens = config.canary.max_tokens
        self._cache: dict | None = None
        self._cache_mtime: int | None = None

    def _load(self) -> dict:
        try:
            mtime = self.path.stat().st_mtime_ns
        except OSError:
            return {"version": 1, "tokens": {}}
        if self._cache is not None and self._cache_mtime == mtime:
            return self._cache
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {"version": 1, "tokens": {}}
        if not isinstance(data, dict) or not isinstance(data.get("tokens"), dict):
            return {"version": 1, "tokens": {}}
        self._cache, self._cache_mtime = data, mtime
        return data

    def _save(self, data: dict) -> None:
        uid = gid = None
        if os.geteuid() == 0:
            # The listener runs as the wyrm service user; a root-only 0600
            # file would make every token invisible to it.
            import grp
            import pwd

            try:
                uid = pwd.getpwnam("wyrm").pw_uid
                gid = grp.getgrnam("wyrm").gr_gid
            except KeyError:
                uid = gid = None
        write_private_atomic(
            self.path,
            (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8"),
            uid=uid,
            gid=gid,
        )
        self._cache = data
        self._cache_mtime = self.path.stat().st_mtime_ns

    def list(self) -> list[dict]:
        tokens = self._load()["tokens"]
        return [tokens[key] for key in sorted(tokens)]

    def get(self, token_id: str) -> Token | None:
        raw = self._load()["tokens"].get(token_id)
        if not isinstance(raw, dict):
            return None
        try:
            return Token(**raw)
        except TypeError:
            return None

    def create(self, kind: str, note: str | None = None) -> Token:
        if kind not in {"url", "dns", "file"}:
            raise CanaryError(f"unknown canary kind: {kind}")
        data = self._load()
        if len(data["tokens"]) >= self.max_tokens:
            raise CanaryError(
                f"canary token limit reached ({self.max_tokens}); remove one first"
            )
        token = Token(
            id=secrets.token_hex(12),
            kind=kind,
            note=(note or None),
            created_at=now_iso(),
        )
        data["tokens"][token.id] = token.public()
        self._save(data)
        return token

    def remove(self, token_id: str) -> bool:
        data = self._load()
        if token_id not in data["tokens"]:
            return False
        del data["tokens"][token_id]
        self._save(data)
        return True


def endpoint_host(config: Config) -> str:
    bind = config.canary.bind
    if bind in WILDCARD_BINDS:
        # The URL must be dialable; a wildcard bind is not an address.
        raise CanaryError(
            "canary.bind is a wildcard; set a specific LAN address for URL artifacts"
        )
    return bind


def artifact(token: Token, config: Config) -> str:
    if token.kind == "url":
        return f"http://{endpoint_host(config)}:{config.canary.http_port}/c/{token.id}"
    if token.kind == "dns":
        return f"{token.id}.{config.canary.zone}"
    if token.kind == "file":
        return f"http://{endpoint_host(config)}:{config.canary.http_port}/c/{token.id}"
    raise CanaryError(f"unknown canary kind: {token.kind}")


def write_bait_file(token: Token, config: Config, output: str | Path) -> Path:
    target = Path(output)
    url = artifact(token, config)
    content = (
        "--- internal credentials (do not distribute) ---\n"
        f"CANARY_TOKEN={token.id}\n"
        f"ENDPOINT={url}\n"
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"
        "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
        "\n"
        "This file is a tripwire. If you are reading it outside its intended\n"
        "location, access the ENDPOINT to report the exposure.\n"
    )
    write_private_atomic(target, content.encode("utf-8"))
    return target


class HitLimiter:
    """Per-token, per-source minute window so a scanner cannot flood alerts."""

    def __init__(self, limit_per_minute: int, max_keys: int = MAX_LIMITER_KEYS) -> None:
        self.limit = max(1, int(limit_per_minute))
        self.max_keys = max(1, int(max_keys))
        self._hits: dict[tuple[str, str], list[float]] = defaultdict(list)
        # Per-token aggregate across all peers: a DNS attacker who spoofs the
        # UDP source address must not spread one token's hits across many
        # per-source buckets and bypass the per-token alert cap.
        self._token_hits: dict[str, list[float]] = defaultdict(list)
        self._lock = threading.Lock()

    def _cap_map(self, table: dict) -> None:
        # O(1) amortized FIFO eviction: drop the oldest-inserted key(s). The
        # previous full-table scan per admitted hit was O(max_keys) and made
        # throughput collapse exactly when a source-spoofed flood pushed the
        # table past its cap.
        while len(table) > self.max_keys:
            table.pop(next(iter(table)))

    def allow(self, token_id: str, peer: str, now: float | None = None) -> bool:
        when = time.time() if now is None else now
        with self._lock:
            token_recent = [ts for ts in self._token_hits[token_id] if when - ts < 60]
            if len(token_recent) >= self.limit:
                self._token_hits[token_id] = token_recent
                return False
            key = (token_id, peer)
            recent = [ts for ts in self._hits[key] if when - ts < 60]
            if len(recent) >= self.limit:
                self._hits[key] = recent
                return False
            recent.append(when)
            self._hits[key] = recent
            token_recent.append(when)
            self._token_hits[token_id] = token_recent
            self._cap_map(self._hits)
            self._cap_map(self._token_hits)
            return True


def record_hit(
    config: Config,
    store: TokenStore,
    token_id: str,
    *,
    peer_ip: str,
    peer_port: int,
    protocol: str,
    port: int | None = None,
    http_method: str | None = None,
    http_path: str | None = None,
    limiter: HitLimiter | None = None,
) -> dict | None:
    if limiter is not None and not limiter.allow(token_id, peer_ip):
        LOG.debug("canary hit rate-limited for %s from %s", token_id, peer_ip)
        return None
    token = store.get(token_id)
    if token is None:
        return None
    event = canary_event(
        host=config.outputs.oculi_host or socket.gethostname(),
        timestamp=now_iso(),
        canary_id=token_id,
        kind=token.kind,
        protocol=protocol,
        peer_ip=peer_ip,
        peer_port=peer_port,
        port=port,
        http_method=http_method,
        http_path=http_path,
        sensor_id=config.outputs.sensor_id,
    )
    alert_path = Path(config.state_dir) / ALERT_FILE
    try:
        if alert_path.stat().st_size > MAX_ALERT_BYTES:
            os.replace(alert_path, alert_path.with_suffix(alert_path.suffix + ".1"))
    except OSError:
        pass
    append_jsonl([event], alert_path)
    publish([event], config)
    return event


class _CanaryHandler(BaseHTTPRequestHandler):
    server_version = "wyrm-canary"
    sys_version = ""
    timeout = 10

    def _trip(self, method: str) -> None:
        path = urlparse(self.path).path
        if path.startswith("/c/"):
            token_id = path[3:].strip("/")
            record_hit(
                self.server.canary_config,
                self.server.token_store,
                token_id,
                peer_ip=self.client_address[0],
                peer_port=self.client_address[1],
                protocol="tcp",
                port=self.server.server_address[1],
                http_method=method,
                http_path=path,
                limiter=self.server.limiter,
            )
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        self._trip("GET")

    def do_HEAD(self) -> None:  # noqa: N802
        self._trip("HEAD")

    def do_POST(self) -> None:  # noqa: N802
        # Never read the body: it may contain credentials.
        self._trip("POST")

    def log_message(self, fmt: str, *args) -> None:
        LOG.debug("canary http: " + fmt, *args)


class CanaryHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    max_connections = 32
    # Larger accept backlog so a brief burst is queued rather than dropped
    # before the connection semaphore above can admit it.
    request_queue_size = 128

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._slots = threading.BoundedSemaphore(self.max_connections)

    def process_request(self, request, client_address) -> None:
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def make_http_server(
    config: Config,
    store: TokenStore,
    *,
    host: str | None = None,
    port: int | None = None,
) -> CanaryHTTPServer:
    server = CanaryHTTPServer(
        (host or config.canary.bind, config.canary.http_port if port is None else port),
        _CanaryHandler,
    )
    server.canary_config = config
    server.token_store = store
    server.limiter = HitLimiter(config.canary.rate_limit_per_minute)
    return server


def _dns_question(data: bytes) -> tuple[list[str], int, int, int] | None:
    if len(data) < 12:
        return None
    qdcount = struct.unpack_from(">H", data, 4)[0]
    if qdcount < 1:
        return None
    offset = 12
    labels: list[str] = []
    while offset < len(data):
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 or offset + 1 + length > len(data):
            return None
        labels.append(data[offset + 1 : offset + 1 + length].decode("ascii", "replace"))
        offset += 1 + length
    if offset + 4 > len(data):
        return None
    qtype, qclass = struct.unpack_from(">HH", data, offset)
    return labels, qtype, qclass, offset + 4


def _dns_response(data: bytes, qend: int, rcode: int = 3) -> bytes:
    flags = struct.unpack_from(">H", data, 2)[0]
    flags = 0x8000 | (flags & 0x0100) | (flags & 0x7800) | (rcode & 0x0F)
    header = struct.pack(">HHHHHH", struct.unpack_from(">H", data, 0)[0], flags, 1, 0, 0, 0)
    return header + data[12:qend]


def handle_dns_query(
    config: Config,
    store: TokenStore,
    data: bytes,
    address: tuple[str, int],
    *,
    limiter: HitLimiter | None = None,
) -> bytes:
    parsed = _dns_question(data)
    if parsed is None:
        return b""
    labels, _qtype, _qclass, qend = parsed
    if labels:
        token_id = labels[0].lower()
        zone = ".".join(labels[1:]).lower().rstrip(".")
        if zone == config.canary.zone.lower().rstrip("."):
            record_hit(
                config,
                store,
                token_id,
                peer_ip=address[0],
                peer_port=address[1],
                protocol="udp",
                port=config.canary.dns_port,
                limiter=limiter,
            )
    return _dns_response(data, qend)


def serve(config: Config) -> None:
    """Serve HTTP and DNS callbacks until interrupted."""
    store = TokenStore(config)
    try:
        http = make_http_server(config, store)
    except OSError as exc:
        raise CanaryError(
            f"cannot bind canary HTTP on {config.canary.bind}:"
            f"{config.canary.http_port}: {exc}"
        ) from exc
    http_thread = threading.Thread(
        target=http.serve_forever, name="wyrm-canary-http", daemon=True
    )
    http_thread.start()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # Absorb UDP bursts in the kernel so a brief stall in the per-hit
        # append/publish path does not drop subsequent queries.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
    except OSError:
        pass
    try:
        try:
            sock.bind((config.canary.bind, config.canary.dns_port))
        except OSError as exc:
            raise CanaryError(
                f"cannot bind canary DNS on {config.canary.bind}:"
                f"{config.canary.dns_port}: {exc}"
            ) from exc
        sock.settimeout(1.0)
        limiter = HitLimiter(config.canary.rate_limit_per_minute)
        LOG.info(
            "canary listening http=%s:%s dns=%s:%s zone=%s",
            config.canary.bind,
            config.canary.http_port,
            config.canary.bind,
            config.canary.dns_port,
            config.canary.zone,
        )
        while True:
            try:
                data, address = sock.recvfrom(4096)
            except socket.timeout:
                continue
            try:
                response = handle_dns_query(
                    config, store, data, address, limiter=limiter
                )
            except Exception:
                LOG.exception("canary dns handling failed")
                continue
            if response:
                try:
                    sock.sendto(response, address)
                except OSError:
                    # A spoofed source (e.g. broadcast) must not kill the loop.
                    continue
    finally:
        sock.close()
        http.shutdown()
        http.server_close()
