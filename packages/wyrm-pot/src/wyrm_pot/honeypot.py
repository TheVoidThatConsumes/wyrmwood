"""Passive honeypot listeners and metadata-only event generation.

M5.1 starts TCP listeners for SSH/generic services. They accept connections,
count inbound bytes, discard them immediately, and never send protocol data,
capture payloads, credentials, or keys. Events go through the existing outbox.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import signal
import socket
import socketserver
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from wyrm.config import Config, HoneypotListenerConfig
from wyrm.contracts import honeypot_event
from wyrm.events import publish

LOG = logging.getLogger("wyrm_pot.honeypot")

RATE_WINDOW_SECONDS = 60
PER_SOURCE_LIMIT = 10
PER_LISTENER_LIMIT = 120
STATE_STALE_SECONDS = 30
MAX_CONNECTION_SECONDS = 60
MAX_ACTIVE_PER_SOURCE = 4
MAX_TOTAL_THREADS = 128


class HoneypotError(ValueError):
    pass


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _age_s(value: str | None) -> int | None:
    if not value:
        return None
    try:
        then = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return max(0, int((datetime.now(timezone.utc) - then).total_seconds()))


@dataclass
class _Window:
    window: int
    total: int = 0
    per_source: dict[str, int] = field(default_factory=dict)
    throttled: int = 0
    first_peer: tuple[str, int] | None = None


class RateLimiter:
    """Bounded per-listener and per-source event admission."""

    def __init__(
        self,
        *,
        per_source: int = PER_SOURCE_LIMIT,
        per_listener: int = PER_LISTENER_LIMIT,
        window_seconds: int = RATE_WINDOW_SECONDS,
    ) -> None:
        self.per_source = per_source
        self.per_listener = per_listener
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._state: dict[str, _Window] = {}
        self._pending: list[dict] = []

    def _roll(self, listener: str, now: float) -> None:
        window = int(now // self.window_seconds)
        state = self._state.get(listener)
        if state is None:
            self._state[listener] = _Window(window)
            return
        if state.window == window:
            return
        if state.throttled:
            peer_ip, peer_port = state.first_peer or ("0.0.0.0", 1)  # nosec B104
            self._pending.append(
                {
                    "listener": listener,
                    "peer_ip": peer_ip,
                    "peer_port": peer_port,
                    "throttled_count": state.throttled,
                    "window_start": state.window * self.window_seconds,
                }
            )
        self._state[listener] = _Window(window)

    def allow(self, listener: str, peer_ip: str, peer_port: int, now: float) -> bool:
        with self._lock:
            self._roll(listener, now)
            state = self._state[listener]
            source_count = state.per_source.get(peer_ip, 0)
            if (
                state.total >= self.per_listener
                or source_count >= self.per_source
            ):
                state.throttled += 1
                if state.first_peer is None:
                    state.first_peer = (peer_ip, peer_port)
                return False
            state.total += 1
            state.per_source[peer_ip] = source_count + 1
            return True

    def flush(self, now: float | None = None) -> list[dict]:
        current = time.time() if now is None else now
        with self._lock:
            for listener in list(self._state):
                self._roll(listener, current)
            pending = self._pending
            self._pending = []
            return pending


class _HoneypotTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, handler, family):
        self.address_family = family
        self._slots = threading.BoundedSemaphore(MAX_TOTAL_THREADS)
        super().__init__(address, handler)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        server: "_HoneypotTCPServer" = self.server  # type: ignore[assignment]
        hp: HoneypotServer = server.honeypot
        listener = server.listener
        semaphore = hp._semaphores[listener.name]
        if not semaphore.acquire(blocking=False):
            hp._record_rejected(listener.name)
            return
        source_acquired = False
        peer_ip = ""
        try:
            hp._record_connection()
            peer_ip, peer_port = self.client_address[0], int(self.client_address[1])
            if not hp._acquire_source(peer_ip):
                hp._record_rejected(listener.name)
                return
            source_acquired = True
            connection_id = uuid.uuid4().hex
            started = time.monotonic()
            deadline = started + MAX_CONNECTION_SECONDS
            hp._emit(
                listener,
                "connected",
                peer_ip,
                peer_port,
                connection_id,
                duration_ms=0,
                bytes_in=0,
                bytes_out=0,
            )
            # A blocking recv must never outlive the connection deadline; cap
            # the socket timeout so an idle connection cannot hold its worker
            # thread for the full (up to 300s) read_timeout_s.
            self.request.settimeout(min(listener.read_timeout_s, MAX_CONNECTION_SECONDS))
            bytes_in = 0
            outcome = "closed"
            reason = None
            while not hp._stop.is_set() and time.monotonic() < deadline:
                try:
                    chunk = self.request.recv(4096)
                except socket.timeout:
                    outcome = "timeout"
                    reason = "read timeout"
                    break
                except OSError:
                    outcome = "closed"
                    reason = "socket error"
                    break
                if not chunk:
                    break
                # Count and immediately discard; never store or forward bytes.
                bytes_in += len(chunk)
            else:
                if not hp._stop.is_set():
                    outcome = "timeout"
                    reason = "connection deadline"
            duration_ms = int((time.monotonic() - started) * 1000)
            hp._emit(
                listener,
                outcome,
                peer_ip,
                peer_port,
                connection_id,
                duration_ms=duration_ms,
                bytes_in=bytes_in,
                bytes_out=0,
                reason=reason,
            )
        finally:
            try:
                self.request.close()
            except OSError:
                pass
            if source_acquired:
                hp._release_source(peer_ip)
            semaphore.release()


def _netns_inode(path: str) -> int | None:
    try:
        return os.stat(path).st_ino
    except OSError:
        return None


def in_host_netns() -> bool:
    """True when the process runs in the initial network namespace.

    pid 1 always lives in the host netns (on systemd hosts and in containers,
    where the container netns is the deployment's "host"). Used to keep the
    honeypot netns profile honest: it must refuse to bind on the host.
    """
    ours = _netns_inode("/proc/self/ns/net")
    init = _netns_inode("/proc/1/ns/net")
    if ours is None or init is None:
        # Cannot determine: fail closed. The netns profile must refuse to bind
        # when it cannot prove it is inside a namespace (e.g. under
        # ProtectProc=invisible, which hides /proc/1/ns/net), rather than
        # silently binding on the host and promising isolation it does not
        # provide.
        return True
    return ours == init


class HoneypotServer:
    def __init__(
        self,
        config: Config,
        *,
        event_sink=None,
        state_path: str | os.PathLike[str] | None = None,
    ) -> None:
        self.config = config
        self.event_sink = event_sink or (lambda event: emit_honeypot_event(config, event))
        self.state_path = (
            Path(state_path)
            if state_path is not None
            else Path(config.state_dir) / "honeypot-state.json"
        )
        self.limiter = RateLimiter()
        self._servers: list[_HoneypotTCPServer] = []
        self._threads: list[threading.Thread] = []
        self._summary_thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._stopped = False
        self._lock = threading.Lock()
        self._semaphores: dict[str, threading.BoundedSemaphore] = {}
        self._active_sources: dict[str, int] = {}
        self._source_lock = threading.Lock()
        self._state = {
            "status": "starting",
            "listeners": [],
            "connections": 0,
            "events": 0,
            "dropped_events": 0,
            "throttled": 0,
            "rejected_connections": 0,
            "updated_at": _now_iso(),
            "last_error": None,
        }
        # Set by the _record_* / _emit mutation paths; _summary_loop only
        # rewrites the state file when this is set (or on a heartbeat), so an
        # idle honeypot does not fsync a full JSON file every second.
        self._dirty = False

    def _acquire_source(self, peer_ip: str) -> bool:
        with self._source_lock:
            active = self._active_sources.get(peer_ip, 0)
            if active >= MAX_ACTIVE_PER_SOURCE:
                return False
            self._active_sources[peer_ip] = active + 1
            return True

    def _release_source(self, peer_ip: str) -> None:
        with self._source_lock:
            active = self._active_sources.get(peer_ip, 0)
            if active <= 1:
                self._active_sources.pop(peer_ip, None)
            else:
                self._active_sources[peer_ip] = active - 1

    def _listener_state(self, listener: HoneypotListenerConfig, status: str) -> dict:
        return {
            "name": listener.name,
            "service": listener.service,
            "bind": listener.bind,
            "port": listener.port,
            "protocol": listener.protocol,
            "status": status,
        }

    def _write_state(self) -> None:
        with self._lock:
            state = json.loads(json.dumps(self._state))
            state["updated_at"] = _now_iso()
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.state_path.parent),
            prefix=".honeypot-state.",
            suffix=".tmp",
        )
        tmp = Path(tmp_name)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(state, fh, indent=2, sort_keys=True)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.state_path)
            os.chmod(self.state_path, 0o600)
        except Exception:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise

    def _record_connection(self) -> None:
        with self._lock:
            self._state["connections"] += 1
            self._dirty = True

    def _record_rejected(self, listener_name: str) -> None:
        with self._lock:
            self._state["rejected_connections"] += 1
            self._state["last_error"] = f"connection cap reached: {listener_name}"
            self._dirty = True

    def _record_event(self, error: str | None = None) -> None:
        with self._lock:
            self._state["events"] += 1
            if error:
                self._state["last_error"] = error
            self._dirty = True

    def _emit(
        self,
        listener: HoneypotListenerConfig,
        outcome: str,
        peer_ip: str,
        peer_port: int,
        connection_id: str,
        *,
        duration_ms: int,
        bytes_in: int,
        bytes_out: int,
        reason: str | None = None,
        throttled_count: int | None = None,
        bypass_limit: bool = False,
    ) -> None:
        now = time.time()
        if not bypass_limit and not self.limiter.allow(
            listener.name, peer_ip, peer_port, now
        ):
            with self._lock:
                self._state["throttled"] += 1
                self._dirty = True
            return
        event = honeypot_event(
            host=self.config.outputs.oculi_host or socket.gethostname(),
            timestamp=_now_iso(),
            listener=listener.name,
            service=listener.service,
            port=listener.port,
            protocol=listener.protocol,
            outcome=outcome,
            peer_ip=peer_ip,
            peer_port=peer_port,
            connection_id=connection_id,
            duration_ms=duration_ms,
            bytes_in=bytes_in,
            bytes_out=bytes_out,
            reason=reason,
            throttled_count=throttled_count,
            sensor_id=self.config.outputs.sensor_id,
        )
        try:
            self.event_sink(event)
            self._record_event()
        except Exception as exc:
            LOG.exception("honeypot event delivery failed")
            self._record_event(str(exc))

    def _summary_loop(self) -> None:
        last_write = time.monotonic()
        while not self._stop.wait(1.0):
            # Write only when counters changed, plus a heartbeat every 15s to
            # keep state.updated_at fresh (STATE_STALE_SECONDS is 30), so an
            # idle honeypot does not fsync a full JSON file every second.
            if self._dirty or time.monotonic() - last_write >= 15.0:
                self._write_state()
                self._dirty = False
                last_write = time.monotonic()
            for summary in self.limiter.flush():
                listener = next(
                    (
                        listener
                        for listener in self.config.honeypot.listeners
                        if listener.name == summary["listener"]
                    ),
                    None,
                )
                if listener is None:
                    continue
                self._emit(
                    listener,
                    "rate_limited",
                    summary["peer_ip"],
                    int(summary["peer_port"]),
                    f"rate-limit-{listener.name}-{int(summary['window_start'])}",
                    duration_ms=0,
                    bytes_in=0,
                    bytes_out=0,
                    reason="rate limit",
                    throttled_count=int(summary["throttled_count"]),
                    bypass_limit=True,
                )

    def start(self) -> None:
        hp = self.config.honeypot
        if not hp.enabled:
            raise HoneypotError("honeypot is disabled")
        if hp.deployment_profile == "netns" and in_host_netns():
            # Audit W-3: the netns profile previously bound on the host while
            # skipping the confirmation gate, promising isolation it did not
            # provide. The daemon does not create namespaces itself; the netns
            # profile is only valid when the process is already inside one
            # (ip netns exec <ns> wyrm honeypot run).
            raise HoneypotError(
                "honeypot.deployment_profile=netns requires running inside a "
                "network namespace (e.g. ip netns exec <ns> wyrm honeypot "
                "run); refusing to bind on the host under a netns profile. "
                "For host deployment use the host profile with "
                "wyrm honeypot enable --confirm-host."
            )
        if hp.deployment_profile == "host" and not hp.host_deployment_confirmed:
            raise HoneypotError(
                "host honeypot deployment is not confirmed; "
                "run: wyrm honeypot enable --confirm-host"
            )
        if not hp.listeners:
            raise HoneypotError("honeypot.enabled requires listeners")
        if not hp.allowed_bind_addresses or not hp.allowed_ports:
            raise HoneypotError(
                "honeypot requires allowed_bind_addresses and allowed_ports"
            )
        try:
            allowed_addrs = {
                str(ipaddress.ip_address(value)) for value in hp.allowed_bind_addresses
            }
        except ValueError as exc:
            raise HoneypotError("invalid honeypot.allowed_bind_addresses") from exc
        allowed_ports = set(hp.allowed_ports)
        for listener in hp.listeners:
            try:
                listener_addr = str(ipaddress.ip_address(listener.bind))
            except ValueError as exc:
                raise HoneypotError(
                    f"{listener.name}: invalid bind address"
                ) from exc
            if listener_addr not in allowed_addrs:
                raise HoneypotError(
                    f"{listener.name}: bind {listener.bind} is not in the allowlist"
                )
            if listener.port not in allowed_ports:
                raise HoneypotError(
                    f"{listener.name}: port {listener.port} is not in the allowlist"
                )
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self._state["status"] = "starting"
        self._state["listeners"] = [
            self._listener_state(listener, "starting")
            for listener in self.config.honeypot.listeners
        ]
        try:
            for listener in self.config.honeypot.listeners:
                family = socket.AF_INET6 if ":" in listener.bind else socket.AF_INET
                try:
                    server = _HoneypotTCPServer(
                        (listener.bind, listener.port), _Handler, family
                    )
                except OSError as exc:
                    raise HoneypotError(
                        f"cannot bind {listener.bind}:{listener.port}: {exc}"
                    ) from exc
                server.honeypot = self  # type: ignore[attr-defined]
                server.listener = listener  # type: ignore[attr-defined]
                self._servers.append(server)
                self._semaphores[listener.name] = threading.BoundedSemaphore(
                    listener.max_connections
                )
                thread = threading.Thread(
                    target=server.serve_forever,
                    kwargs={"poll_interval": 0.5},
                    name=f"wyrm-honeypot-{listener.name}",
                    daemon=True,
                )
                thread.start()
                self._threads.append(thread)
                self._state["listeners"] = [
                    self._listener_state(item, "listening")
                    if item.name == listener.name
                    else state
                    for item, state in zip(
                        self.config.honeypot.listeners, self._state["listeners"]
                    )
                ]
        except Exception as exc:
            self._state["status"] = "error"
            self._state["last_error"] = str(exc)
            self._write_state()
            self.stop()
            raise

        self._state["status"] = "listening"
        self._write_state()
        self._summary_thread = threading.Thread(
            target=self._summary_loop,
            name="wyrm-honeypot-summaries",
            daemon=True,
        )
        self._summary_thread.start()

    def stop(self) -> None:
        if self._stopped:
            return
        self._stopped = True
        self._stop.set()
        for server in self._servers:
            try:
                server.shutdown()
            except Exception:
                pass
            try:
                server.server_close()
            except Exception:
                pass
        for thread in self._threads:
            thread.join(timeout=3)
        if self._summary_thread is not None:
            self._summary_thread.join(timeout=3)
        with self._lock:
            self._state["status"] = "stopped"
            for item in self._state["listeners"]:
                item["status"] = "stopped"
        self._write_state()

    def serve_forever(self) -> None:
        try:
            while not self._stop.wait(1.0):
                pass
        finally:
            self.stop()


def emit_honeypot_event(config: Config, event: dict) -> int:
    return publish([event], config)


def collect_honeypot_health(config: Config) -> dict | None:
    if not config.honeypot.enabled:
        return None
    state_path = Path(config.state_dir) / "honeypot-state.json"
    configured = [
        {
            "name": listener.name,
            "service": listener.service,
            "bind": listener.bind,
            "port": listener.port,
            "protocol": listener.protocol,
        }
        for listener in config.honeypot.listeners
    ]
    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {
            "enabled": True,
            "state": "down",
            "listeners": configured,
            "error": str(exc),
        }
    status = str(state.get("status", "unknown"))
    age = _age_s(state.get("updated_at"))
    if status == "listening" and (age is None or age > STATE_STALE_SECONDS):
        status = "stale"
    return {
        "enabled": True,
        "state": status,
        "listeners": state.get("listeners", configured),
        "connections": int(state.get("connections", 0)),
        "events": int(state.get("events", 0)),
        "dropped_events": int(state.get("dropped_events", 0)),
        "throttled": int(state.get("throttled", 0)),
        "rejected_connections": int(state.get("rejected_connections", 0)),
        "last_error": state.get("last_error"),
        "updated_age_s": age,
    }


def run_honeypot(config: Config) -> int:
    if not config.honeypot.enabled:
        print("wyrm: honeypot disabled (honeypot.enabled=false)")
        return 0
    server = HoneypotServer(config)

    def _stop(_signum, _frame):
        server.stop()

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    try:
        server.start()
    except HoneypotError as exc:
        print(f"wyrm: {exc}", flush=True)
        return 1
    print(
        "wyrm: honeypot listening on "
        + ", ".join(
            f"{listener.bind}:{listener.port}/{listener.protocol}"
            for listener in config.honeypot.listeners
        ),
        flush=True,
    )
    try:
        server.serve_forever()
    finally:
        server.stop()
    return 0
