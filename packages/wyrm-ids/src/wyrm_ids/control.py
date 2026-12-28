"""Local authenticated control API.

Loopback by default; a private LAN bind is allowed only with a bearer token.
The profile artifact endpoint is one-time: it streams the bytes, marks the
profile consumed and deletes the server artifact. Metadata never contains a
PSK, private key or artifact bytes.
"""
from __future__ import annotations

import hmac
import ipaddress
import ssl
import json
import logging
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from wyrm import __version__
from wyrm.config import Config
from . import enforcer
from .health import collect_health

try:  # wyrm-vpn is an optional add-on
    from wyrm_vpn import ike_peers
    from wyrm_vpn.profiles import ProfileError, ProfileStore, build_configured_profile
    from wyrm_vpn.vpn import WireGuardProvider, read_vpn_live_state
except ImportError:  # pragma: no cover - exercised by the package matrix
    ike_peers = None  # type: ignore[assignment]
    WireGuardProvider = None  # type: ignore[assignment]

    class ProfileError(Exception):
        """Profile operations are unavailable without wyrm-vpn."""

    class ProfileStore:
        """Placeholder that keeps the control server up without wyrm-vpn."""

        def __init__(self, path=None):
            self.path = path

        def list(self):
            raise ProfileError("wyrm-vpn is not installed")

        def get(self, profile_id):
            raise ProfileError("wyrm-vpn is not installed")

        def issue(self, *args, **kwargs):
            raise ProfileError("wyrm-vpn is not installed")

        def consume(self, *args, **kwargs):
            raise ProfileError("wyrm-vpn is not installed")

        def rotate(self, *args, **kwargs):
            raise ProfileError("wyrm-vpn is not installed")

        def revoke(self, *args, **kwargs):
            raise ProfileError("wyrm-vpn is not installed")

    def build_configured_profile(*args, **kwargs):
        raise ProfileError("wyrm-vpn is not installed")

    def read_vpn_live_state(config):
        return {}

LOG = logging.getLogger("wyrm_ids.control")

MAX_BODY = 64 * 1024


def _is_loopback(address: str) -> bool:
    try:
        return ipaddress.ip_address(str(address).split("%")[0]).is_loopback
    except ValueError:
        return str(address) == "localhost"
CONTENT_TYPES = {
    "ikev2-psk": "application/x-apple-aspen-config",
    "ikev2-psk-android": "text/plain; charset=utf-8",
    "wireguard": "text/plain; charset=utf-8",
}
EXTENSIONS = {
    "ikev2-psk": ".mobileconfig",
    "ikev2-psk-android": ".txt",
    "wireguard": ".conf",
}


def _error_status(exc: ProfileError) -> int:
    message = str(exc).lower()
    if "unknown profile" in message:
        return 404
    if any(
        marker in message
        for marker in ("revoked", "already been downloaded", "expired")
    ):
        return 410
    if any(
        marker in message
        for marker in (
            "endpoint",
            "provider",
            "cannot resolve",
            "no wireguard peer",
            "server key",
            "client-generated",
        )
    ):
        return 409
    return 400


AUTH_FAILURE_LIMIT = 10
AUTH_FAILURE_WINDOW = 60.0


class _ControlHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    max_connections = 32
    # Larger accept backlog so a brief burst is queued rather than dropped
    # before the connection semaphore above can admit it.
    request_queue_size = 128

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._slots = threading.BoundedSemaphore(self.max_connections)
        self._auth_lock = threading.Lock()
        self._auth_failures: dict[str, list[float]] = {}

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

    def auth_blocked(self, peer: str) -> bool:
        import time

        with self._auth_lock:
            recent = [
                ts for ts in self._auth_failures.get(peer, [])
                if time.time() - ts < AUTH_FAILURE_WINDOW
            ]
            self._auth_failures[peer] = recent
            return len(recent) >= AUTH_FAILURE_LIMIT

    def auth_failed(self, peer: str) -> None:
        import time

        with self._auth_lock:
            self._auth_failures.setdefault(peer, []).append(time.time())


class _ControlHandler(BaseHTTPRequestHandler):
    server_version = "wyrm-control/1"
    sys_version = ""
    timeout = 10

    def log_message(self, fmt: str, *args) -> None:
        # Never log headers, bodies or artifact bytes.
        LOG.info("%s %s", self.command, urlparse(self.path).path)

    @property
    def config(self) -> Config:
        return self.server.config  # type: ignore[attr-defined]

    @property
    def store(self) -> ProfileStore:
        return self.server.store  # type: ignore[attr-defined]

    def _authorized(self) -> bool:
        peer = self.client_address[0]
        header = self.headers.get("Authorization", "")
        # Validate the token before consulting the failure counter: a client
        # that presents the correct bearer token is never locked out by a
        # shared per-IP failure bucket (every loopback client shares the
        # 127.0.0.1 peer address, so keying the lockout on it would let one
        # unauthenticated local process deny service to the operator).
        if header.startswith("Bearer ") and hmac.compare_digest(
            header[7:], self.server.token  # type: ignore[attr-defined]
        ):
            return True
        if self.server.auth_blocked(peer):  # type: ignore[attr-defined]
            self._json(429, {"error": "too many authentication failures"})
            return False
        self.server.auth_failed(peer)  # type: ignore[attr-defined]
        if not header.startswith("Bearer "):
            self._json(401, {"error": "missing bearer token"})
        else:
            self._json(401, {"error": "invalid bearer token"})
        return False

    def _json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            # A client that times out or closes early is not a server error.
            LOG.debug("control client disconnected before response")

    def _artifact(self, status: int, body: bytes, kind: str, name: str) -> None:
        safe = re.sub(r"[^A-Za-z0-9_.-]", "_", name) or "wyrm"
        self.send_response(status)
        self.send_header("Content-Type", CONTENT_TYPES.get(kind, "application/octet-stream"))
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header(
            "Content-Disposition",
            f'attachment; filename="{safe}{EXTENSIONS.get(kind, ".profile")}"',
        )
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            LOG.debug("control client disconnected during artifact download")

    def _body(self) -> dict | None:
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            self._json(400, {"error": "invalid content length"})
            return None
        if length < 0 or length > MAX_BODY:
            self._json(413, {"error": "request body too large"})
            return None
        raw = self.rfile.read(length) if length else b""
        if not raw:
            return {}
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            self._json(400, {"error": "invalid JSON"})
            return None
        if not isinstance(payload, dict):
            self._json(400, {"error": "JSON body must be an object"})
            return None
        return payload

    def _profile_entry(self, profile_id: str) -> dict | None:
        # Look up one profile directly instead of materializing + scanning the
        # whole store on every artifact/rotate/delete request.
        return self.store.get(profile_id)

    def _action_call(self, request: dict) -> None:
        request["actor"] = "oculi-control"
        request["actor_ip"] = self.client_address[0]
        try:
            result = enforcer.request(request)
        except OSError as exc:
            self._json(
                503,
                {"supported": False, "error": f"enforcer unavailable: {exc}"},
            )
            return
        if result.get("ok"):
            if isinstance(result.get("capabilities"), dict):
                details = result["capabilities"]
                supported = [
                    name
                    for name, entry in details.items()
                    if isinstance(entry, dict) and entry.get("supported")
                ]
                self._json(
                    200,
                    {"ok": True, "capabilities": supported, "details": details},
                )
                return
            action = result.get("action")
            if isinstance(action, dict):
                self._json(200, {"ok": True, **action})
                return
            self._json(200, result)
            return
        error = str(result.get("error") or "enforcer error")
        if error == "unknown action":
            status = 404
        elif "refusing" in error:
            status = 403
        elif "rate limit" in error:
            status = 429
        elif "unsupported" in error:
            status = 409
        else:
            status = 400
        self._json(status, result)

    def _handle(self, method: str) -> None:
        if not self._authorized():
            return
        path = urlparse(self.path).path.rstrip("/")
        prefix = "/api/v1"
        if not path.startswith(prefix):
            self._json(404, {"error": "not found"})
            return
        route = path[len(prefix) :]

        if method == "GET" and route == "/version":
            self._json(200, {"version": __version__, "schema_version": 1})
            return
        if method == "GET" and route == "/health":
            result = collect_health(self.config)
            self._json(200, result)
            return
        if method == "GET" and route == "/actions/capabilities":
            self._action_call({"verb": "capabilities"})
            return
        if route.startswith("/actions/"):
            rest = route[len("/actions/") :]
            if method == "GET" and rest and "/" not in rest:
                self._action_call({"verb": "status", "params": {"id": rest}})
                return
            if method == "POST" and rest and "/" not in rest:
                if rest not in {"block", "unblock", "deauth", "quarantine"}:
                    self._json(400, {"error": "unknown action"})
                    return
                payload = self._body()
                if payload is None:
                    return
                params = (
                    payload["params"]
                    if isinstance(payload.get("params"), dict)
                    else payload
                )
                self._action_call({"verb": rest, "params": params})
                return
            self._json(404, {"error": "not found"})
            return
        if method == "POST" and route == "/vpn/verify":
            payload = self._body()
            if payload is None:
                return
            snapshot = read_vpn_live_state(self.config)
            if snapshot is None:
                self._json(
                    501,
                    {
                        "supported": False,
                        "error": "live VPN verification is not running",
                    },
                )
                return
            self._json(200, snapshot)
            return
        if method == "GET" and route == "/vpn/profiles":
            self._json(200, {"profiles": self.store.list()})
            return
        if method == "POST" and route == "/vpn/profiles":
            payload = self._body()
            if payload is None:
                return
            name = payload.get("name")
            kind = payload.get("kind", "ikev2-psk")
            rotate_secret = payload.get("rotate_secret", False)
            ttl = payload.get("ttl_seconds", 86400)
            if not isinstance(name, str) or not name.strip():
                self._json(400, {"error": "name is required"})
                return
            if kind not in CONTENT_TYPES:
                self._json(
                    400,
                    {
                        "error": (
                            "kind must be ikev2-psk, ikev2-psk-android or "
                            "wireguard"
                        )
                    },
                )
                return
            if not isinstance(ttl, int) or not 60 <= ttl <= 7 * 86400:
                self._json(400, {"error": "ttl_seconds must be 60..604800"})
                return
            if not isinstance(rotate_secret, bool):
                self._json(400, {"error": "rotate_secret must be true or false"})
                return
            try:
                artifact, endpoint = build_configured_profile(
                    self.config,
                    name.strip(),
                    kind,
                    rotate_secret=rotate_secret,
                )
                profile = self.store.issue(
                    name=name.strip(),
                    kind=kind,
                    endpoint=endpoint,
                    payload=artifact,
                    ttl_seconds=ttl,
                )
            except ProfileError as exc:
                self._json(_error_status(exc), {"error": str(exc)})
                return
            self._json(201, {"profile": profile.public()})
            return

        if route.startswith("/vpn/profiles/"):
            rest = route[len("/vpn/profiles/") :]
            parts = rest.split("/")
            profile_id = parts[0]
            action = parts[1] if len(parts) > 1 else ""
            entry = self._profile_entry(profile_id)
            if entry is None:
                self._json(404, {"error": "unknown profile"})
                return
            if method == "GET" and action == "artifact":
                if not _is_loopback(self.server.server_address[0]):
                    # The artifact carries a PSK or private key, and this API
                    # is plain HTTP: never stream it beyond loopback.
                    self._json(
                        403,
                        {"error": "artifact delivery requires a loopback control API"},
                    )
                    return
                try:
                    artifact = self.store.consume(profile_id)
                except ProfileError as exc:
                    self._json(_error_status(exc), {"error": str(exc)})
                    return
                self._artifact(
                    200, artifact, str(entry.get("kind")), str(entry.get("name"))
                )
                return
            if method == "POST" and action == "rotate":
                payload = self._body()
                if payload is None:
                    return
                ttl = payload.get("ttl_seconds", 86400)
                if not isinstance(ttl, int) or not 60 <= ttl <= 7 * 86400:
                    self._json(400, {"error": "ttl_seconds must be 60..604800"})
                    return
                try:
                    artifact, _endpoint = build_configured_profile(
                        self.config,
                        str(entry.get("name")),
                        str(entry.get("kind")),
                        rotate_secret=True,
                    )
                    profile = self.store.rotate(
                        profile_id, artifact, ttl_seconds=ttl
                    )
                except ProfileError as exc:
                    self._json(_error_status(exc), {"error": str(exc)})
                    return
                self._json(
                    201,
                    {
                        "profile": profile.public(),
                        "rotated_from": profile_id,
                        "rotated_to": profile.id,
                    },
                )
                return
            if method == "DELETE" and not action:
                was_revoked = bool(entry.get("revoked"))
                try:
                    self.store.revoke(profile_id)
                except ProfileError as exc:
                    self._json(_error_status(exc), {"error": str(exc)})
                    return
                name = str(entry.get("name") or "")
                kind = str(entry.get("kind") or "")
                still_active = any(
                    str(row.get("name") or "") == name
                    and str(row.get("kind") or "") == kind
                    and not row.get("revoked")
                    for row in self.store.list()
                )
                if name and not was_revoked and not still_active:
                    if kind == "wireguard":
                        # Revoke the underlying WireGuard peer too: removing the
                        # artifact alone leaves the client connected.
                        if WireGuardProvider is not None:
                            try:
                                WireGuardProvider(self.config).revoke_peer(name)
                            except Exception:
                                LOG.exception("wireguard peer revocation failed for %s", name)
                    else:
                        try:
                            ike_peers.remove(self.config, name)
                        except OSError:
                            pass
                self._json(200, {"id": profile_id, "revoked": True})
                return
        self._json(404, {"error": "not found"})

    def do_GET(self) -> None:  # noqa: N802
        self._handle("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._handle("POST")

    def do_DELETE(self) -> None:  # noqa: N802
        self._handle("DELETE")

    def do_PUT(self) -> None:  # noqa: N802
        self._json(405, {"error": "method not allowed"})

    def do_PATCH(self) -> None:  # noqa: N802
        self._json(405, {"error": "method not allowed"})


class ControlServer:
    """Start/stop the local control API on a background thread."""

    def __init__(self, config: Config, *, port: int | None = None) -> None:
        self.config = config
        self._port = port
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str | None:
        if self._httpd is None:
            return None
        host, port = self._httpd.server_address[:2]
        scheme = "https" if self.config.control.tls_cert else "http"
        return f"{scheme}://{host}:{port}/api/v1"

    def start(self) -> str:
        token = self.config.control.token
        if self.config.control.token_file:
            # The token may live in a wyrm-control-group-readable file instead
            # of inline config.json, so the packet-parsing wyrm children cannot
            # read it (config.json is group-wyrm readable).
            try:
                token = Path(self.config.control.token_file).read_text(
                    encoding="utf-8"
                ).strip()
            except OSError as exc:
                raise RuntimeError(
                    f"cannot read control.token_file: {exc}"
                ) from exc
        if not token:
            raise RuntimeError("control.token is required")
        httpd = _ControlHTTPServer(
            (
                self.config.control.bind,
                self._port if self._port is not None else self.config.control.port,
            ),
            _ControlHandler,
        )
        if self.config.control.tls_cert and self.config.control.tls_key:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(
                self.config.control.tls_cert, self.config.control.tls_key
            )
            httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
        httpd.config = self.config  # type: ignore[attr-defined]
        httpd.store = ProfileStore(  # type: ignore[attr-defined]
            Path(self.config.state_dir) / "vpn-profiles"
        )
        httpd.token = token  # type: ignore[attr-defined]
        self._httpd = httpd
        self._thread = threading.Thread(
            target=httpd.serve_forever, name="wyrm-control", daemon=True
        )
        self._thread.start()
        LOG.info("control API listening on %s", self.url)
        return self.url or ""

    def stop(self) -> None:
        if self._httpd is None:
            return
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)
        self._httpd = None
        self._thread = None
