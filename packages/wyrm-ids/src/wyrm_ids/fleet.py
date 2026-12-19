"""Signed fleet config-agent.

Oculi owns fleet state; this agent polls a signed config envelope, verifies it
with an Ed25519 public key, caches the last-good copy, and runs offline. It
never logs the bearer token, signature material, or config contents.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import ssl
import stat
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote, urlparse
from urllib.request import (
    HTTPSHandler,
    HTTPRedirectHandler,
    Request,
    build_opener,
)

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from wyrm.config import Config
from wyrm.util import write_private_atomic

LOG = logging.getLogger("wyrm_ids.fleet")
MAX_RESPONSE = 1 << 20
_MAX_CLOCK_SKEW = timedelta(minutes=5)
_MAX_ENVELOPE_LIFETIME = timedelta(hours=24)
_LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


class FleetError(ValueError):
    """Invalid fleet configuration, envelope or signature."""


def _canonical(value) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


def _parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def sensor_id(config: Config) -> str:
    value = config.fleet.sensor_id or config.outputs.sensor_id
    if not value:
        raise FleetError("fleet sensor id is not configured")
    return value


def _read_secret_file(path: str, label: str) -> str:
    p = Path(path)
    try:
        info = os.lstat(p)
    except OSError as exc:
        raise FleetError(f"cannot stat {label}: {exc}") from exc
    if stat.S_ISLNK(info.st_mode):
        raise FleetError(f"{label} must not be a symlink")
    if not stat.S_ISREG(info.st_mode):
        raise FleetError(f"{label} must be a regular file")
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise FleetError(f"{label} must not be group/world readable")
    if info.st_uid not in {0, os.geteuid()}:
        raise FleetError(f"{label} must be owned by root or the current user")
    fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        return os.read(fd, 1 << 20).decode("utf-8").strip()
    finally:
        os.close(fd)


def token(config: Config) -> str:
    if config.fleet.token_file:
        value = _read_secret_file(config.fleet.token_file, "fleet.token_file")
    else:
        value = config.fleet.token or ""
    if not value:
        raise FleetError("fleet token is not configured")
    return value


def _public_key(config: Config) -> Ed25519PublicKey:
    if config.fleet.public_key_file:
        raw = _read_secret_file(
            config.fleet.public_key_file, "fleet.public_key_file"
        )
    else:
        raw = config.fleet.public_key or ""
    if not raw:
        raise FleetError("fleet public key is not configured")
    try:
        if raw.startswith("-----BEGIN"):
            key = serialization.load_pem_public_key(raw.encode("utf-8"))
            if not isinstance(key, Ed25519PublicKey):
                raise FleetError("fleet public key is not Ed25519")
            return key
        decoded = base64.b64decode(raw, validate=True)
        if len(decoded) != 32:
            raise ValueError("raw Ed25519 keys are 32 bytes")
        return Ed25519PublicKey.from_public_bytes(decoded)
    except FleetError:
        raise
    except Exception as exc:
        raise FleetError(f"invalid fleet public key: {exc}") from exc


def verify_envelope(config: Config, envelope: dict) -> dict:
    if not isinstance(envelope, dict):
        raise FleetError("fleet response must be a JSON object")
    required = (
        "sensor_id",
        "revision",
        "config",
        "issued_at",
        "expires_at",
        "signature",
    )
    missing = [key for key in required if key not in envelope]
    if missing:
        raise FleetError("fleet envelope missing: " + ", ".join(missing))
    if envelope.get("algorithm") not in (None, "ed25519"):
        raise FleetError("fleet envelope algorithm must be ed25519")
    if envelope["sensor_id"] != sensor_id(config):
        raise FleetError("fleet envelope sensor_id mismatch")
    if not isinstance(envelope["config"], dict):
        raise FleetError("fleet envelope config must be an object")
    revision = hashlib.sha256(_canonical(envelope["config"])).hexdigest()
    if envelope["revision"] != revision:
        raise FleetError("fleet envelope revision does not match config")
    issued = _parse_ts(envelope["issued_at"])
    expires = _parse_ts(envelope["expires_at"])
    now = _now()
    if issued > now + _MAX_CLOCK_SKEW:
        raise FleetError("fleet envelope issued_at is in the future")
    if expires <= now:
        raise FleetError("fleet envelope expired")
    if expires <= issued:
        raise FleetError("fleet envelope expires_at must follow issued_at")
    if expires - issued > _MAX_ENVELOPE_LIFETIME:
        raise FleetError(
            "fleet envelope lifetime exceeds 24 hours; issue shorter envelopes"
        )
    message = _canonical(
        {
            "sensor_id": envelope["sensor_id"],
            "revision": envelope["revision"],
            "config": envelope["config"],
            "issued_at": envelope["issued_at"],
            "expires_at": envelope["expires_at"],
        }
    )
    try:
        signature = base64.b64decode(envelope["signature"], validate=True)
        _public_key(config).verify(signature, message)
    except FleetError:
        raise
    except Exception as exc:
        raise FleetError(f"fleet signature verification failed: {exc}") from exc
    return envelope


def _url(config: Config) -> str:
    base = str(config.fleet.manager_url or "").rstrip("/")
    return f"{base}/api/v1/fleet/sensors/{quote(sensor_id(config), safe='')}/config"


def _ssl_context(config: Config) -> ssl.SSLContext | None:
    url = str(config.fleet.manager_url or "")
    if not url.lower().startswith("https://"):
        return None
    context = ssl.create_default_context(cafile=config.fleet.ca_file)
    if not config.fleet.verify_tls:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    return context


def _require_secure_manager_url(config: Config) -> None:
    """The bearer token must never cross non-loopback plain HTTP."""
    parsed = urlparse(str(config.fleet.manager_url or ""))
    if parsed.scheme == "http" and (parsed.hostname or "").lower() not in _LOOPBACK_HOSTS:
        raise FleetError(
            "fleet.manager_url must use https (or loopback http): it carries "
            "a bearer token"
        )


def _no_redirect_opener(request, *, timeout, context):
    class _NoRedirect(HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None

    handlers = [_NoRedirect()]
    if context is not None:
        handlers.append(HTTPSHandler(context=context))
    return build_opener(*handlers).open(request, timeout=timeout)


def fetch_signed_config(config: Config, *, opener=_no_redirect_opener) -> dict:
    _require_secure_manager_url(config)
    request = Request(
        _url(config),
        headers={
            "Authorization": f"Bearer {token(config)}",
            "Accept": "application/json",
            "User-Agent": "wyrm-fleet/1",
        },
        method="GET",
    )
    try:
        with opener(
            request,
            timeout=config.fleet.timeout_seconds,
            context=_ssl_context(config),
        ) as response:
            raw = response.read(MAX_RESPONSE + 1)
    except Exception as exc:
        raise FleetError(f"fleet request failed: {exc}") from exc
    if len(raw) > MAX_RESPONSE:
        raise FleetError("fleet response too large")
    try:
        envelope = json.loads(raw)
    except ValueError as exc:
        raise FleetError(f"fleet response is not JSON: {exc}") from exc
    return verify_envelope(config, envelope)


def cache_path(config: Config) -> Path:
    return Path(config.state_dir) / "fleet-config.json"


def status_path(config: Config) -> Path:
    return Path(config.state_dir) / "fleet-status.json"


def _atomic_write(path: Path, payload: dict) -> None:
    write_private_atomic(
        path, (json.dumps(payload, indent=2) + "\n").encode("utf-8")
    )


def read_cache(config: Config) -> dict | None:
    try:
        return json.loads(cache_path(config).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def read_status(config: Config) -> dict | None:
    try:
        return json.loads(status_path(config).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def fleet_status(config: Config) -> dict:
    if not config.fleet.enabled:
        return {"enabled": False}
    cache = read_cache(config)
    status = read_status(config) or {}
    now = _now()
    last_success = status.get("last_success")
    age = None
    if last_success:
        try:
            age = max(0.0, (now - _parse_ts(last_success)).total_seconds())
        except ValueError:
            age = None
    stale_after = max(300, 3 * int(config.fleet.interval_seconds))
    return {
        "enabled": True,
        "manager_url": config.fleet.manager_url,
        "sensor_id": config.fleet.sensor_id or config.outputs.sensor_id,
        "cache_present": cache is not None,
        "revision": (cache or {}).get("revision"),
        "issued_at": (cache or {}).get("issued_at"),
        "expires_at": (cache or {}).get("expires_at"),
        "last_attempt": status.get("last_attempt"),
        "last_success": last_success,
        "last_error": status.get("last_error"),
        "age_s": round(age, 1) if age is not None else None,
        "stale_after_s": stale_after,
        "stale": bool(age is not None and age > stale_after),
    }


class FleetAgent:
    """Poll/verify/cache loop; safe to start in wyrmd or run once from CLI."""

    def __init__(self, config: Config) -> None:
        self.config = config
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def sync_once(self) -> dict:
        with self._lock:
            previous = read_status(self.config) or {}
            attempt = {
                "last_attempt": _iso(_now()),
                "last_success": previous.get("last_success"),
                "last_error": None,
            }
            try:
                envelope = fetch_signed_config(self.config)
                cached = read_cache(self.config) or {}
                if cached.get("issued_at"):
                    cached_at = _parse_ts(cached["issued_at"])
                    new_at = _parse_ts(envelope["issued_at"])
                    if new_at < cached_at:
                        raise FleetError("fleet envelope rollback rejected")
                    if (
                        new_at == cached_at
                        and envelope["revision"] != cached.get("revision")
                    ):
                        raise FleetError(
                            "fleet envelope revision changed without a newer issued_at"
                        )
                _atomic_write(
                    cache_path(self.config),
                    {**envelope, "verified_at": _iso(_now())},
                )
                attempt["last_success"] = _iso(_now())
                attempt["revision"] = envelope["revision"]
                attempt["last_error"] = None
                LOG.info("fleet config verified revision=%s", envelope["revision"][:12])
            except Exception as exc:
                attempt["last_error"] = str(exc)[:300]
                LOG.warning("fleet config fetch failed: %s", attempt["last_error"])
            _atomic_write(status_path(self.config), attempt)
            return fleet_status(self.config)

    def start(self) -> None:
        if not self.config.fleet.enabled or self._thread is not None:
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run, name="wyrm-fleet", daemon=True
        )
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            self.sync_once()
            self._stop.wait(max(10, int(self.config.fleet.interval_seconds)))

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=10)
        self._thread = None
