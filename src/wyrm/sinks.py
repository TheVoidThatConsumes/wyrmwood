from __future__ import annotations

import json
import logging
import socket
import ssl
from logging.handlers import SysLogHandler
from typing import Iterable
from urllib.parse import urlparse
from urllib.request import (
    HTTPRedirectHandler,
    HTTPSHandler,
    Request,
    build_opener,
)

from .alerts import append_jsonl
from .config import Config, OutputConfig
from .contracts import OCELLI_SEVERITY, SEVERITY_LABEL, SIGNATURE_IDS, alert_envelope
from .detector import Alert

LOG = logging.getLogger("wyrm.sinks")


class _TlsSysLogHandler(SysLogHandler):
    """SysLogHandler over an already-established TLS stream."""

    def __init__(self, tls_socket, address):
        self._tls_socket = tls_socket
        self.unixsocket = False
        super().__init__(address=address, socktype=socket.SOCK_STREAM)

    def createSocket(self):
        self.socket = self._tls_socket
        self.socktype = socket.SOCK_STREAM


class _NoRedirect(HTTPRedirectHandler):
    """Never forward a bearer/API-key request to a redirect target."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

EVE_SEVERITY = {"critical": 1, "high": 1, "medium": 2, "low": 3, "info": 3}


def _signature(alert: Alert) -> str:
    return f"WYRM {alert.type}"


def eve_event(alert: Alert) -> dict:
    """EVE-compatible alert record (separate file; never Suricata's eve.json)."""
    data = alert.to_dict()
    return {
        "timestamp": alert.timestamp,
        "event_type": "alert",
        "alert": {
            "action": "allowed",
            "gid": 1,
            "signature_id": SIGNATURE_IDS.get(alert.type, 910099),
            "rev": 1,
            "signature": _signature(alert),
            "category": "wireless-ids",
            "severity": EVE_SEVERITY.get(alert.severity, 3),
        },
        "wifi": {
            "src_mac": alert.src_mac,
            "dest_mac": alert.dst_mac,
            "bssid": alert.bssid,
            "ssid": alert.ssid,
            "channel": alert.channel,
            "protected": alert.protected,
            "vendor": alert.vendor,
        },
        "wyrm": data,
    }


def ocelli_event(alert: Alert, host: str, source: str | None = None) -> dict:
    """Ocelli event envelope; the outbox owns delivery."""
    return alert_envelope(alert, host, source=source)


def _post_json(
    url: str,
    payload,
    *,
    timeout: float = 5.0,
    headers: dict[str, str] | None = None,
    context: ssl.SSLContext | None = None,
) -> dict:
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"refusing non-HTTP sink URL: {url!r}")
    if parsed.scheme == "http" and headers and any(
        key.lower() == "authorization" for key in headers
    ):
        host = (parsed.hostname or "").lower()
        if host not in {"127.0.0.1", "::1", "localhost"}:
            raise ValueError(
                "refusing to send credentials over plain HTTP; use HTTPS "
                "or a loopback sink"
            )
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    req = Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST",
    )
    handlers = [_NoRedirect()]
    if context is not None:
        handlers.append(HTTPSHandler(context=context))
    opener = build_opener(*handlers)
    # Scheme/host are validated above; redirects are refused.
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read()
        if not raw:
            return {}
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return {"raw": raw.decode("utf-8", "replace")}


def _ocelli_context(cfg: OutputConfig) -> ssl.SSLContext | None:
    if not cfg.ocelli_url or not cfg.ocelli_url.lower().startswith("https://"):
        return None
    ctx = ssl.create_default_context(cafile=cfg.ocelli_ca)
    if not cfg.ocelli_verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if cfg.ocelli_cert and cfg.ocelli_key:
        ctx.load_cert_chain(cfg.ocelli_cert, cfg.ocelli_key)
    return ctx


def _emit_eve(alerts: list[Alert], cfg: OutputConfig) -> int:
    if not cfg.eve_file:
        return 0
    return append_jsonl((eve_event(a) for a in alerts), cfg.eve_file)


def _emit_webhook(alerts: list[Alert], cfg: OutputConfig) -> int:
    if not cfg.webhook_url:
        return 0
    _post_json(
        cfg.webhook_url,
        {"tool": "wyrm", "alerts": [a.to_dict() for a in alerts]},
        timeout=cfg.webhook_timeout,
    )
    return len(alerts)


def _emit_syslog(alerts: list[Alert], cfg: OutputConfig) -> int:
    if not cfg.syslog_address:
        return 0
    protocol = cfg.syslog_protocol.lower()
    tls_sock = None
    if protocol == "tls":
        raw = socket.create_connection(
            (cfg.syslog_address, cfg.syslog_port), timeout=3.0
        )
        context = ssl.create_default_context(cafile=cfg.syslog_ca)
        if not cfg.syslog_verify_tls:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        tls_sock = context.wrap_socket(
            raw, server_hostname=cfg.syslog_address
        )
        tls_sock.settimeout(2.0)
        handler = _TlsSysLogHandler(
            tls_sock, (cfg.syslog_address, cfg.syslog_port)
        )
    else:
        socktype = (
            socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM
        )
        handler = SysLogHandler(
            address=(cfg.syslog_address, cfg.syslog_port), socktype=socktype
        )
    if getattr(handler, "socket", None) is not None:
        handler.socket.settimeout(2.0)
    logger = logging.getLogger("wyrm.syslog")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    logger.addHandler(handler)
    try:
        for alert in alerts:
            logger.info(json.dumps(alert.to_dict(), separators=(",", ":")))
    finally:
        logger.removeHandler(handler)
        handler.close()
        if tls_sock is not None:
            try:
                tls_sock.close()
            except OSError:
                pass
    return len(alerts)


def _emit_elastic(alerts: list[Alert], cfg: OutputConfig) -> int:
    if not cfg.elastic_url:
        return 0
    headers = {}
    if cfg.elastic_api_key:
        headers["Authorization"] = f"ApiKey {cfg.elastic_api_key}"
    base = cfg.elastic_url.rstrip("/")
    index = cfg.elastic_index.strip("/") or "wyrm-alerts"
    sent = 0
    for alert in alerts:
        try:
            _post_json(f"{base}/{index}/_doc", alert.to_dict(), headers=headers)
        except Exception as exc:
            LOG.warning("elastic document failed: %s", exc)
            continue
        sent += 1
    return sent


def emit(alerts: Iterable[Alert], config: Config) -> dict[str, int]:
    """Fan out alerts to optional sinks. Local JSONL is handled by the watchdog."""
    rows = list(alerts)
    if not rows:
        return {}
    cfg = config.outputs
    results: dict[str, int] = {}
    for name, fn in (
        ("eve", _emit_eve),
        ("webhook", _emit_webhook),
        ("syslog", _emit_syslog),
        ("elastic", _emit_elastic),
    ):
        try:
            count = fn(rows, cfg)
        except Exception as exc:  # a broken sink must never drop local alerts
            LOG.warning("%s sink failed: %s", name, exc)
            continue
        if count:
            results[name] = count
    return results
