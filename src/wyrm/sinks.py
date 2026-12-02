from __future__ import annotations

import json
import logging
import socket
import ssl
from logging.handlers import SysLogHandler
from typing import Iterable
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from .alerts import append_jsonl
from .config import Config, OutputConfig
from .detector import Alert

LOG = logging.getLogger("wyrm.sinks")

SIGNATURE_IDS = {
    "DEAUTH_FLOOD": 910001,
    "DISASSOC_FLOOD": 910002,
    "BEACON_FLOOD": 910003,
    "ROGUE_AP": 910004,
    "DEAUTH": 910005,
    "DISASSOC": 910006,
    "ASSOC_FLOOD": 910007,
    "AUTH_FLOOD": 910008,
    "PROBE_FLOOD": 910009,
    "DEAUTH_UNPROTECTED": 910010,
    "DISASSOC_UNPROTECTED": 910011,
}

SEVERITY_LABEL = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
}

OCELLI_SEVERITY = {"critical": 1, "high": 2, "medium": 3, "low": 4, "info": 5}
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
        },
        "wyrm": data,
    }


def ocelli_event(alert: Alert, host: str) -> dict:
    """Ocelli event envelope (POST /ingest), rendered by Gossamer Web's SIEM tab."""
    label = SEVERITY_LABEL.get(alert.severity, "MEDIUM")
    data = alert.to_dict()
    return {
        "event_type": "alert",
        "timestamp": alert.timestamp,
        "source": "wyrm",
        "host": host,
        "id": f"wyrm-{alert.timestamp}-{alert.type}-{alert.src_mac or 'na'}-{alert.count}",
        "data": {
            "alert": {
                "signature_id": SIGNATURE_IDS.get(alert.type, 910099),
                "signature": _signature(alert),
                "category": "wireless-ids",
                "severity": OCELLI_SEVERITY.get(alert.severity, 3),
                "severity_label": label,
                "metadata": {
                    "signature_severity": [label.title()],
                    "wyrm_type": [alert.type],
                },
            },
            "wifi": {
                "src_mac": alert.src_mac,
                "dest_mac": alert.dst_mac,
                "bssid": alert.bssid,
                "ssid": alert.ssid,
                "channel": alert.channel,
                "protected": alert.protected,
            },
            "wyrm": data,
        },
    }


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
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    req = Request(
        url,
        data=body,
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST",
    )
    # Scheme is validated above; only http(s) URLs reach urlopen.
    # nosemgrep: python.lang.security.audit.dynamic-urllib-use-detected.dynamic-urllib-use-detected
    with urlopen(req, timeout=timeout, context=context) as resp:  # nosec B310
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
    socktype = socket.SOCK_STREAM if cfg.syslog_protocol.lower() == "tcp" else socket.SOCK_DGRAM
    handler = SysLogHandler(address=(cfg.syslog_address, cfg.syslog_port), socktype=socktype)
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


def _emit_ocelli(alerts: list[Alert], cfg: OutputConfig) -> int:
    if not cfg.ocelli_url:
        return 0
    host = cfg.ocelli_host or socket.gethostname()
    headers = {}
    if cfg.ocelli_token:
        headers["Authorization"] = f"Bearer {cfg.ocelli_token}"
    url = cfg.ocelli_url.rstrip("/") + "/ingest"
    result = _post_json(
        url,
        [ocelli_event(a, host) for a in alerts],
        timeout=cfg.webhook_timeout,
        headers=headers,
        context=_ocelli_context(cfg),
    )
    rejected = result.get("rejected") if isinstance(result, dict) else None
    if rejected:
        LOG.warning("ocelli rejected %d event(s): %s", len(rejected), rejected[:1])
    return len(alerts)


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
        ("ocelli", _emit_ocelli),
    ):
        try:
            count = fn(rows, cfg)
        except Exception as exc:  # a broken sink must never drop local alerts
            LOG.warning("%s sink failed: %s", name, exc)
            continue
        if count:
            results[name] = count
    return results
