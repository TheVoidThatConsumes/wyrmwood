from __future__ import annotations

import ipaddress
import json
import os
import re
import stat
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

DEFAULT_CONFIG_PATH = "/etc/wyrm/config.json"
CONFIG_SCHEMA_VERSION = 1
_IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,32}$")


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _is_http_url(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    parsed = urlparse(value)
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


def _is_host_port(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    try:
        host, port = value.rsplit(":", 1)
    except ValueError:
        return False
    return bool(host) and port.isdigit() and 1 <= int(port) <= 65535


def _known(cls: type, data: dict[str, Any]) -> dict[str, Any]:
    allowed = {f.name for f in fields(cls)}
    return {k: v for k, v in data.items() if k in allowed}


@dataclass
class CaptureConfig:
    rotate_seconds: int = 300
    snaplen: int = 0
    settle_seconds: int = 8
    # Optional multi-adapter support. Empty = use Config.interface only.
    interfaces: list[str] = field(default_factory=list)
    # Optional channel hopping. Empty = stay on Config.channel.
    hop_channels: list[int] = field(default_factory=list)
    hop_seconds: int = 5


@dataclass
class DetectionConfig:
    window_seconds: int = 10
    deauth_threshold: int = 10
    disassoc_threshold: int = 10
    assoc_threshold: int = 20
    auth_threshold: int = 20
    probe_threshold: int = 50
    beacon_threshold: int = 50
    emit_single: bool = False
    require_pmf: bool = False
    rogue_ap_allowlist: list[str] = field(default_factory=list)


@dataclass
class RetentionConfig:
    pcap_days: int = 7
    alert_days: int = 30
    # Terminal outbox rows (accepted/duplicate) and dead/blocked rows have
    # separate ages; pending/inflight rows are never pruned.
    outbox_days: int = 30
    dead_letter_days: int = 90
    outbox_max_rows: int = 100000
    # The watcher state file is bounded by both age and peer count.
    watcher_state_days: int = 30
    watcher_state_max_peers: int = 1000


@dataclass
class OutputConfig:
    """Optional alert sinks. Local JSONL is always written by the watchdog."""

    eve_file: str | None = None
    webhook_url: str | None = None
    webhook_timeout: float = 5.0
    syslog_address: str | None = None
    syslog_port: int = 514
    syslog_protocol: str = "udp"
    elastic_url: str | None = None
    elastic_index: str = "wyrm-alerts"
    elastic_api_key: str | None = None
    ocelli_url: str | None = None
    ocelli_token: str | None = None
    ocelli_source: str = "wyrm-ids"
    ocelli_verify_tls: bool = True
    ocelli_ca: str | None = None
    ocelli_ca_sha256: str | None = None
    ocelli_cert: str | None = None
    ocelli_key: str | None = None
    ocelli_host: str | None = None


@dataclass
class VpnConfig:
    enabled: bool = False
    interface: str = "wg0"
    listen_port: int = 51820
    address: str = "10.8.0.1/24"
    private_key_file: str = "/etc/wireguard/wg0.key"
    peer_dir: str = "/etc/wireguard/peers"
    public_endpoint: str | None = None


@dataclass
class HoneypotListenerConfig:
    name: str = ""
    service: str = "generic-tcp"
    bind: str = "127.0.0.1"
    port: int = 0
    protocol: str = "tcp"
    read_timeout_s: int = 5
    max_connections: int = 32


@dataclass
class HoneypotConfig:
    enabled: bool = False
    listeners: list[HoneypotListenerConfig] = field(default_factory=list)


@dataclass
class Config:
    schema_version: int = CONFIG_SCHEMA_VERSION
    interface: str = "wlan1"
    channel: int | None = 6
    spool_dir: str = "/var/lib/wyrm/spool"
    alert_file: str = "/var/lib/wyrm/alerts/alerts.jsonl"
    state_dir: str = "/var/lib/wyrm/state"
    log_dir: str = "/var/log/wyrm"
    capture: CaptureConfig = field(default_factory=CaptureConfig)
    detection: DetectionConfig = field(default_factory=DetectionConfig)
    retention: RetentionConfig = field(default_factory=RetentionConfig)
    outputs: OutputConfig = field(default_factory=OutputConfig)
    vpn: VpnConfig = field(default_factory=VpnConfig)
    honeypot: HoneypotConfig = field(default_factory=HoneypotConfig)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Config":
        if not isinstance(data, dict):
            raise ValueError("config must be a JSON object")
        raw_version = data.get("schema_version", 1)
        if not _is_int(raw_version) or raw_version < 1:
            raise ValueError("schema_version must be a positive integer")
        if raw_version > CONFIG_SCHEMA_VERSION:
            raise ValueError(
                f"config schema {raw_version} is newer than supported "
                f"{CONFIG_SCHEMA_VERSION}"
            )
        top = {
            k: v
            for k, v in data.items()
            if k
            not in {
                "schema_version",
                "capture",
                "detection",
                "retention",
                "outputs",
                "vpn",
                "honeypot",
            }
        }
        hp_data = data.get("honeypot", {})
        if not isinstance(hp_data, dict):
            raise ValueError("honeypot must be a JSON object")
        raw_listeners = hp_data.get("listeners", [])
        if not isinstance(raw_listeners, list):
            raise ValueError("honeypot.listeners must be a list")
        listeners = [
            HoneypotListenerConfig(
                **_known(HoneypotListenerConfig, item)
            )
            for item in raw_listeners
            if isinstance(item, dict)
        ]
        honeypot = HoneypotConfig(
            **{
                k: v
                for k, v in _known(HoneypotConfig, hp_data).items()
                if k != "listeners"
            },
            listeners=listeners,
        )
        return cls(
            **_known(cls, top),
            schema_version=CONFIG_SCHEMA_VERSION,
            capture=CaptureConfig(**_known(CaptureConfig, data.get("capture", {}))),
            detection=DetectionConfig(**_known(DetectionConfig, data.get("detection", {}))),
            retention=RetentionConfig(**_known(RetentionConfig, data.get("retention", {}))),
            outputs=OutputConfig(**_known(OutputConfig, data.get("outputs", {}))),
            vpn=VpnConfig(**_known(VpnConfig, data.get("vpn", {}))),
            honeypot=honeypot,
        )

    def validate(self) -> None:
        """Reject configs that can break capture or cause alert floods."""
        errors: list[str] = []

        def check(condition: bool, message: str) -> None:
            if not condition:
                errors.append(message)

        check(
            self.schema_version == CONFIG_SCHEMA_VERSION,
            f"schema_version must be {CONFIG_SCHEMA_VERSION}",
        )
        check(
            isinstance(self.interface, str)
            and bool(_IFACE_RE.fullmatch(self.interface)),
            f"interface must match {_IFACE_RE.pattern}",
        )
        check(
            self.channel is None
            or (_is_int(self.channel) and 1 <= self.channel <= 233),
            "channel must be null or an integer 1..233",
        )
        check(isinstance(self.spool_dir, str) and bool(self.spool_dir), "spool_dir is required")
        check(isinstance(self.alert_file, str) and bool(self.alert_file), "alert_file is required")

        cap = self.capture
        check(
            isinstance(cap.interfaces, list)
            and all(isinstance(i, str) and _IFACE_RE.fullmatch(i) for i in cap.interfaces),
            "capture.interfaces must be a list of interface names",
        )
        check(
            _is_int(cap.rotate_seconds) and 1 <= cap.rotate_seconds <= 86400,
            "capture.rotate_seconds must be 1..86400",
        )
        check(
            _is_int(cap.settle_seconds) and 0 <= cap.settle_seconds <= 3600,
            "capture.settle_seconds must be 0..3600",
        )
        check(
            _is_int(cap.hop_seconds) and 1 <= cap.hop_seconds <= 3600,
            "capture.hop_seconds must be 1..3600",
        )
        check(
            isinstance(cap.hop_channels, list)
            and all(_is_int(c) and 1 <= c <= 233 for c in cap.hop_channels),
            "capture.hop_channels must be a list of channels 1..233",
        )

        det = self.detection
        check(
            _is_int(det.window_seconds) and 1 <= det.window_seconds <= 3600,
            "detection.window_seconds must be 1..3600",
        )
        for name in (
            "deauth_threshold",
            "disassoc_threshold",
            "assoc_threshold",
            "auth_threshold",
            "probe_threshold",
            "beacon_threshold",
        ):
            value = getattr(det, name)
            check(
                _is_int(value) and 1 <= value <= 1_000_000,
                f"detection.{name} must be 1..1000000",
            )
        check(isinstance(det.emit_single, bool), "detection.emit_single must be boolean")
        check(isinstance(det.require_pmf, bool), "detection.require_pmf must be boolean")
        check(
            isinstance(det.rogue_ap_allowlist, list)
            and all(isinstance(m, str) for m in det.rogue_ap_allowlist),
            "detection.rogue_ap_allowlist must be a list of MAC strings",
        )

        ret = self.retention
        check(_is_int(ret.pcap_days) and 0 <= ret.pcap_days <= 3650, "retention.pcap_days must be 0..3650")
        check(_is_int(ret.alert_days) and 0 <= ret.alert_days <= 3650, "retention.alert_days must be 0..3650")
        check(
            _is_int(ret.outbox_days) and 1 <= ret.outbox_days <= 3650,
            "retention.outbox_days must be 1..3650",
        )
        check(
            _is_int(ret.dead_letter_days) and 1 <= ret.dead_letter_days <= 3650,
            "retention.dead_letter_days must be 1..3650",
        )
        check(
            _is_int(ret.outbox_max_rows) and 100 <= ret.outbox_max_rows <= 10_000_000,
            "retention.outbox_max_rows must be 100..10000000",
        )
        check(
            _is_int(ret.watcher_state_days) and 1 <= ret.watcher_state_days <= 3650,
            "retention.watcher_state_days must be 1..3650",
        )
        check(
            _is_int(ret.watcher_state_max_peers)
            and 1 <= ret.watcher_state_max_peers <= 100_000,
            "retention.watcher_state_max_peers must be 1..100000",
        )

        out = self.outputs
        if out.eve_file is not None:
            check(isinstance(out.eve_file, str) and bool(out.eve_file), "outputs.eve_file must be a path")
        if out.webhook_url:
            check(_is_http_url(out.webhook_url), "outputs.webhook_url must be http(s)")
        check(_is_number(out.webhook_timeout) and 1 <= out.webhook_timeout <= 120, "outputs.webhook_timeout must be 1..120")
        if out.syslog_address:
            check(isinstance(out.syslog_address, str), "outputs.syslog_address must be a string")
            check(_is_int(out.syslog_port) and 1 <= out.syslog_port <= 65535, "outputs.syslog_port must be 1..65535")
            check(out.syslog_protocol in {"udp", "tcp"}, "outputs.syslog_protocol must be udp or tcp")
        if out.elastic_url:
            check(_is_http_url(out.elastic_url), "outputs.elastic_url must be http(s)")
            check(
                isinstance(out.elastic_index, str)
                and bool(re.fullmatch(r"[A-Za-z0-9._-]+", out.elastic_index)),
                "outputs.elastic_index must contain only letters, digits, dot, underscore or dash",
            )
        if out.ocelli_url:
            check(_is_http_url(out.ocelli_url), "outputs.ocelli_url must be http(s)")
        check(
            out.ocelli_source in {"wyrm-ids", "wyrm"},
            "outputs.ocelli_source must be wyrm-ids or wyrm (legacy migration)",
        )
        check(isinstance(out.ocelli_verify_tls, bool), "outputs.ocelli_verify_tls must be boolean")
        if out.ocelli_ca_sha256:
            check(
                bool(re.fullmatch(r"[0-9a-fA-F]{64}", out.ocelli_ca_sha256)),
                "outputs.ocelli_ca_sha256 must be a 64-character hex SHA-256",
            )
            check(bool(out.ocelli_ca), "outputs.ocelli_ca_sha256 requires outputs.ocelli_ca")
        check(
            bool(out.ocelli_cert) == bool(out.ocelli_key),
            "outputs.ocelli_cert and outputs.ocelli_key must be set together",
        )
        for name in ("ocelli_token", "ocelli_ca", "ocelli_cert", "ocelli_key", "ocelli_host"):
            value = getattr(out, name)
            check(value is None or isinstance(value, str), f"outputs.{name} must be a string or null")
        check(
            out.elastic_api_key is None or isinstance(out.elastic_api_key, str),
            "outputs.elastic_api_key must be a string or null",
        )

        vpn = self.vpn
        check(isinstance(vpn.enabled, bool), "vpn.enabled must be boolean")
        check(
            isinstance(vpn.interface, str)
            and bool(re.fullmatch(r"[A-Za-z0-9_=+.-]{1,15}", vpn.interface)),
            "vpn.interface must be a valid WireGuard interface name (max 15 chars)",
        )
        check(
            _is_int(vpn.listen_port) and 1 <= vpn.listen_port <= 65535,
            "vpn.listen_port must be 1..65535",
        )
        try:
            ipaddress.ip_interface(vpn.address)
        except (TypeError, ValueError):
            errors.append("vpn.address must be a valid CIDR (e.g. 10.8.0.1/24)")
        check(
            isinstance(vpn.private_key_file, str) and bool(vpn.private_key_file),
            "vpn.private_key_file is required",
        )
        check(
            isinstance(vpn.peer_dir, str) and bool(vpn.peer_dir),
            "vpn.peer_dir is required",
        )
        for path_value, label in (
            (vpn.private_key_file, "vpn.private_key_file"),
            (vpn.peer_dir, "vpn.peer_dir"),
        ):
            if isinstance(path_value, str):
                check(".." not in Path(path_value).parts, f"{label} must not contain '..'")
        if vpn.public_endpoint is not None:
            check(
                _is_host_port(vpn.public_endpoint),
                "vpn.public_endpoint must be host:port",
            )

        hp = self.honeypot
        check(isinstance(hp.enabled, bool), "honeypot.enabled must be boolean")
        check(isinstance(hp.listeners, list), "honeypot.listeners must be a list")
        if hp.enabled:
            check(bool(hp.listeners), "honeypot.enabled requires at least one listener")
        names: set[str] = set()
        endpoints: set[tuple[str, int, str]] = set()
        for index, listener in enumerate(hp.listeners):
            label = f"honeypot.listeners[{index}]"
            if not isinstance(listener, HoneypotListenerConfig):
                errors.append(f"{label} must be an object")
                continue
            if not isinstance(listener.name, str) or not re.fullmatch(
                r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}", listener.name
            ):
                errors.append(f"{label}.name is invalid")
            elif listener.name in names:
                errors.append(f"{label}.name is duplicated")
            else:
                names.add(listener.name)
            check(
                listener.service in {"ssh", "generic-tcp"},
                f"{label}.service must be ssh or generic-tcp",
            )
            try:
                address = ipaddress.ip_address(listener.bind)
            except (TypeError, ValueError):
                errors.append(f"{label}.bind must be an explicit IP address")
                address = None
            if address is not None and (address.is_unspecified or address.is_multicast):
                errors.append(f"{label}.bind must be a concrete unicast address")
            check(
                _is_int(listener.port) and 1 <= listener.port <= 65535,
                f"{label}.port must be 1..65535",
            )
            check(
                listener.protocol == "tcp",
                f"{label}.protocol must be tcp in M5.1",
            )
            check(
                _is_int(listener.read_timeout_s)
                and 1 <= listener.read_timeout_s <= 300,
                f"{label}.read_timeout_s must be 1..300",
            )
            check(
                _is_int(listener.max_connections)
                and 1 <= listener.max_connections <= 1024,
                f"{label}.max_connections must be 1..1024",
            )
            if isinstance(listener.bind, str) and _is_int(listener.port):
                endpoint = (listener.bind, listener.port, listener.protocol)
                if endpoint in endpoints:
                    errors.append(f"{label} duplicates another listener endpoint")
                else:
                    endpoints.add(endpoint)

        if errors:
            raise ValueError("invalid config: " + "; ".join(errors))

    @classmethod
    def load(cls, path: str | os.PathLike[str] = DEFAULT_CONFIG_PATH) -> "Config":
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(
                f"config not found: {p}\nRun: sudo wyrm init --interface wlan1 --channel 6"
            )
        with p.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            raise ValueError(f"config must be a JSON object: {p}")
        config = cls.from_dict(data)
        config.validate()
        return config

    def save(self, path: str | os.PathLike[str] = DEFAULT_CONFIG_PATH) -> Path:
        self.validate()
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        existing = p.stat() if p.exists() else None
        tmp = p.with_name(p.name + ".tmp")
        with tmp.open("w", encoding="utf-8") as fh:
            json.dump(asdict(self), fh, indent=2, sort_keys=True)
            fh.write("\n")
        if existing is not None:
            os.chmod(tmp, stat.S_IMODE(existing.st_mode))
            if os.geteuid() == 0:
                try:
                    os.chown(tmp, existing.st_uid, existing.st_gid)
                except PermissionError:
                    pass
        else:
            os.chmod(tmp, 0o600)
        os.replace(tmp, p)
        return p

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
