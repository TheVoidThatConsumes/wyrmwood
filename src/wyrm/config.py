from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_PATH = "/etc/wyrm/config.json"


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
    ocelli_verify_tls: bool = True
    ocelli_ca: str | None = None
    ocelli_cert: str | None = None
    ocelli_key: str | None = None
    ocelli_host: str | None = None


@dataclass
class Config:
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

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Config":
        top = {
            k: v
            for k, v in data.items()
            if k not in {"capture", "detection", "retention", "outputs"}
        }
        return cls(
            **_known(cls, top),
            capture=CaptureConfig(**_known(CaptureConfig, data.get("capture", {}))),
            detection=DetectionConfig(**_known(DetectionConfig, data.get("detection", {}))),
            retention=RetentionConfig(**_known(RetentionConfig, data.get("retention", {}))),
            outputs=OutputConfig(**_known(OutputConfig, data.get("outputs", {}))),
        )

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
        return cls.from_dict(data)

    def save(self, path: str | os.PathLike[str] = DEFAULT_CONFIG_PATH) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_name(p.name + ".tmp")
        with tmp.open("w", encoding="utf-8") as fh:
            json.dump(asdict(self), fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, p)
        return p

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
