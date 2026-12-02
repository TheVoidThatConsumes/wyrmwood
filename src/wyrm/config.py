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


@dataclass
class DetectionConfig:
    window_seconds: int = 10
    deauth_threshold: int = 10
    disassoc_threshold: int = 10
    beacon_threshold: int = 50
    emit_single: bool = False
    rogue_ap_allowlist: list[str] = field(default_factory=list)


@dataclass
class RetentionConfig:
    pcap_days: int = 7
    alert_days: int = 30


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

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Config":
        top = {k: v for k, v in data.items() if k not in {"capture", "detection", "retention"}}
        return cls(
            **_known(cls, top),
            capture=CaptureConfig(**_known(CaptureConfig, data.get("capture", {}))),
            detection=DetectionConfig(**_known(DetectionConfig, data.get("detection", {}))),
            retention=RetentionConfig(**_known(RetentionConfig, data.get("retention", {}))),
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
