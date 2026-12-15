"""macOS wireless backend: airport/SystemProfiler scan, BPF capability hints."""
from __future__ import annotations

import re
import shutil
import subprocess

from .base import Capability, ScanError, ScanObservation

_AIRPORT_PATH = (
    "/System/Library/PrivateFrameworks/Apple80211.framework/"
    "Versions/Current/Resources/airport"
)
_MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$")
_INFO_CHANNEL_RE = re.compile(r"^\s*channel:\s*(\d+)", re.I)
_INFO_STATE_RE = re.compile(r"^\s*state:\s*(\S+)", re.I)
_SP_SSID_RE = re.compile(r"^ {4}(\S.*):\s*$")
_SP_CHANNEL_RE = re.compile(r"^\s*Channel:\s*(\d+)", re.I)
_SP_SIGNAL_RE = re.compile(r"^\s*Signal\s*/\s*Noise:\s*(-?\d+)", re.I)


def _airport() -> str | None:
    return shutil.which("airport") or (_AIRPORT_PATH if shutil.which(_AIRPORT_PATH) else None)


def parse_airport_scan(text: str) -> list[ScanObservation]:
    """Parse ``airport -s`` rows.

    Columns are SSID BSSID RSSI CHANNEL HT CC SECURITY.  SSID may contain
    spaces, so the BSSID token anchors the parse.
    """
    observations: list[ScanObservation] = []
    lines = text.splitlines()
    header = next(
        (line for line in lines if "BSSID" in line and "SSID" in line), None
    )
    if header is None:
        return observations
    bssid_pos = header.index("BSSID")
    for line in lines:
        if line is header or len(line) <= bssid_pos:
            continue
        # Parse by column positions, not by the first MAC-shaped token: a
        # spoofed scan row can put a MAC inside its SSID.
        bssid_text = line[bssid_pos:].split()
        if not bssid_text or not _MAC_RE.match(bssid_text[0]):
            continue
        bssid = bssid_text[0].lower()
        ssid = line[:bssid_pos].strip() or None
        rest = bssid_text[1:]
        rssi = None
        channel = None
        if rest:
            try:
                rssi = int(rest[0])
            except ValueError:
                pass
        if len(rest) > 1:
            match = re.match(r"(\d+)", rest[1])
            if match:
                channel = int(match.group(1))
        security = " ".join(rest[4:]) if len(rest) > 4 else None
        observations.append(
            ScanObservation(
                bssid=bssid,
                ssid=ssid,
                channel=channel,
                rssi=rssi,
                security=security,
            )
        )
    return observations


def parse_airport_info(text: str) -> dict[str, str | int | None]:
    info: dict[str, str | int | None] = {"state": None, "channel": None}
    for line in text.splitlines():
        m = _INFO_STATE_RE.match(line)
        if m:
            info["state"] = m.group(1)
        m = _INFO_CHANNEL_RE.match(line)
        if m:
            info["channel"] = int(m.group(1))
    return info


def parse_system_profiler(text: str) -> list[ScanObservation]:
    """Best-effort fallback for macOS versions without the airport tool.

    SystemProfiler does not always expose a BSSID.  Rows without one are
    skipped; the caller reports the Location-permission guidance.
    """
    observations: list[ScanObservation] = []
    current_ssid: str | None = None
    current: dict[str, object] = {}
    in_networks = False
    for line in text.splitlines():
        if line.strip().lower().startswith("other local wi-fi networks"):
            in_networks = True
            continue
        if line and not line.startswith((" ", "\t")):
            in_networks = False
        if not in_networks:
            continue
        m = _SP_SSID_RE.match(line)
        if m:
            if current_ssid and current.get("bssid"):
                observations.append(
                    ScanObservation(
                        bssid=str(current["bssid"]),
                        ssid=current_ssid,
                        channel=current.get("channel"),  # type: ignore[arg-type]
                        rssi=current.get("rssi"),  # type: ignore[arg-type]
                    )
                )
            current_ssid = m.group(1).strip()
            current = {}
            continue
        if current_ssid is None:
            continue
        m = _SP_CHANNEL_RE.match(line)
        if m:
            current["channel"] = int(m.group(1))
            continue
        m = _SP_SIGNAL_RE.match(line)
        if m:
            current["rssi"] = int(m.group(1))
            continue
        m = re.search(r"\b([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\b", line)
        if m:
            current["bssid"] = m.group(1).lower()
    if current_ssid and current.get("bssid"):
        observations.append(
            ScanObservation(
                bssid=str(current["bssid"]),
                ssid=current_ssid,
                channel=current.get("channel"),  # type: ignore[arg-type]
                rssi=current.get("rssi"),  # type: ignore[arg-type]
            )
        )
    return observations


def scan(interface: str | None = None) -> list[ScanObservation]:
    airport = _airport()
    if airport:
        try:
            proc = subprocess.run(
                [airport, "-s"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ScanError(f"airport scan failed: {exc}") from exc
        if proc.returncode == 0:
            return parse_airport_scan(proc.stdout)
    profiler = shutil.which("system_profiler")
    if profiler:
        try:
            proc = subprocess.run(
                [profiler, "SPAirPortDataType"],
                capture_output=True,
                text=True,
                timeout=40,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ScanError(f"system_profiler scan failed: {exc}") from exc
        observations = parse_system_profiler(proc.stdout)
        if observations:
            return observations
    raise ScanError(
        "macOS did not expose Wi-Fi BSSIDs; grant Location permission to the "
        "terminal or use a supported USB adapter"
    )


def probe() -> Capability:
    airport = _airport()
    state = None
    channel = None
    if airport:
        try:
            proc = subprocess.run(
                [airport, "-I"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            info = parse_airport_info(proc.stdout)
            state = info.get("state")
            channel = info.get("channel")
        except (OSError, subprocess.SubprocessError):
            pass
    notes = [
        "base mode uses the macOS Wi-Fi scan; no monitor capture required",
        "built-in Apple Silicon Wi-Fi is scan-only",
        "full monitor mode requires a supported USB adapter and BPF access",
        "grant Location permission to the terminal if SSIDs are hidden",
    ]
    if channel:
        notes.append(f"current Wi-Fi channel {channel}")
    return Capability(
        os_name="macos",
        adapter="en0" if state else None,
        adapter_type=str(state) if state else None,
        monitor_mode=False,
        scan_mode=bool(airport or shutil.which("system_profiler")),
        capture_backend="bpf" if shutil.which("tcpdump") else "none",
        service_manager="launchd",
        tier="scan" if (airport or shutil.which("system_profiler")) else "remote",
        notes=notes,
        supported_adapters=[
            "USB adapters with a macOS BPF monitor driver (validated matrix per release)",
            "built-in Wi-Fi is inventory/scan-only on Apple Silicon",
        ],
    )
