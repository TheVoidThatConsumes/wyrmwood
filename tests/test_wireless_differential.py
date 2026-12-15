"""Differential parity against tshark (Wireshark's dissector).

Scapy parity checks this parser against another Python implementation;
this checks it against the reference 802.11 dissector. The whole corpus is
concatenated into one pcap per link type so tshark runs a handful of times
instead of once per file.

Skipped when tshark is not installed.
"""
from __future__ import annotations

import shutil
import struct
import subprocess
from pathlib import Path

import pytest

import wyrmtap as wireless

TSHARK = shutil.which("tshark")
pytestmark = pytest.mark.skipif(TSHARK is None, reason="tshark not installed")

FIELDS = [
    "wlan.fc.type",
    "wlan.fc.subtype",
    "wlan.fc.protected",
    "wlan.ra",
    "wlan.ta",
    "wlan.bssid",
    "wlan_radio.channel",
    "wlan_radio.signal_dbm",
    "wlan.ssid",
]


def _combined_captures(tmp_path: Path) -> dict[int, Path]:
    """Write one pcap per link type containing the whole checked-in corpus."""
    groups: dict[int, list[tuple[float, bytes]]] = {}
    root = Path(__file__).resolve().parents[1]
    for path in sorted(root.rglob("tests/**/*.pcap")):
        for timestamp, linktype, record in wireless.iter_capture(path):
            groups.setdefault(linktype, []).append((timestamp, bytes(record)))
    captures = {}
    for linktype, records in groups.items():
        out = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
        for timestamp, data in records:
            out += struct.pack(
                "<IIII",
                int(timestamp),
                int((timestamp % 1) * 1e6),
                len(data),
                len(data),
            )
            out += data
        target = tmp_path / f"corpus-{linktype}.pcap"
        target.write_bytes(out)
        captures[linktype] = target
    return captures


def _tshark_rows(path: Path) -> list[list[str]]:
    command = [TSHARK, "-r", str(path), "-n", "-T", "fields", "-E", "separator=|"]
    for field in FIELDS:
        command += ["-e", field]
    result = subprocess.run(command, capture_output=True, text=True, timeout=300)
    assert result.returncode == 0, result.stderr[-2000:]
    return [line.split("|") for line in result.stdout.splitlines()]


def test_tshark_parity_on_corpus(tmp_path):
    compared = 0
    for linktype, path in _combined_captures(tmp_path).items():
        rows = _tshark_rows(path)
        frames = list(wireless.iter_frames(path))
        assert len(rows) == len(frames), f"frame count mismatch for linktype {linktype}"
        for index, (row, frame) in enumerate(zip(rows, frames)):
            row += [""] * (len(FIELDS) - len(row))
            (
                type_raw,
                subtype_raw,
                protected_raw,
                ra,
                ta,
                bssid,
                channel_raw,
                signal_raw,
                ssid_hex,
            ) = row
            context = f"linktype {linktype} frame {index}"
            assert frame.type == int(type_raw), context
            assert frame.subtype == int(subtype_raw), context
            assert frame.protected == (protected_raw == "True"), context
            assert frame.addr1 == (ra or None), context
            assert frame.addr2 == (ta or None), context
            assert frame.addr3 == (bssid or None), context
            assert frame.channel == (int(channel_raw) if channel_raw else None), context
            assert frame.signal == (int(signal_raw) if signal_raw else None), context
            expected_ssid = bytes.fromhex(ssid_hex) if ssid_hex else None
            values = frame.ie_values(0)
            assert (bytes(values[0]) if values else None) == expected_ssid, context
            compared += 1
    assert compared > 1000, compared
