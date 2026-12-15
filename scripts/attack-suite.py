#!/usr/bin/env python3
"""Wyrmwood detection validation suite — offline attack scenarios.

Generates realistic attack pcaps with scapy and runs the REAL detector
pipeline (process_pcap_full) over them: volume, timing, source-MAC
randomisation and spoofing are exercised, not just unit-level shapes.
No hardware, no root. Exit 0 = every scenario produced its expected alert.

Usage:
  python3 scripts/attack-suite.py
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from scapy.all import Dot11, Dot11AssoReq, Dot11Beacon, Dot11Deauth, Dot11Disas, Dot11Elt, Dot11ProbeResp, RadioTap, wrpcap

_root = Path(__file__).resolve().parents[1]
for _package in ("wyrmtap", "wyrm-common", "wyrm-ids", "wyrm-vpn", "wyrm-pot"):
    sys.path.insert(0, str(_root / "packages" / _package / "src"))

from wyrm.config import Config, DetectionConfig
from wyrm_ids.detector import process_pcap_full

AP = "bb:bb:bb:bb:bb:bb"
STA = "aa:aa:aa:aa:aa:aa"
EVIL = "dd:dd:dd:dd:dd:dd"


def mgmt(subtype, src=STA, dst=AP, bssid=AP, ts=1000.0, **kwargs):
    pkt = (
        RadioTap()
        / Dot11(type=0, subtype=subtype, addr1=dst, addr2=src, addr3=bssid)
    )
    pkt.time = ts
    for key, value in kwargs.items():
        setattr(pkt, key, value)
    return pkt


def deauth(src=STA, bssid=AP, dst=AP, ts=1000.0):
    pkt = RadioTap() / Dot11(type=0, subtype=12, addr1=dst, addr2=src, addr3=bssid) / Dot11Deauth(reason=7)
    pkt.time = ts
    return pkt


def beacon(ssid, src=AP, ts=1000.0, extra=None, freq=None):
    layers = [
        Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=src, addr3=src),
        Dot11Beacon(),
        Dot11Elt(ID=0, info=ssid.encode()),
    ]
    if extra:
        layers.append(Dot11Elt(ID=extra[0], info=extra[1]))
    pkt = RadioTap(present="Channel") if freq else RadioTap()
    for layer in layers:
        pkt = pkt / layer
    if freq is not None:
        pkt[RadioTap].ChannelFrequency = freq
    pkt.time = ts
    return pkt


def probe_response(ssid, src=AP, ts=1000.0):
    pkt = (
        RadioTap()
        / Dot11(type=0, subtype=5, addr1=STA, addr2=src, addr3=src)
        / Dot11ProbeResp()
        / Dot11Elt(ID=0, info=ssid.encode())
    )
    pkt.time = ts
    return pkt


def rsn(mfpc=True):
    return (
        bytes([1, 0])
        + bytes([0, 0x0F, 0xAC, 4])
        + bytes([1, 0])
        + bytes([0, 0x0F, 0xAC, 4])
        + bytes([1, 0])
        + bytes([0, 0x0F, 0xAC, 2])
        + bytes([0x80 if mfpc else 0x00, 0])
    )


def wps_assoc(src=STA, ts=1000.0):
    pkt = (
        RadioTap()
        / Dot11(type=0, subtype=0, addr1=AP, addr2=src, addr3=AP)
        / Dot11AssoReq()
        / Dot11Elt(ID=0, info=b"HomeNet")
        / Dot11Elt(ID=221, info=b"\x00\x50\xf2\x04\x10\x10\x00\x01\x10")
    )
    pkt.time = ts
    return pkt


def disassoc(src=STA, bssid=AP, dst=AP, ts=1000.0):
    pkt = (
        RadioTap()
        / Dot11(type=0, subtype=10, addr1=dst, addr2=src, addr3=bssid)
        / Dot11Disas(reason=8)
    )
    pkt.time = ts
    return pkt


def probe_multi(src, ssids, ts=1000.0):
    layers = [
        Dot11(
            type=0,
            subtype=4,
            addr1="ff:ff:ff:ff:ff:ff",
            addr2=src,
            addr3="00:00:00:00:00:00",
        ),
    ]
    for ssid in ssids:
        layers.append(Dot11Elt(ID=0, info=ssid.encode()))
    pkt = RadioTap()
    for layer in layers:
        pkt = pkt / layer
    pkt.time = ts
    return pkt


def scenario(name, cfg, packets, expected, known=None):
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / f"{name}.pcap"
        wrpcap(str(path), packets)
        result = process_pcap_full(
            str(path), cfg, default_channel=6, known_devices=known
        )
        types = {a.type for a in result["alerts"]}
        expected_list = [] if expected is None else [expected]
        ok = not types if expected is None else expected in types
        print(f"{'PASS' if ok else 'FAIL'}  {name:36s} -> {sorted(types)}")
        return {
            "name": name,
            "expected": expected_list,
            "actual": sorted(types),
            "ok": ok,
        }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--json",
        metavar="PATH",
        default=None,
        help="write a machine-readable scorecard to PATH",
    )
    args = parser.parse_args()

    scenarios = []

    # Negative baseline: ordinary management traffic must not produce an
    # alert. This guards against "every packet is an attack" regressions.
    scenarios.append(
        scenario(
            "benign-baseline",
            DetectionConfig(),
            [
                beacon("HomeNet", ts=1000),
                probe_multi(STA, ["HomeNet"], ts=1001),
                mgmt(0, src=STA, dst=AP, bssid=AP, ts=1002),
            ],
            None,
        )
    )

    cfg = DetectionConfig(window_seconds=10, deauth_threshold=10)
    scenarios.append(
        scenario(
            "deauth-flood-single-source",
            cfg,
            [deauth(ts=1000 + i * 0.05) for i in range(12)],
            "DEAUTH_FLOOD",
        )
    )
    scenarios.append(
        scenario(
            "deauth-flood-randomised-sources (CRIT-1)",
            cfg,
            [deauth(src=f"66:00:00:00:00:{i:02x}", ts=1000 + i * 0.05) for i in range(12)],
            "DEAUTH_FLOOD",
        )
    )
    scenarios.append(
        scenario(
            "disassoc-flood-randomised-sources",
            DetectionConfig(window_seconds=10, disassoc_threshold=10),
            [disassoc(src=f"66:00:00:00:00:{i:02x}", ts=1000 + i * 0.05) for i in range(12)],
            "DISASSOC_FLOOD",
        )
    )
    scenarios.append(
        scenario(
            "beacon-flood-unique-ssids",
            DetectionConfig(window_seconds=10, beacon_threshold=50),
            [beacon(f"Evil{i:03d}", src=EVIL, ts=1000 + i * 0.02) for i in range(50)],
            "BEACON_FLOOD",
        )
    )
    scenarios.append(
        scenario(
            "evil-twin",
            DetectionConfig(rogue_ap_allowlist=[AP], rogue_ssid_allowlist=["HomeNet"]),
            [beacon("HomeNet", src=EVIL, ts=1000)],
            "EVIL_TWIN",
        )
    )
    scenarios.append(
        scenario(
            "karma-probe-response",
            DetectionConfig(detect_karma=True),
            [probe_response("FreeWifi", src=EVIL, ts=1000)],
            "KARMA_ACTIVITY",
        )
    )
    scenarios.append(
        scenario(
            "pmf-downgrade",
            DetectionConfig(detect_pmf_downgrade=True),
            [
                beacon("HomeNet", ts=1000, extra=(48, rsn(True))),
                beacon("HomeNet", ts=1001, extra=(48, rsn(False))),
            ],
            "PMF_DOWNGRADE",
        )
    )
    scenarios.append(
        scenario(
            "wps-brute",
            DetectionConfig(window_seconds=10, detect_wps=True, wps_threshold=10),
            [wps_assoc(ts=1000 + i * 0.05) for i in range(12)],
            "WPS_BRUTE",
        )
    )
    scenarios.append(
        scenario(
            "channel-switch-announcement",
            DetectionConfig(detect_csa=True),
            [beacon("HomeNet", ts=1000, extra=(37, b"\x01\x0b\x00"))],
            "CHANNEL_SWITCH_ANNOUNCEMENT",
        )
    )
    scenarios.append(
        scenario(
            "mac-rotation",
            DetectionConfig(
                window_seconds=10, detect_mac_rotation=True, mac_rotation_threshold=8
            ),
            [
                probe_multi(f"66:00:00:00:00:{i:02x}", ["A", "B"], ts=1000 + i)
                for i in range(8)
            ],
            "MAC_ROTATION",
        )
    )
    scenarios.append(
        scenario(
            "multichannel-bssid",
            DetectionConfig(detect_multichannel=True),
            [beacon("HomeNet", ts=1000, freq=2412), beacon("HomeNet", ts=1001, freq=2437)],
            "MULTICHANNEL_BSSID",
        )
    )
    scenarios.append(
        scenario(
            "client-kick-loop",
            DetectionConfig(window_seconds=10, detect_kick_loop=True, kick_loop_threshold=3),
            [
                pkt
                for i in range(3)
                for pkt in (
                    mgmt(0, src=STA, dst=AP, bssid=AP, ts=1000 + i),
                    deauth(src=AP, bssid=AP, dst=STA, ts=1000 + i + 0.1),
                )
            ],
            "CLIENT_KICK_LOOP",
        )
    )
    scenarios.append(
        scenario(
            "fingerprint-change",
            DetectionConfig(detect_fingerprint_change=True),
            [beacon("HomeNet", ts=1000, extra=(48, rsn(True)))],
            "FINGERPRINT_CHANGE",
            known={AP: {"beacon_fingerprint": "v2:previous-fingerprint"}},
        )
    )
    scenarios.append(
        scenario(
            "security-downgrade",
            DetectionConfig(detect_security_downgrade=True),
            [beacon("HomeNet", ts=1000)],
            "SECURITY_DOWNGRADE",
            known={AP: {"rsn_digest": "previous-rsn-digest"}},
        )
    )
    scenarios.append(
        scenario(
            "vendor-mismatch",
            DetectionConfig(
                rogue_ssid_allowlist=["HomeNet"],
                detect_vendor_mismatch=True,
                allowed_vendors=["Cisco"],
            ),
            [beacon("HomeNet", src="00:13:37:00:00:01", ts=1000)],
            "VENDOR_MISMATCH",
        )
    )

    failed = sum(1 for result in scenarios if not result["ok"])
    total = len(scenarios)
    passed = total - failed
    print(f"\n{passed}/{total} scenarios passed")
    if args.json:
        payload = {
            "schema": 1,
            "suite": "wyrm-attack-suite",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "summary": {
                "total": total,
                "passed": passed,
                "failed": failed,
                "scenario_recall": round(passed / total, 4) if total else 0.0,
            },
            "scenarios": scenarios,
        }
        target = Path(args.json)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"scorecard: {target}")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
