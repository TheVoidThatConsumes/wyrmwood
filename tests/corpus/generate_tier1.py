#!/usr/bin/env python3
"""Generate the R1 Tier-1 synthetic 802.11 corpus.

This is a research artifact, not a product fixture. It writes small pcaps and
a manifest with SHA-256 hashes, expected labels, detector config, and a
train/test split. Scapy only; no hardware or root.

Usage:
  python3 research/corpus/generate_tier1.py
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from pathlib import Path

from scapy.all import (
    Dot11,
    Dot11AssoReq,
    Dot11Auth,
    Dot11Beacon,
    Dot11Elt,
    Dot11ProbeReq,
    RadioTap,
    wrpcap,
)

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "research" / "corpus" / "tier1"
PCAPS = OUT / "pcaps"
SUITE_PATH = ROOT / "scripts" / "attack-suite.py"

AP = "bb:bb:bb:bb:bb:bb"
STA = "aa:aa:aa:aa:aa:aa"
EVIL = "dd:dd:dd:dd:dd:dd"


def load_suite():
    spec = importlib.util.spec_from_file_location("wyrm_attack_suite", SUITE_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {SUITE_PATH}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


suite = load_suite()


def auth_frame(src: str, ts: float):
    pkt = (
        RadioTap()
        / Dot11(type=0, subtype=11, addr1=AP, addr2=src, addr3=AP)
        / Dot11Auth(algo=0, seqnum=1, status=0)
    )
    pkt.time = ts
    return pkt


def assoc_frame(src: str, ts: float, ssid: str = "HomeNet"):
    pkt = (
        RadioTap()
        / Dot11(type=0, subtype=0, addr1=AP, addr2=src, addr3=AP)
        / Dot11AssoReq()
        / Dot11Elt(ID=0, info=ssid.encode())
    )
    pkt.time = ts
    return pkt


def probe_frame(src: str, ts: float, ssid: str = "HomeNet"):
    pkt = (
        RadioTap()
        / Dot11(
            type=0,
            subtype=4,
            addr1="ff:ff:ff:ff:ff:ff",
            addr2=src,
            addr3="00:00:00:00:00:00",
        )
        / Dot11ProbeReq()
        / Dot11Elt(ID=0, info=ssid.encode())
    )
    pkt.time = ts
    return pkt


def beacon_signal(ssid: str, *, src: str = AP, ts: float = 1000.0, signal: int = -30):
    pkt = (
        RadioTap(present="dBm_AntSignal", dBm_AntSignal=signal)
        / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=src, addr3=src)
        / Dot11Beacon()
        / Dot11Elt(ID=0, info=ssid.encode())
    )
    pkt.time = ts
    return pkt


def variant_macs(index: int, *, evil: bool = False) -> tuple[str, str]:
    src = f"66:00:00:00:01:{index:02x}"
    bssid = f"dd:00:00:00:01:{index:02x}" if evil else AP
    return src, bssid


def write_case(manifest: list[dict], *, case_id: str, packets, expected,
               config: dict | None, negative: bool, split: str, source="synthetic",
               tier: int = 1, known_devices: dict | None = None):
    PCAPS.mkdir(parents=True, exist_ok=True)
    path = PCAPS / f"{case_id}.pcap"
    wrpcap(str(path), packets)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    case = {
        "id": case_id,
        "pcap": f"pcaps/{case_id}.pcap",
        "sha256": digest,
        "expected": expected,
        "negative": negative,
        "split": split,
        "source": source,
        "tier": tier,
        "config": config or {},
        "environment": {
            "channel": 6,
            "band": "2.4",
            "driver": "scapy-replay",
            "dwell_s": 5,
            "notes": f"synthetic Tier-{tier} corpus",
        },
    }
    if known_devices:
        case["known_devices"] = known_devices
    manifest.append(case)


def main() -> int:
    if PCAPS.exists():
        for old in PCAPS.glob("*.pcap"):
            old.unlink()
    PCAPS.mkdir(parents=True, exist_ok=True)
    manifest: list[dict] = []

    scanners = [
        ("deauth", "DEAUTH_FLOOD", lambda i, ts, src, bssid: [
            suite.deauth(src=src, bssid=bssid, ts=ts + n * 0.05) for n in range(12)
        ]),
        ("disassoc", "DISASSOC_FLOOD", lambda i, ts, src, bssid: [
            suite.disassoc(src=src, bssid=bssid, ts=ts + n * 0.05) for n in range(12)
        ]),
        ("auth", "AUTH_FLOOD", lambda i, ts, src, bssid: [
            auth_frame(src, ts + n * 0.05) for n in range(22)
        ]),
        ("assoc", "ASSOC_FLOOD", lambda i, ts, src, bssid: [
            assoc_frame(src, ts + n * 0.05) for n in range(22)
        ]),
        ("probe", "PROBE_FLOOD", lambda i, ts, src, bssid: [
            probe_frame(src, ts + n * 0.05, f"SSID-{i}") for n in range(55)
        ]),
        ("beacon", "BEACON_FLOOD", lambda i, ts, src, bssid: [
            suite.beacon(f"Evil-{i}-{n:03d}", src=bssid, ts=ts + n * 0.02)
            for n in range(55)
        ]),
    ]

    for kind, label, make in scanners:
        for variant in range(5):
            src, bssid = variant_macs(variant)
            split = "test" if variant in (1, 3) else "train"
            write_case(
                manifest,
                case_id=f"tier1-{kind}-{variant:02d}",
                packets=make(variant, 1000.0 + variant * 10, src, bssid),
                expected=[label],
                config={},
                negative=False,
                split=split,
            )

    # Rogue AP: an AP outside the BSSID allowlist.
    for variant in range(5):
        src, bssid = variant_macs(variant, evil=True)
        split = "test" if variant in (1, 3) else "train"
        write_case(
            manifest,
            case_id=f"tier1-rogue-ap-{variant:02d}",
            packets=[suite.beacon(f"Rogue-{variant}", src=bssid, ts=1000 + variant)],
            expected=["ROGUE_AP"],
            config={"rogue_ap_allowlist": [AP]},
            negative=False,
            split=split,
        )

    # Evil twin: the protected SSID from a non-allowlisted BSSID.
    for variant in range(5):
        src, bssid = variant_macs(variant, evil=True)
        split = "test" if variant in (1, 3) else "train"
        write_case(
            manifest,
            case_id=f"tier1-evil-twin-{variant:02d}",
            packets=[suite.beacon("HomeNet", src=bssid, ts=1000 + variant)],
            expected=["EVIL_TWIN"],
            config={"rogue_ssid_allowlist": ["HomeNet"]},
            negative=False,
            split=split,
        )

    # Negative traffic: ordinary management activity below all thresholds.
    for variant in range(5):
        src, bssid = variant_macs(variant)
        split = "test" if variant in (1, 3) else "train"
        write_case(
            manifest,
            case_id=f"tier1-benign-basic-{variant:02d}",
            packets=[
                suite.beacon("HomeNet", src=AP, ts=1000 + variant),
                probe_frame(src, 1001 + variant, "HomeNet"),
                assoc_frame(src, 1002 + variant),
                auth_frame(src, 1003 + variant),
            ],
            expected=[],
            config={},
            negative=True,
            split=split,
        )
        write_case(
            manifest,
            case_id=f"tier1-benign-probes-{variant:02d}",
            packets=[probe_frame(src, 1000 + variant + n * 0.05, "HomeNet") for n in range(20)],
            expected=[],
            config={"probe_threshold": 50},
            negative=True,
            split=split,
        )
        write_case(
            manifest,
            case_id=f"tier1-benign-assoc-{variant:02d}",
            packets=[assoc_frame(src, 1000 + variant + n * 0.05) for n in range(10)],
            expected=[],
            config={"assoc_threshold": 20},
            negative=True,
            split=split,
        )
        # Near-threshold and dense-environment negatives. These are the
        # cases that catch "everything is an attack" regressions.
        write_case(
            manifest,
            case_id=f"tier1-benign-deauth-under-{variant:02d}",
            packets=[suite.deauth(src=src, bssid=AP, ts=1000 + n * 0.05) for n in range(9)],
            expected=[],
            config={},
            negative=True,
            split=split,
        )
        write_case(
            manifest,
            case_id=f"tier1-benign-auth-under-{variant:02d}",
            packets=[auth_frame(src, 1000 + n * 0.05) for n in range(19)],
            expected=[],
            config={},
            negative=True,
            split=split,
        )
        write_case(
            manifest,
            case_id=f"tier1-benign-assoc-under-{variant:02d}",
            packets=[assoc_frame(src, 1000 + n * 0.05) for n in range(19)],
            expected=[],
            config={},
            negative=True,
            split=split,
        )
        write_case(
            manifest,
            case_id=f"tier1-benign-probe-under-{variant:02d}",
            packets=[probe_frame(src, 1000 + n * 0.05, "HomeNet") for n in range(40)],
            expected=[],
            config={},
            negative=True,
            split=split,
        )
        dense = []
        for ap_index in range(10):
            dense_bssid = f"aa:10:00:00:01:{ap_index:02x}"
            for ssid_index in range(4):
                dense.append(
                    suite.beacon(
                        f"Neighbor-{variant}-{ap_index}-{ssid_index}",
                        src=dense_bssid,
                        ts=1000 + variant + ap_index * 0.01 + ssid_index * 0.002,
                    )
                )
        write_case(
            manifest,
            case_id=f"tier1-benign-dense-beacons-{variant:02d}",
            packets=dense,
            expected=[],
            config={},
            negative=True,
            split=split,
        )
        write_case(
            manifest,
            case_id=f"tier1-benign-roaming-mixed-{variant:02d}",
            packets=[
                suite.deauth(src=src, bssid=AP, ts=1000 + n * 0.1) for n in range(3)
            ]
            + [assoc_frame(src, 1100 + n * 0.1) for n in range(3)]
            + [probe_frame(src, 1200 + n * 0.1, "HomeNet") for n in range(3)],
            expected=[],
            config={},
            negative=True,
            split=split,
        )

    # Tier 2 — stateful/context detections. Same variants/splits.
    for variant in range(5):
        src, bssid = variant_macs(variant)
        split = "test" if variant in (1, 3) else "train"
        ts = 2000.0 + variant
        write_case(
            manifest,
            case_id=f"tier2-pmf-downgrade-{variant:02d}",
            packets=[
                suite.beacon("HomeNet", ts=ts, extra=(48, suite.rsn(True))),
                suite.beacon("HomeNet", ts=ts + 1, extra=(48, suite.rsn(False))),
            ],
            expected=["PMF_DOWNGRADE"],
            config={"detect_pmf_downgrade": True},
            negative=False,
            split=split,
            tier=2,
        )
        write_case(
            manifest,
            case_id=f"tier2-security-downgrade-{variant:02d}",
            packets=[suite.beacon("HomeNet", ts=ts)],
            expected=["SECURITY_DOWNGRADE"],
            config={"detect_security_downgrade": True},
            negative=False,
            split=split,
            tier=2,
            known_devices={AP: {"rsn_digest": "previous-rsn-digest"}},
        )
        write_case(
            manifest,
            case_id=f"tier2-karma-{variant:02d}",
            packets=[suite.probe_response("FreeWifi", src=bssid, ts=ts)],
            expected=["KARMA_ACTIVITY"],
            config={"detect_karma": True},
            negative=False,
            split=split,
            tier=2,
        )
        write_case(
            manifest,
            case_id=f"tier2-wps-brute-{variant:02d}",
            packets=[
                suite.wps_assoc(src=src, ts=ts + n * 0.05) for n in range(12)
            ],
            expected=["WPS_BRUTE"],
            config={"detect_wps": True, "wps_threshold": 10},
            negative=False,
            split=split,
            tier=2,
        )
        write_case(
            manifest,
            case_id=f"tier2-csa-{variant:02d}",
            packets=[suite.beacon("HomeNet", ts=ts, extra=(37, b"\x01\x0b\x00"))],
            expected=["CHANNEL_SWITCH_ANNOUNCEMENT"],
            config={"detect_csa": True},
            negative=False,
            split=split,
            tier=2,
        )
        write_case(
            manifest,
            case_id=f"tier2-mac-rotation-{variant:02d}",
            packets=[
                suite.probe_multi(f"66:00:00:00:02:{n:02x}", ["A", "B"], ts=ts + n)
                for n in range(8)
            ],
            expected=["MAC_ROTATION"],
            config={"detect_mac_rotation": True, "mac_rotation_threshold": 8},
            negative=False,
            split=split,
            tier=2,
        )
        write_case(
            manifest,
            case_id=f"tier2-kick-loop-{variant:02d}",
            packets=[
                pkt
                for n in range(3)
                for pkt in (
                    suite.mgmt(0, src=src, dst=AP, bssid=AP, ts=ts + n),
                    suite.deauth(src=AP, bssid=AP, dst=src, ts=ts + n + 0.1),
                )
            ],
            expected=["CLIENT_KICK_LOOP"],
            config={"detect_kick_loop": True, "kick_loop_threshold": 3},
            negative=False,
            split=split,
            tier=2,
        )

        # Tier-2 negatives: stable/under-threshold variants of the same
        # contexts. These are the false-positive guard rails.
        write_case(
            manifest,
            case_id=f"tier2-benign-pmf-stable-{variant:02d}",
            packets=[
                suite.beacon("HomeNet", ts=ts + n, extra=(48, suite.rsn(True)))
                for n in range(2)
            ],
            expected=[],
            config={"detect_pmf_downgrade": True},
            negative=True,
            split=split,
            tier=2,
        )
        write_case(
            manifest,
            case_id=f"tier2-benign-wps-under-{variant:02d}",
            packets=[assoc_frame(src, ts + n * 0.05) for n in range(10)],
            expected=[],
            config={"detect_wps": True, "wps_threshold": 10},
            negative=True,
            split=split,
            tier=2,
        )
        write_case(
            manifest,
            case_id=f"tier2-benign-csa-none-{variant:02d}",
            packets=[suite.beacon("HomeNet", ts=ts)],
            expected=[],
            config={"detect_csa": True},
            negative=True,
            split=split,
            tier=2,
        )
        write_case(
            manifest,
            case_id=f"tier2-benign-mac-under-{variant:02d}",
            packets=[
                suite.probe_multi(f"66:00:00:00:03:{n:02x}", ["A", "B"], ts=ts + n)
                for n in range(4)
            ],
            expected=[],
            config={"detect_mac_rotation": True, "mac_rotation_threshold": 8},
            negative=True,
            split=split,
            tier=2,
        )
        write_case(
            manifest,
            case_id=f"tier2-benign-kick-under-{variant:02d}",
            packets=[
                pkt
                for n in range(2)
                for pkt in (
                    suite.mgmt(0, src=src, dst=AP, bssid=AP, ts=ts + n),
                    suite.deauth(src=AP, bssid=AP, dst=src, ts=ts + n + 0.1),
                )
            ],
            expected=[],
            config={"detect_kick_loop": True, "kick_loop_threshold": 3},
            negative=True,
            split=split,
            tier=2,
        )

    # Tier 3 — context/enrichment detections.
    for variant in range(5):
        src, bssid = variant_macs(variant)
        split = "test" if variant in (1, 3) else "train"
        ts = 3000.0 + variant
        write_case(
            manifest,
            case_id=f"tier3-fingerprint-change-{variant:02d}",
            packets=[
                suite.beacon("HomeNet", ts=ts, extra=(48, suite.rsn(True)))
            ],
            expected=["FINGERPRINT_CHANGE"],
            config={"detect_fingerprint_change": True},
            negative=False,
            split=split,
            tier=3,
            known_devices={AP: {"beacon_fingerprint": "v2:previous-fingerprint"}},
        )
        write_case(
            manifest,
            case_id=f"tier3-signal-deviation-{variant:02d}",
            packets=[
                beacon_signal("HomeNet", src=AP, ts=ts + n, signal=s)
                for n, s in enumerate((-30, -31, -30, -80))
            ],
            expected=["SIGNAL_DEVIATION"],
            config={"detect_signal_deviation": True, "signal_deviation_db": 20},
            negative=False,
            split=split,
            tier=3,
        )
        malformed = (
            RadioTap()
            / Dot11(
                type=0,
                subtype=8,
                addr1="ff:ff:ff:ff:ff:ff",
                addr2=bssid,
                addr3=bssid,
            )
            / Dot11Beacon()
            / Dot11Elt(ID=0, info=b"A" * 33)
        )
        malformed.time = ts
        write_case(
            manifest,
            case_id=f"tier3-malformed-ie-{variant:02d}",
            packets=[malformed],
            expected=["MALFORMED_IE"],
            config={"detect_malformed_ie": True},
            negative=False,
            split=split,
            tier=3,
        )
        write_case(
            manifest,
            case_id=f"tier3-vendor-mismatch-{variant:02d}",
            packets=[
                suite.beacon("HomeNet", src="00:13:37:00:00:01", ts=ts)
            ],
            expected=["VENDOR_MISMATCH", "EVIL_TWIN"],
            config={
                "rogue_ssid_allowlist": ["HomeNet"],
                "detect_vendor_mismatch": True,
                "allowed_vendors": ["Cisco"],
            },
            negative=False,
            split=split,
            tier=3,
        )
        write_case(
            manifest,
            case_id=f"tier3-multichannel-{variant:02d}",
            packets=[
                suite.beacon("HomeNet", ts=ts, freq=2412),
                suite.beacon("HomeNet", ts=ts + 1, freq=2437),
            ],
            expected=["MULTICHANNEL_BSSID"],
            config={"detect_multichannel": True},
            negative=False,
            split=split,
            tier=3,
        )
        write_case(
            manifest,
            case_id=f"tier3-unprotected-{variant:02d}",
            packets=[suite.deauth(src=AP, bssid=AP, dst=src, ts=ts)],
            expected=["DEAUTH_UNPROTECTED"],
            config={"require_pmf": True},
            negative=False,
            split=split,
            tier=3,
        )
        write_case(
            manifest,
            case_id=f"tier3-single-frame-{variant:02d}",
            packets=[suite.deauth(src=src, bssid=AP, ts=ts)],
            expected=["DEAUTH"],
            config={"emit_single": True},
            negative=False,
            split=split,
            tier=3,
        )

        # Tier-3 negatives: stable/ordinary contexts.
        write_case(
            manifest,
            case_id=f"tier3-benign-signal-stable-{variant:02d}",
            packets=[
                beacon_signal("HomeNet", src=AP, ts=ts + n, signal=-30)
                for n in range(4)
            ],
            expected=[],
            config={"detect_signal_deviation": True, "signal_deviation_db": 20},
            negative=True,
            split=split,
            tier=3,
        )
        write_case(
            manifest,
            case_id=f"tier3-benign-ie-normal-{variant:02d}",
            packets=[suite.beacon("HomeNet", src=AP, ts=ts)],
            expected=[],
            config={"detect_malformed_ie": True},
            negative=True,
            split=split,
            tier=3,
        )
        write_case(
            manifest,
            case_id=f"tier3-benign-multichannel-{variant:02d}",
            packets=[
                suite.beacon("HomeNet", ts=ts, freq=2412),
                suite.beacon("HomeNet", ts=ts + 1, freq=2412),
            ],
            expected=[],
            config={"detect_multichannel": True},
            negative=True,
            split=split,
            tier=3,
        )
        protected = suite.deauth(src=AP, bssid=AP, dst=src, ts=ts)
        protected[Dot11].FCfield = 0x40
        write_case(
            manifest,
            case_id=f"tier3-benign-pmf-protected-{variant:02d}",
            packets=[protected],
            expected=[],
            config={"require_pmf": True},
            negative=True,
            split=split,
            tier=3,
        )
        write_case(
            manifest,
            case_id=f"tier3-benign-single-off-{variant:02d}",
            packets=[suite.deauth(src=src, bssid=AP, ts=ts)],
            expected=[],
            config={},
            negative=True,
            split=split,
            tier=3,
        )

    payload = {
        "schema": 1,
        "suite": "wyrm-tier1-synthetic",
        "cases": manifest,
    }
    (OUT / "manifest.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    counts = {"train": 0, "test": 0}
    for case in manifest:
        counts[case["split"]] += 1
    print(f"wrote {len(manifest)} cases to {OUT}")
    print(f"splits: {counts}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
