#!/usr/bin/env python3
"""Generate tests/fixtures/deauth-flood.pcap without any hardware."""
from __future__ import annotations

import time
from pathlib import Path

from scapy.all import Dot11, Dot11Deauth, RadioTap, wrpcap


def main() -> None:
    base = time.time()
    packets = []
    for i in range(12):
        pkt = (
            RadioTap()
            / Dot11(
                type=0,
                subtype=12,
                addr1="ff:ff:ff:ff:ff:ff",
                addr2="aa:aa:aa:aa:aa:aa",
                addr3="bb:bb:bb:bb:bb:bb",
            )
            / Dot11Deauth(reason=7)
        )
        pkt.time = base + i * 0.1
        packets.append(pkt)

    out = Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "deauth-flood.pcap"
    out.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(out), packets)
    print(f"wrote {out} ({len(packets)} frames)")


if __name__ == "__main__":
    main()
