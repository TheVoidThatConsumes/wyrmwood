from __future__ import annotations

import json

from scapy.all import Dot11, Dot11Deauth, RadioTap, wrpcap

from wyrm.config import Config
from wyrm.watchdog import process_once

AP = "bb:bb:bb:bb:bb:bb"
STA = "aa:aa:aa:aa:aa:aa"


def make_pcap(path):
    packets = []
    for i in range(3):
        pkt = (
            RadioTap()
            / Dot11(type=0, subtype=12, addr1="cc:cc:cc:cc:cc:cc", addr2=STA, addr3=AP)
            / Dot11Deauth(reason=7)
        )
        pkt.time = 1000 + i
        packets.append(pkt)
    wrpcap(str(path), packets)


def test_process_once_writes_alerts_and_marker(tmp_path):
    spool = tmp_path / "spool"
    spool.mkdir()
    pcap = spool / "live-1.pcap"
    make_pcap(pcap)

    cfg = Config(
        spool_dir=str(spool),
        alert_file=str(tmp_path / "alerts.jsonl"),
    )
    cfg.detection.deauth_threshold = 3
    cfg.detection.window_seconds = 10

    processed, alerts = process_once(cfg, force=True)
    assert processed == 1
    assert alerts == 1
    assert (spool / "live-1.pcap.done").exists()

    rows = [
        json.loads(line)
        for line in (tmp_path / "alerts.jsonl").read_text().splitlines()
        if line.strip()
    ]
    assert len(rows) == 1
    assert rows[0]["type"] == "DEAUTH_FLOOD"

    # A second pass must not duplicate the alert.
    processed, alerts = process_once(cfg, force=True)
    assert processed == 0
    assert alerts == 0
