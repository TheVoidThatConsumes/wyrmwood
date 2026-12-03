from __future__ import annotations

import json
import os
import time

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
    done_path = spool / "live-1.pcap.done"
    assert done_path.exists()
    done = json.loads(done_path.read_text())
    assert done["frames"] == 3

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


def test_non_force_skips_newest_active_pcap(tmp_path):
    spool = tmp_path / "spool"
    spool.mkdir()
    old = spool / "old.pcap"
    new = spool / "new.pcap"
    make_pcap(old)
    make_pcap(new)
    now = time.time()
    os.utime(old, (now - 100, now - 100))
    os.utime(new, (now, now))

    cfg = Config(
        spool_dir=str(spool),
        alert_file=str(tmp_path / "alerts.jsonl"),
    )
    cfg.detection.deauth_threshold = 3
    cfg.capture.settle_seconds = 0

    processed, alerts = process_once(cfg, force=False)
    assert processed == 1
    assert alerts == 1
    assert (spool / "old.pcap.done").exists()
    assert not (spool / "new.pcap.done").exists()


def test_corrupt_pcap_is_quarantined_after_retries(tmp_path):
    spool = tmp_path / "spool"
    spool.mkdir()
    corrupt = spool / "broken.pcap"
    corrupt.write_bytes(b"\x00" * 512)

    cfg = Config(
        spool_dir=str(spool),
        alert_file=str(tmp_path / "alerts.jsonl"),
    )

    for _ in range(3):
        processed, alerts = process_once(cfg, force=True)
        assert processed == 0
        assert alerts == 0

    assert not corrupt.exists()
    assert (spool / "broken.pcap.bad").exists()

    # A subsequent pass must not keep hammering the quarantined file.
    processed, alerts = process_once(cfg, force=True)
    assert processed == 0
