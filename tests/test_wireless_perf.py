"""Memory-bound and throughput checks for the wireless parser.

The parser is meant to run for weeks inside a sensor, so the important
property is not raw speed but that per-record cost stays bounded no matter
how large a capture or how many IEs a frame claims.
"""
from __future__ import annotations

import struct
import time
import tracemalloc

import wyrmtap as wireless


def _beacon(ies: bytes, *, fc: int = 0x0080) -> bytes:
    addr = bytes.fromhex("020000000001")
    header = (
        struct.pack("<H", fc)
        + struct.pack("<H", 0)
        + b"\xff" * 6
        + addr
        + addr
        + struct.pack("<H", 0)
    )
    fixed = struct.pack("<QHH", 0, 100, 0x0431)
    return header + fixed + ies


def _pcap(records, linktype: int = 105) -> bytes:
    out = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
    for index, data in enumerate(records):
        out += struct.pack("<IIII", index, 0, len(data), len(data)) + data
    return out


def test_iter_frames_memory_is_bounded(tmp_path):
    ies = (
        bytes([0, 4]) + b"Test"
        + bytes([1, 4]) + bytes([0x82, 0x84, 0x8b, 0x96])
        + bytes([45, 2]) + bytes([0x1b, 0x00])
        + bytes([221, 9]) + bytes.fromhex("0050f204104a0001ff")
    )
    frame = _beacon(ies)
    path = tmp_path / "many.pcap"
    path.write_bytes(_pcap([frame] * 20_000))
    tracemalloc.start()
    try:
        count = sum(1 for _ in wireless.iter_frames(path))
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert count == 20_000
    # One record at a time: peak stays in the low hundreds of KiB, far below
    # the ~2.6 MB capture itself.
    assert peak < 2 * 1024 * 1024, f"peak {peak} bytes"


def test_ie_count_is_capped():
    ie = bytes([1, 1, 0x82])
    frame = wireless.parse_frame(_beacon(ie * 5000))
    assert len(frame.ies) == wireless.MAX_IE_COUNT
    assert "ie-limit" in wireless.weird_reasons(frame)


def test_oversized_record_is_rejected_without_allocating(tmp_path):
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 105)
    record = struct.pack("<IIII", 0, 0, wireless.MAX_RECORD + 1, 0)
    path = tmp_path / "huge.pcap"
    path.write_bytes(header + record)
    tracemalloc.start()
    try:
        try:
            list(wireless.iter_capture(path))
        except wireless.WirelessError:
            pass
        else:
            raise AssertionError("oversized record was accepted")
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 1024 * 1024, f"peak {peak} bytes"


def test_throughput_floor(tmp_path):
    frame = _beacon(bytes([0, 4]) + b"Test")
    path = tmp_path / "bench.pcap"
    path.write_bytes(_pcap([frame] * 5_000))
    start = time.perf_counter()
    count = sum(1 for _ in wireless.iter_frames(path))
    elapsed = time.perf_counter() - start
    rate = count / elapsed
    assert count == 5_000
    # Deliberately generous: this is a regression tripwire, not a benchmark.
    assert rate > 2_000, f"{rate:.0f} frames/s"
