"""Format-coverage tests for the hardened wireless parser.

These build captures byte-by-byte so each pcapng/radiotap/802.11 edge case is
explicit: big-endian sections, mid-file endianness switches, per-interface
timestamp resolutions, Prism/AVS headers, QoS/WDS header lengths and explicit
FCS overrides.
"""
from __future__ import annotations

import os
import struct

import pytest

import wyrmtap as wireless


# --- builders ---------------------------------------------------------------


def _beacon(ies: bytes = b"\x00\x04Test", *, fc: int = 0x0080) -> bytes:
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


def _rt(entries: list[tuple[int, int, int, bytes]], words: list[int] | None = None) -> bytes:
    """Build a radiotap header.

    ``entries`` are ``(bit, size, align, payload)`` in parsing order. With
    ``words`` the presence bitmap is given explicitly and entries only supply
    field payloads in bit order.
    """
    if words is None:
        present = 0
        for bit, _size, _align, _payload in entries:
            present |= 1 << bit
        words = [present]
    presence = b"".join(struct.pack("<I", word) for word in words)
    data_start = 4 + len(presence)  # fixed header + presence words
    data = b""
    for bit, size, align, payload in entries:
        assert len(payload) == size, (bit, len(payload), size)
        data += b"\x00" * (-(data_start + len(data)) % align)
        data += payload
    length = data_start + len(data)
    return struct.pack("<BBH", 0, 0, length) + presence + data


def _pcap(records, *, linktype: int = 127, endian: str = "<", nano: bool = False) -> bytes:
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    out = struct.pack(endian + "IHHIIII", magic, 2, 4, 0, 0, 65535, linktype)
    scale = 1e9 if nano else 1e6
    for ts, data in records:
        out += struct.pack(
            endian + "IIII", int(ts), int((ts % 1) * scale), len(data), len(data)
        )
        out += data
    return out


def _block(block_type: int, body: bytes, endian: str = "<") -> bytes:
    length = 12 + len(body)
    return (
        struct.pack(endian + "II", block_type, length)
        + body
        + struct.pack(endian + "I", length)
    )


def _shb(endian: str = "<") -> bytes:
    return _block(0x0A0D0D0A, struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1), endian)


def _idb(
    *,
    linktype: int = 127,
    tsresol: int | None = None,
    tsoffset: int | None = None,
    endian: str = "<",
) -> bytes:
    body = struct.pack(endian + "HHI", linktype, 0, 65535)
    if tsresol is not None:
        body += struct.pack(endian + "HH", 9, 1) + bytes([tsresol]) + b"\x00" * 3
    if tsoffset is not None:
        body += struct.pack(endian + "HHq", 14, 8, tsoffset)
    body += struct.pack(endian + "HH", 0, 0)
    return _block(1, body, endian)


def _epb(iface: int, ticks: int, data: bytes, endian: str = "<") -> bytes:
    pad = (4 - len(data) % 4) % 4
    body = (
        struct.pack(
            endian + "IIIII", iface, ticks >> 32, ticks & 0xFFFFFFFF, len(data), len(data)
        )
        + data
        + b"\x00" * pad
    )
    return _block(6, body, endian)


def _spb(data: bytes, endian: str = "<") -> bytes:
    pad = (4 - len(data) % 4) % 4
    return _block(3, struct.pack(endian + "I", len(data)) + data + b"\x00" * pad, endian)


def _pb(iface: int, ticks: int, data: bytes, endian: str = "<") -> bytes:
    pad = (4 - len(data) % 4) % 4
    body = (
        struct.pack(
            endian + "HHIIII",
            iface,
            0,
            ticks >> 32,
            ticks & 0xFFFFFFFF,
            len(data),
            len(data),
        )
        + data
        + b"\x00" * pad
    )
    return _block(2, body, endian)


def _write(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


# --- pcap -------------------------------------------------------------------


def test_pcap_big_endian(tmp_path):
    path = _write(tmp_path, "be.pcap", _pcap([(1000.5, _beacon())], endian=">"))
    records = list(wireless.iter_capture(path))
    assert len(records) == 1
    assert records[0][1] == 127
    assert records[0][0] == pytest.approx(1000.5)


def test_pcap_nanosecond_magic(tmp_path):
    path = _write(tmp_path, "nano.pcap", _pcap([(1000.123456789, _beacon())], nano=True))
    records = list(wireless.iter_capture(path))
    assert records[0][0] == pytest.approx(1000.123456789, abs=1e-6)


def test_pcap_oversized_record_is_rejected_before_reading(tmp_path):
    header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127)
    record = struct.pack("<IIII", 1, 0, wireless.MAX_RECORD + 1, 0)
    path = _write(tmp_path, "huge.pcap", header + record)
    with pytest.raises(wireless.WirelessError, match="too large"):
        list(wireless.iter_capture(path))


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs POSIX FIFOs")
def test_fifo_capture_is_rejected_instead_of_blocking(tmp_path):
    path = tmp_path / "capture.fifo"
    os.mkfifo(path)
    with pytest.raises(wireless.WirelessError, match="not a regular capture file"):
        list(wireless.iter_capture(path))


def test_directory_capture_is_rejected(tmp_path):
    with pytest.raises(wireless.WirelessError, match="not a regular capture file"):
        list(wireless.iter_capture(tmp_path))


def test_pcapng_mixed_linktypes_count_skipped_records(tmp_path):
    frame = _rt([]) + _beacon()
    data = (
        _shb()
        + _idb(linktype=127)
        + _epb(0, 0, frame)
        + _idb(linktype=1)
        + _epb(1, 0, b"\x00" * 20)
    )
    path = _write(tmp_path, "mixed.pcapng", data)
    stats = {}
    frames = list(wireless.iter_frames(path, stats=stats))
    assert len(frames) == 1
    assert stats["skipped"] == 1


# --- pcapng -----------------------------------------------------------------


def test_pcapng_big_endian_section(tmp_path):
    frame = _beacon()
    data = _shb(">") + _idb(endian=">") + _epb(0, 2_500_000, frame, ">")
    path = _write(tmp_path, "be.pcapng", data)
    records = list(wireless.iter_capture(path))
    assert len(records) == 1
    assert records[0][1] == 127
    assert records[0][0] == pytest.approx(2.5)
    assert bytes(records[0][2]) == frame


def test_pcapng_section_switch_resets_interfaces(tmp_path):
    first = _beacon()
    second = _beacon(ies=b"\x00\x05Other")
    data = (
        _shb("<")
        + _idb(linktype=127)
        + _epb(0, 1_000_000, first)
        + _shb(">")
        + _idb(linktype=105, endian=">")
        + _epb(0, 2_000_000, second, ">")
    )
    path = _write(tmp_path, "switch.pcapng", data)
    records = list(wireless.iter_capture(path))
    assert [record[1] for record in records] == [127, 105]
    assert [record[0] for record in records] == pytest.approx([1.0, 2.0])


def test_pcapng_interface_index_does_not_leak_across_sections(tmp_path):
    data = (
        _shb("<")
        + _idb()
        + _shb(">")
        + _idb(endian=">")
        + _epb(1, 1_000_000, _beacon(), ">")
    )
    path = _write(tmp_path, "leak.pcapng", data)
    with pytest.raises(wireless.WirelessError, match="unknown interface"):
        list(wireless.iter_capture(path))


def test_pcapng_multi_interface_tsresol(tmp_path):
    frame = _beacon()
    data = (
        _shb()
        + _idb(linktype=127)
        + _idb(linktype=105, tsresol=9)
        + _idb(linktype=127, tsresol=0x80 | 10)  # 2^10 units per second
        + _epb(0, 2_000_000, frame)
        + _epb(1, 3_000_000_000, frame)
        + _epb(2, 2048, frame)
    )
    path = _write(tmp_path, "tsresol.pcapng", data)
    records = list(wireless.iter_capture(path))
    assert [record[1] for record in records] == [127, 105, 127]
    assert [record[0] for record in records] == pytest.approx([2.0, 3.0, 2.0])


def test_pcapng_interface_tsoffset(tmp_path):
    data = _shb() + _idb(tsoffset=100) + _epb(0, 1_500_000, _beacon())
    path = _write(tmp_path, "tsoffset.pcapng", data)
    records = list(wireless.iter_capture(path))
    assert records[0][0] == pytest.approx(101.5)


def test_pcapng_block_trailer_mismatch_is_rejected(tmp_path):
    data = bytearray(_shb() + _idb() + _epb(0, 1_000_000, _beacon()))
    data[-1] ^= 0xFF
    path = _write(tmp_path, "bad-trailer.pcapng", bytes(data))
    with pytest.raises(wireless.WirelessError, match="trailer"):
        list(wireless.iter_capture(path))


def test_pcapng_simple_packet_block(tmp_path):
    frame = _beacon()
    data = _shb() + _idb(linktype=127) + _spb(frame)
    path = _write(tmp_path, "spb.pcapng", data)
    records = list(wireless.iter_capture(path))
    assert len(records) == 1
    assert records[0][0] == 0.0
    assert records[0][1] == 127
    assert bytes(records[0][2]) == frame


def test_pcapng_obsolete_packet_block(tmp_path):
    frame = _beacon()
    data = _shb() + _idb(linktype=127) + _pb(0, 4_000_000, frame)
    path = _write(tmp_path, "pb.pcapng", data)
    records = list(wireless.iter_capture(path))
    assert records[0][0] == pytest.approx(4.0)
    assert bytes(records[0][2]) == frame


def test_pcapng_requires_magic(tmp_path):
    path = _write(tmp_path, "no-shb.pcapng", _idb() + _epb(0, 1, _beacon()))
    with pytest.raises(wireless.WirelessError, match="unsupported capture format"):
        list(wireless.iter_capture(path))


# --- radiotap ---------------------------------------------------------------


def test_radiotap_extended_presence_words():
    # Word 0 only has the extension marker; word 1 carries an unknown field.
    header = _rt([], words=[0x80000000, 0x00000001])
    frame = wireless.parse_frame(header + _beacon())
    assert frame.subtype == 8
    assert wireless.ssid(frame) == "Test"


def test_radiotap_vendor_namespace_then_reset():
    channel = struct.pack("<HH", 2437, 0x00A0)
    vendor = bytes.fromhex("00137f00") + struct.pack("<HH", 4, 1)
    header = _rt(
        [(3, 4, 2, channel), (30, 8, 2, vendor)],
        words=[(1 << 3) | (1 << 30) | (1 << 31), 1 << 29],
    )
    frame = wireless.parse_frame(header + _beacon())
    assert frame.channel == 6


def test_radiotap_he_field_alignment():
    tsft = struct.pack("<Q", 123)
    signal = struct.pack("<b", -42)
    timestamp = b"\x01" * 12
    he = b"\x02" * 12
    header = _rt(
        [
            (0, 8, 8, tsft),
            (5, 1, 1, signal),
            (22, 12, 8, timestamp),
            (23, 12, 2, he),
        ]
    )
    frame = wireless.parse_frame(header + _beacon())
    assert frame.signal == -42
    assert frame.subtype == 8


def test_radiotap_unknown_field_stops_later_parsing():
    channel = struct.pack("<HH", 5180, 0x00A0)
    signal = struct.pack("<b", -61)
    # Field 28 (TLV) is variable-size and unknown; channel/signal come first.
    header = _rt(
        [(3, 4, 2, channel), (5, 1, 1, signal)],
        words=[(1 << 3) | (1 << 5) | (1 << 28)],
    )
    frame = wireless.parse_frame(header + _beacon())
    assert frame.channel == 36
    assert frame.signal == -61


# --- 802.11 headers ---------------------------------------------------------


def _mac_frame(fc: int, body: bytes = b"") -> bytes:
    addr = bytes.fromhex("020000000001")
    header = (
        struct.pack("<H", fc)
        + b"\x00\x00"
        + b"\xff" * 6
        + addr
        + addr
        + b"\x00\x00"
    )
    return header + body


def test_control_ack_header_length():
    fc = (13 << 4) | (1 << 2)  # ACK
    frame = wireless.parse_frame(struct.pack("<H", fc) + b"\x00\x00" + b"\xaa" * 6)
    assert frame.header_len == 10
    assert frame.addr1 == "aa:aa:aa:aa:aa:aa"
    assert frame.addr2 is None


def test_control_rts_header_length():
    fc = (11 << 4) | (1 << 2)  # RTS
    raw = struct.pack("<H", fc) + b"\x00\x00" + b"\xaa" * 6 + b"\xbb" * 6
    frame = wireless.parse_frame(raw)
    assert frame.header_len == 16
    assert frame.addr2 == "bb:bb:bb:bb:bb:bb"
    assert frame.addr3 is None


def test_qos_data_header_lengths():
    base = (8 << 4) | (2 << 2)  # QoS data
    raw = _mac_frame(base, b"\x00\x00" + b"\x00" * 8)  # QoS control + payload
    frame = wireless.parse_frame(raw)
    assert frame.header_len == 26
    order = wireless.parse_frame(_mac_frame(base | 0x8000, b"\x00" * 12))
    assert order.header_len == 30


def test_wds_data_header_lengths():
    base = (8 << 4) | (2 << 2) | 0x0300  # QoS data, ToDS + FromDS
    frame = wireless.parse_frame(_mac_frame(base, b"\x00" * 12))
    assert frame.header_len == 32
    order = wireless.parse_frame(_mac_frame(base | 0x8000, b"\x00" * 16))
    assert order.header_len == 36


def test_management_order_bit_adds_ht_control():
    frame = wireless.parse_frame(_beacon(fc=0x8080) + b"\x00" * 4)
    assert frame.header_len == 28


def test_protected_management_payload_is_not_parsed_as_ies():
    raw = _beacon(b"\x00\x04Fake", fc=0x4080)  # protected bit set
    frame = wireless.parse_frame(raw)
    assert frame.protected is True
    assert frame.ies == ()
    assert frame.ie_truncated is False


def test_fragment_continuation_is_not_parsed_as_ies():
    raw = bytearray(_beacon(b"\x00\x04Fake"))
    struct.pack_into("<H", raw, 22, 1)  # fragment number 1
    frame = wireless.parse_frame(bytes(raw))
    assert frame.ies == ()
    assert frame.ie_truncated is False


def test_sequence_control_is_split_into_sequence_and_fragment():
    raw = bytearray(_beacon(b"\x00\x04Fake"))
    struct.pack_into("<H", raw, 22, (1234 << 4) | 5)
    frame = wireless.parse_frame(bytes(raw))
    assert frame.seq == 1234


def test_power_management_bit_does_not_suppress_ies():
    # Regression guard: bits 12-15 of FC are power/more-data/protected/order,
    # not the fragment number.
    frame = wireless.parse_frame(_beacon(fc=0x1080))
    assert wireless.ssid(frame) == "Test"


def test_explicit_fcs_override():
    raw = _beacon() + b"\xde\xad\xbe\xef"
    with_fcs = wireless.parse_frame(raw, linktype=105, fcs=True)
    assert with_fcs.fcs is True
    assert wireless.ssid(with_fcs) == "Test"
    without = wireless.parse_frame(raw, linktype=105, fcs=False)
    assert without.fcs is False


# --- Prism / AVS ------------------------------------------------------------


def _prism(freq: int, signal: int, noise: int) -> bytes:
    items = b""
    for did, value in (
        (0x00020044, freq),
        (0x00030044, signal & 0xFFFFFFFF),
        (0x00060044, noise & 0xFFFFFFFF),
    ):
        items += struct.pack("<IIII", did, 0, 4, value)
    length = 24 + len(items)
    return struct.pack("<II", 0x00000044, length) + b"prism0".ljust(16, b"\x00") + items


def test_prism_header_metadata():
    raw = _prism(2437, -50, -100) + _beacon()
    frame = wireless.parse_frame(raw, linktype=wireless.LINKTYPE_PRISM_HEADER)
    assert frame.channel == 6
    assert frame.signal == -50
    assert frame.noise == -100
    assert wireless.ssid(frame) == "Test"


def _avs(freq: int, signal: int, noise: int) -> bytes:
    header = bytearray(64)
    struct.pack_into("<II", header, 0, 1, 64)
    struct.pack_into("<I", header, 28, freq)
    struct.pack_into("<i", header, 48, signal)
    struct.pack_into("<i", header, 52, noise)
    return bytes(header)


def test_avs_header_metadata():
    raw = _avs(5180, -61, -92) + _beacon()
    frame = wireless.parse_frame(raw, linktype=wireless.LINKTYPE_IEEE802_11_AVS)
    assert frame.channel == 36
    assert frame.signal == -61
    assert frame.noise == -92
    assert wireless.ssid(frame) == "Test"


def test_unsupported_linktype_is_rejected():
    with pytest.raises(wireless.WirelessError, match="unsupported linktype"):
        wireless.parse_frame(_beacon(), linktype=1)
