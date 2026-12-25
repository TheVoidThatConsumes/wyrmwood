"""Property-based tests for the wireless parser.

The contract is narrow and total: for *any* input, parsing either returns a
well-formed value or raises :class:`WirelessError` -- never struct.error,
IndexError, OverflowError or an unbounded allocation.
"""
from __future__ import annotations

import struct

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

import wyrmtap as wireless

SETTINGS = settings(
    max_examples=250,
    deadline=None,
    suppress_health_check=[HealthCheck.function_scoped_fixture],
)

# Fixed-size radiotap fields used to build structured headers. Kept local so
# the test exercises the public parser surface, not private tables.
KNOWN_FIELDS = {
    0: (8, 8),    # TSFT
    1: (1, 1),    # Flags
    3: (4, 2),    # Channel
    5: (1, 1),    # dBm antenna signal
    6: (1, 1),    # dBm antenna noise
    19: (3, 1),   # MCS
    20: (8, 4),   # A-MPDU status
    21: (12, 2),  # VHT
    22: (12, 8),  # Timestamp
    23: (12, 2),  # HE
}


# --- generic record fuzzing -------------------------------------------------


@SETTINGS
@given(st.binary(max_size=1024))
def test_parse_frame_is_total(data):
    try:
        frame = wireless.parse_frame(data)
    except wireless.WirelessError:
        return
    assert isinstance(frame, wireless.Frame)
    assert 0 <= frame.type <= 3
    assert 0 <= frame.subtype <= 15
    assert frame.header_len >= 10


@SETTINGS
@given(st.binary(max_size=1024), st.sampled_from(
    [wireless.LINKTYPE_IEEE802_11,
     wireless.LINKTYPE_PRISM_HEADER,
     wireless.LINKTYPE_IEEE802_11_RADIOTAP,
     wireless.LINKTYPE_IEEE802_11_AVS]
))
def test_parse_frame_linktypes_are_total(data, linktype):
    try:
        wireless.parse_frame(data, linktype=linktype)
    except wireless.WirelessError:
        return


@SETTINGS
@given(st.binary(max_size=512))
def test_iter_capture_is_total(tmp_path, data):
    path = tmp_path / "fuzz.capture"
    path.write_bytes(data)
    try:
        records = list(wireless.iter_capture(path))
    except wireless.WirelessError:
        return
    for timestamp, linktype, record in records:
        assert timestamp == timestamp  # not NaN
        assert isinstance(linktype, int)
        assert isinstance(record, memoryview)


# --- structured radiotap ----------------------------------------------------


@st.composite
def radiotap_headers(draw):
    known = sorted(KNOWN_FIELDS)
    bits = draw(st.lists(st.sampled_from(known), max_size=5, unique=True))
    entries = []
    for bit in sorted(bits):
        size, _align = KNOWN_FIELDS[bit]
        entries.append((bit, size, draw(st.binary(min_size=size, max_size=size))))
    present = 0
    for bit, _size, _payload in entries:
        present |= 1 << bit
    return present, entries


@SETTINGS
@given(radiotap_headers(), st.binary(max_size=64))
def test_radiotap_headers_are_total(header, payload):
    present, entries = header
    data = b""
    offset = 12  # 8-byte fixed header + one presence word
    for bit, size, field in entries:
        _size, align = KNOWN_FIELDS[bit]
        data += b"\x00" * (-(offset + len(data)) % align)
        data += field
        assert len(field) == size
    length = 12 + len(data)
    raw = struct.pack("<BBHI", 0, 0, length, present) + data + payload
    try:
        frame = wireless.parse_frame(raw)
    except wireless.WirelessError:
        return
    assert frame.header_len >= 10


# --- pcap / pcapng round-trips ----------------------------------------------


def _pcap(records, *, linktype: int, endian: str, nano: bool) -> bytes:
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    out = struct.pack(endian + "IHHIIII", magic, 2, 4, 0, 0, 65535, linktype)
    scale = 10**9 if nano else 10**6
    for ts, data in records:
        # Quantize once, with rounding: truncating ts % 1 * scale can lose a
        # whole tick and push the round-trip error past the assert tolerance.
        sec, frac = divmod(round(ts * scale), scale)
        out += struct.pack(endian + "IIII", sec, frac, len(data), len(data))
        out += data
    return out


@st.composite
def pcap_files(draw):
    endian = draw(st.sampled_from(["<", ">"]))
    nano = draw(st.booleans())
    linktype = draw(st.sampled_from([105, 127]))
    records = draw(
        st.lists(
            st.tuples(
                st.floats(min_value=0, max_value=1e6, allow_nan=False, allow_infinity=False),
                st.binary(max_size=64),
            ),
            max_size=5,
        )
    )
    return _pcap(records, linktype=linktype, endian=endian, nano=nano), records, linktype


@SETTINGS
@given(pcap_files())
def test_pcap_roundtrip(tmp_path, payload):
    data, records, linktype = payload
    path = tmp_path / "roundtrip.pcap"
    path.write_bytes(data)
    parsed = list(wireless.iter_capture(path))
    assert len(parsed) == len(records)
    for (expected_ts, expected_data), (timestamp, parsed_linktype, record) in zip(
        records, parsed
    ):
        assert parsed_linktype == linktype
        assert timestamp == pytest.approx(expected_ts, abs=1e-6)
        assert bytes(record) == expected_data


def _block(block_type: int, body: bytes, endian: str) -> bytes:
    length = 12 + len(body)
    return (
        struct.pack(endian + "II", block_type, length)
        + body
        + struct.pack(endian + "I", length)
    )


@st.composite
def pcapng_files(draw):
    endian = draw(st.sampled_from(["<", ">"]))
    tsresol = draw(st.integers(min_value=0, max_value=9))
    linktypes = draw(
        st.lists(st.sampled_from([105, 127]), min_size=1, max_size=3)
    )
    packets = draw(
        st.lists(
            st.tuples(
                st.integers(min_value=0, max_value=len(linktypes) - 1),
                st.integers(min_value=0, max_value=10**9),
                st.binary(max_size=32),
            ),
            max_size=6,
        )
    )
    shb = _block(
        0x0A0D0D0A, struct.pack(endian + "IHHq", 0x1A2B3C4D, 1, 0, -1), endian
    )
    idbs = b""
    for linktype in linktypes:
        body = struct.pack(endian + "HHI", linktype, 0, 65535)
        body += struct.pack(endian + "HH", 9, 1) + bytes([tsresol]) + b"\x00" * 3
        body += struct.pack(endian + "HH", 0, 0)
        idbs += _block(1, body, endian)
    epbs = b""
    for iface, ticks, data in packets:
        pad = (4 - len(data) % 4) % 4
        body = (
            struct.pack(
                endian + "IIIII", iface, ticks >> 32, ticks & 0xFFFFFFFF,
                len(data), len(data),
            )
            + data
            + b"\x00" * pad
        )
        epbs += _block(6, body, endian)
    return shb + idbs + epbs, linktypes, tsresol, packets


@SETTINGS
@given(pcapng_files())
def test_pcapng_roundtrip(tmp_path, payload):
    data, linktypes, tsresol, packets = payload
    path = tmp_path / "roundtrip.pcapng"
    path.write_bytes(data)
    parsed = list(wireless.iter_capture(path))
    assert len(parsed) == len(packets)
    for (iface, ticks, expected_data), (timestamp, linktype, record) in zip(
        packets, parsed
    ):
        assert linktype == linktypes[iface]
        assert timestamp == pytest.approx(ticks / 10**tsresol)
        assert bytes(record) == expected_data


# --- semantic helpers -------------------------------------------------------


@SETTINGS
@given(st.integers(min_value=1, max_value=13))
def test_24ghz_channel_roundtrip(channel):
    assert wireless.freq_to_channel(2412 + 5 * (channel - 1)) == channel


@SETTINGS
@given(st.integers(min_value=1, max_value=196))
def test_6ghz_channel_roundtrip(channel):
    assert wireless.freq_to_channel(5950 + 5 * channel) == channel


def test_channel_boundaries_do_not_drift():
    # Pin the 802.11 frequency→channel boundaries so they don't drift again.
    # Channel 14 (2484 MHz) is special; 2473–2483 MHz is not a valid 2.4 GHz
    # center frequency (channels 1–13 are 2412–2472 MHz). The 5 GHz band ends
    # at 5900 and 6 GHz starts at 5955. (wyrmtap is the live source of truth;
    # wyrm-common's util.freq_to_channel is a dead duplicate, see the audit's
    # deprecation list.)
    assert wireless.freq_to_channel(2484) == 14
    assert wireless.freq_to_channel(2472) == 13
    for gap in (2473, 2478, 2483):
        assert wireless.freq_to_channel(gap) is None, gap
    assert wireless.freq_to_channel(5900) == 180
    assert wireless.freq_to_channel(5954) is None


@SETTINGS
@given(st.binary(max_size=256))
def test_parse_rsn_is_total(data):
    try:
        decoded = wireless.parse_rsn(data)
    except wireless.WirelessError:
        return
    assert isinstance(decoded, dict)
    assert isinstance(decoded["mfpc"], bool)


@SETTINGS
@given(st.binary(max_size=256))
def test_parse_wps_is_total(data):
    try:
        decoded = wireless.parse_wps(data)
    except wireless.WirelessError:
        return
    assert decoded is None or isinstance(decoded, dict)
