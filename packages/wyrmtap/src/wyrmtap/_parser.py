"""Stdlib-only 802.11 / radiotap / pcap parsing.

This module is the license-clean replacement for Scapy's parsing surface. It
handles only what a management-frame IDS needs: pcap and pcapng streams,
radiotap/Prism/AVS radio metadata, 802.11 headers and information elements.
Malformed input is rejected, never allowed to crash the caller.

Frames are parsed into :class:`Frame`; IE payloads stay as memoryviews over the
captured record so no per-element copies are made.

The supported surface is listed in ``__all__`` and versioned by
:data:`WIRELESS_API_VERSION`; see ``docs/WIRELESS-API.md`` for the stability
policy.
"""
from __future__ import annotations

import os
import stat
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Iterable, Iterator

MAX_RECORD = 64 * 1024 * 1024
MAX_IE_COUNT = 512

# Bumped only for backward-incompatible changes to the documented API.
WIRELESS_API_VERSION = 1

LINKTYPE_IEEE802_11 = 105
LINKTYPE_PRISM_HEADER = 119
LINKTYPE_IEEE802_11_RADIOTAP = 127
LINKTYPE_IEEE802_11_AVS = 163

__all__ = [
    "Frame",
    "WirelessError",
    "MAX_RECORD",
    "MAX_IE_COUNT",
    "WIRELESS_API_VERSION",
    "LINKTYPE_IEEE802_11",
    "LINKTYPE_PRISM_HEADER",
    "LINKTYPE_IEEE802_11_RADIOTAP",
    "LINKTYPE_IEEE802_11_AVS",
    "parse_frame",
    "iter_capture",
    "iter_frames",
    "freq_to_channel",
    "ssid",
    "ssids",
    "ssid_len",
    "rsn_mfpc",
    "rsn_digest",
    "has_wps",
    "fingerprint",
    "parse_rsn",
    "parse_wps",
    "weird_reasons",
]

# radiotap field number -> (size, alignment). Fields whose size depends on
# their payload (TLV, HE-MU, ...) are deliberately absent: parsing stops at
# the first unknown field instead of guessing.
_RT_FIELDS = {
    0: (8, 8),    # TSFT
    1: (1, 1),    # Flags
    2: (1, 1),    # Rate
    3: (4, 2),    # Channel
    4: (2, 2),    # FHSS
    5: (1, 1),    # dBm antenna signal
    6: (1, 1),    # dBm antenna noise
    7: (2, 2),    # Lock quality
    8: (2, 2),    # TX attenuation
    9: (2, 2),    # dB TX attenuation
    10: (2, 2),   # dBm TX power
    11: (1, 1),   # Antenna
    12: (1, 1),   # dB antenna signal
    13: (1, 1),   # dB antenna noise
    14: (2, 2),   # RX flags
    15: (2, 2),   # TX flags
    16: (1, 1),   # RTS retries
    17: (1, 1),   # Data retries
    18: (8, 4),   # XChannel
    19: (3, 1),   # MCS
    20: (8, 4),   # A-MPDU status
    21: (12, 2),  # VHT
    22: (12, 8),  # Timestamp
    23: (12, 2),  # HE
    26: (2, 2),   # 0-length PSDU
    27: (4, 2),   # L-SIG
}
_RT_NAMESPACE = 29
_RT_VENDOR_NAMESPACE = 30
_RT_EXT = 31
_RT_FLAGS_FCS = 0x10
_RT_CHANNEL = 3
_RT_SIGNAL = 5
_RT_NOISE = 6

# management subtype -> fixed body bytes before the IE list
_MGMT_FIXED = {
    0: 4,   # association request
    1: 6,   # association response
    2: 10,  # reassociation request
    3: 6,   # reassociation response
    4: 0,   # probe request
    5: 12,  # probe response
    8: 12,  # beacon
    10: 2,  # disassociation
    11: 6,  # authentication
    12: 2,  # deauthentication
    13: 2,  # action
    14: 2,  # action no ack
}

# control subtype -> header length. ACK/CTS are the common short ones; the
# others carry addresses and control fields.
_CONTROL_HEADER = {
    7: 22,   # control wrapper (16 + carried FC + HT control)
    8: 20,   # block ack request
    9: 24,   # block ack
    10: 16,  # PS-Poll
    11: 16,  # RTS
    12: 10,  # CTS
    13: 10,  # ACK
    14: 16,  # CF-End
    15: 16,  # CF-End + CF-Ack
}
_CONTROL_DEFAULT = 10


class WirelessError(ValueError):
    """Malformed or unsupported capture data."""


@dataclass(frozen=True)
class Frame:
    timestamp: float
    type: int
    subtype: int
    protected: bool
    addr1: str | None
    addr2: str | None
    addr3: str | None
    channel: int | None
    signal: int | None
    noise: int | None
    ies: tuple[tuple[int, memoryview], ...]
    ie_truncated: bool = False
    header_len: int = 24
    fcs: bool = False
    # 12-bit sequence number from Sequence Control (offset 22). None for
    # frames whose header has no Sequence Control field (short control
    # frames). Retransmissions repeat it; it wraps at 4096.
    seq: int | None = None
    # Duration/ID field (offset 2, microseconds). Nonzero values set the NAV
    # for other stations; forged large values are a classic RF-layer DoS.
    duration: int | None = None

    def ie_values(self, ie_id: int) -> list[memoryview]:
        return [value for item_id, value in self.ies if item_id == ie_id]

    def has_ie(self, ie_id: int) -> bool:
        return any(item_id == ie_id for item_id, _ in self.ies)


def _mac(value: memoryview) -> str:
    return ":".join(f"{byte:02x}" for byte in value)


def _align(value: int, alignment: int) -> int:
    if alignment <= 1:
        return value
    return (value + alignment - 1) // alignment * alignment


def _signed32(value: int) -> int:
    return int(struct.unpack("<i", struct.pack("<I", value & 0xFFFFFFFF))[0])


def freq_to_channel(freq: int | None) -> int | None:
    if not freq:
        return None
    if freq == 2484:
        return 14
    if 2412 <= freq <= 2472:
        return (freq - 2412) // 5 + 1
    if 5000 <= freq <= 5900:
        return (freq - 5000) // 5
    if 5955 <= freq <= 7115:
        return (freq - 5950) // 5
    return None


def _radiotap(buf: memoryview) -> tuple[int, int | None, int | None, int | None, bool]:
    if len(buf) < 8:
        raise WirelessError("truncated radiotap header")
    version, _pad, length, present = struct.unpack_from("<BBHI", buf, 0)
    if version != 0 or length < 8 or length > len(buf):
        raise WirelessError("invalid radiotap header")
    words = [present]
    offset = 8
    while words[-1] & (1 << _RT_EXT):
        if offset + 4 > length:
            raise WirelessError("truncated radiotap presence mask")
        words.append(struct.unpack_from("<I", buf, offset)[0])
        offset += 4
    data = offset
    channel = signal = noise = None
    flags = 0
    in_vendor = False
    vendor_skip = (0, 1)
    for bit in range(len(words) * 32):
        position = bit % 32
        if position == _RT_EXT:
            # Extension marker, not a field.
            continue
        if not (words[bit // 32] >> position) & 1:
            continue
        if position == _RT_NAMESPACE:
            # Reset to the default radiotap namespace.
            in_vendor = False
            vendor_skip = (0, 1)
            continue
        if position == _RT_VENDOR_NAMESPACE:
            data = _align(data, 2)
            if data + 8 > length:
                raise WirelessError("truncated radiotap vendor namespace")
            skip_length, skip_align = struct.unpack_from("<HH", buf, data + 4)
            data += 8
            in_vendor = True
            vendor_skip = (skip_length, skip_align or 1)
            continue
        if in_vendor:
            # Fields in a vendor namespace are opaque but self-describing.
            skip_length, skip_align = vendor_skip
            data = _align(data, skip_align)
            data += skip_length
            if data > length:
                raise WirelessError("radiotap vendor field past header length")
            continue
        if bit not in _RT_FIELDS:
            # Unknown field: its size is unknown, so stop trusting later
            # fields. it_len still gives the 802.11 frame offset.
            break
        size, align = _RT_FIELDS[bit]
        data = _align(data, align)
        if data + size > length:
            raise WirelessError("radiotap field past header length")
        if bit == 1:
            flags = buf[data]
        elif bit == _RT_CHANNEL:
            channel = struct.unpack_from("<H", buf, data)[0]
        elif bit == _RT_SIGNAL:
            signal = struct.unpack_from("<b", buf, data)[0]
        elif bit == _RT_NOISE:
            noise = struct.unpack_from("<b", buf, data)[0]
        data += size
    return length, freq_to_channel(channel), signal, noise, bool(flags & _RT_FLAGS_FCS)


def _prism(buf: memoryview) -> tuple[int, int | None, int | None, int | None]:
    """Parse a Prism monitor header (LINKTYPE_PRISM_HEADER)."""
    if len(buf) < 24:
        raise WirelessError("truncated Prism header")
    _msgcode, msg_len = struct.unpack_from("<II", buf, 0)
    if msg_len < 24 or msg_len > len(buf):
        raise WirelessError("invalid Prism header length")
    channel = signal = noise = None
    pos = 24  # 8-byte header + 16-byte device name
    while pos + 16 <= msg_len:
        did, _status, length, value = struct.unpack_from("<IIII", buf, pos)
        pos += 16
        if length not in (0, 4):
            continue
        if did == 0x00020044:  # channel
            freq = value // 1000 if value > 100_000 else value
            channel = freq_to_channel(freq) if freq > 1000 else (freq or None)
        elif did in (0x00030044, 0x00050044):  # RSSI / signal
            signal = _signed32(value)
        elif did == 0x00060044:  # noise
            noise = _signed32(value)
    return msg_len, channel, signal, noise


def _avs(buf: memoryview) -> tuple[int, int | None, int | None, int | None]:
    """Parse an AVS radio header (LINKTYPE_IEEE802_11_AVS)."""
    if len(buf) < 64:
        raise WirelessError("truncated AVS header")
    _version, length = struct.unpack_from("<II", buf, 0)
    if length < 64 or length > len(buf):
        raise WirelessError("invalid AVS header length")
    channel_raw = struct.unpack_from("<I", buf, 28)[0]
    signal = struct.unpack_from("<i", buf, 48)[0]
    noise = struct.unpack_from("<i", buf, 52)[0]
    if channel_raw > 1000:
        channel = freq_to_channel(channel_raw)
    else:
        channel = channel_raw or None
    return length, channel, signal, noise


def _header_len(fc: int, frame_type: int, subtype: int) -> int:
    """802.11 MAC header length for a frame control word."""
    if frame_type == 0:  # management
        # Order bit means an HT Control field follows the header.
        return 24 + (4 if fc & 0x8000 else 0)
    if frame_type == 1:  # control
        return _CONTROL_HEADER.get(subtype, _CONTROL_DEFAULT)
    if frame_type == 2:  # data
        length = 24
        if fc & 0x0300 == 0x0300:  # ToDS and FromDS: address 4
            length += 6
        if subtype & 0x8:  # QoS data
            length += 2
            if fc & 0x8000:  # Order: HT Control
                length += 4
        return length
    return 24  # extension


def parse_frame(
    buf: bytes | memoryview,
    *,
    timestamp: float = 0.0,
    linktype: int | None = None,
    fcs: bool | None = None,
) -> Frame:
    """Parse one captured record (radiotap, Prism, AVS or raw 802.11).

    ``fcs`` overrides the radiotap FCS flag when given; the 4-byte frame check
    sequence is stripped when present.
    """
    view = memoryview(buf)
    channel = signal = noise = None
    header_fcs = False
    if linktype == LINKTYPE_IEEE802_11_RADIOTAP or (
        linktype is None
        and len(view) >= 8
        and view[0] == 0
        and view[1] == 0
        and 4 <= struct.unpack_from("<H", view, 2)[0] <= len(view)
    ):
        rt_len, channel, signal, noise, header_fcs = _radiotap(view)
        view = view[rt_len:]
    elif linktype == LINKTYPE_PRISM_HEADER:
        prism_len, channel, signal, noise = _prism(view)
        view = view[prism_len:]
    elif linktype == LINKTYPE_IEEE802_11_AVS:
        avs_len, channel, signal, noise = _avs(view)
        view = view[avs_len:]
    elif linktype not in (None, LINKTYPE_IEEE802_11):
        raise WirelessError(f"unsupported linktype: {linktype}")
    if fcs is None:
        fcs = header_fcs
    if fcs:
        if len(view) < 4:
            raise WirelessError("truncated 802.11 FCS")
        view = view[:-4]
    if len(view) < 10:
        raise WirelessError("truncated 802.11 header")
    fc = struct.unpack_from("<H", view, 0)[0]
    if fc & 0x3:
        raise WirelessError("unsupported 802.11 version")
    duration = struct.unpack_from("<H", view, 2)[0]
    frame_type = (fc >> 2) & 0x3
    subtype = (fc >> 4) & 0xF
    protected = bool((fc >> 14) & 1)
    header_len = _header_len(fc, frame_type, subtype)
    if len(view) < header_len:
        raise WirelessError("truncated 802.11 header")
    # Sequence Control (offset 22) is not part of the frame control word: the
    # low nibble is the fragment number, the upper 12 bits the sequence number.
    sequence_control = (
        struct.unpack_from("<H", view, 22)[0] if header_len >= 24 else None
    )
    fragment_number = sequence_control & 0xF if sequence_control is not None else 0
    sequence_number = sequence_control >> 4 if sequence_control is not None else None
    addr1 = _mac(view[4:10])
    addr2 = _mac(view[10:16]) if header_len >= 16 else None
    addr3 = _mac(view[16:22]) if header_len >= 22 else None
    if frame_type != 0:
        return Frame(
            timestamp, frame_type, subtype, protected, addr1, addr2, addr3,
            channel, signal, noise, (), False, header_len, bool(fcs),
            sequence_number, duration,
        )
    end = len(view)
    ies: list[tuple[int, memoryview]] = []
    if protected or fragment_number:
        # Encrypted payload, or a fragment continuation: no IE list to parse.
        truncated = False
    else:
        offset = header_len + _MGMT_FIXED.get(subtype, 0)
        truncated = offset > end
        while offset + 2 <= end and len(ies) < MAX_IE_COUNT:
            ie_id = view[offset]
            length = view[offset + 1]
            start = offset + 2
            stop = start + length
            if stop > end:
                truncated = True
                break
            ies.append((ie_id, view[start:stop]))
            offset = stop
        else:
            if offset + 2 <= end:
                truncated = True
    return Frame(
        timestamp, frame_type, subtype, protected, addr1, addr2, addr3,
        channel, signal, noise, tuple(ies), truncated, header_len, bool(fcs),
        sequence_number, duration,
    )


# --- IE semantics used by the detector -------------------------------------


def ssids(frame: Frame) -> list[str]:
    return [bytes(value).decode("utf-8", "replace") for value in frame.ie_values(0)]


def ssid(frame: Frame) -> str | None:
    values = ssids(frame)
    return values[0] if values else None


def ssid_len(frame: Frame) -> int | None:
    values = frame.ie_values(0)
    return len(values[0]) if values else None


def rsn_mfpc(frame: Frame) -> bool | None:
    values = frame.ie_values(48)
    if not values:
        return None
    try:
        return bool(parse_rsn(values[0])["mfpc"])
    except WirelessError:
        return None


def rsn_digest(frame: Frame) -> str | None:
    import hashlib

    values = frame.ie_values(48)
    return hashlib.sha256(bytes(values[0])).hexdigest() if values else None


def has_wps(frame: Frame) -> bool:
    for value in frame.ie_values(221):
        if len(value) >= 4 and bytes(value[:4]) == b"\x00\x50\xf2\x04":
            return True
    return False


def fingerprint(frame: Frame, full_ie_ids: Iterable[int] = ()) -> str:
    """Stable IE fingerprint (scheme v2), SSID excluded."""
    import hashlib

    digest = hashlib.sha256()
    full = set(full_ie_ids)
    for ie_id, value in frame.ies:
        if ie_id == 0:
            continue
        digest.update(bytes([ie_id]))
        if ie_id in full:
            digest.update(b"\x00")
            digest.update(value)
    return f"v2:{digest.hexdigest()}"


def parse_rsn(value: memoryview | bytes) -> dict[str, Any]:
    """Decode an RSN element; raises WirelessError when it is malformed."""
    info = bytes(value)
    if len(info) < 2:
        raise WirelessError("RSN element truncated")
    version = int.from_bytes(info[0:2], "little")

    def take(offset: int, size: int) -> int:
        if offset + size > len(info):
            raise WirelessError("RSN element truncated")
        return int.from_bytes(info[offset : offset + size], "little")

    offset = 2
    if offset + 4 > len(info):
        raise WirelessError("RSN group cipher missing")
    group = take(offset, 4)
    offset += 4
    pairwise_count = take(offset, 2)
    offset += 2
    pairwise = []
    for _ in range(pairwise_count):
        pairwise.append(take(offset, 4))
        offset += 4
    akm_count = take(offset, 2)
    offset += 2
    akm = []
    for _ in range(akm_count):
        akm.append(take(offset, 4))
        offset += 4
    capabilities = take(offset, 2) if offset + 2 <= len(info) else 0
    return {
        "version": version,
        "group_cipher": group,
        "pairwise_ciphers": pairwise,
        "akm_suites": akm,
        "capabilities": capabilities,
        "mfpc": bool(capabilities & 0x0080),
        "mfpr": bool(capabilities & 0x0040),
    }


def parse_wps(value: memoryview | bytes) -> dict[str, Any] | None:
    """Decode a WPS vendor element (00:50:f2 type 04), or None if not WPS."""
    info = bytes(value)
    if len(info) < 4 or info[:4] != b"\x00\x50\xf2\x04":
        return None
    attributes: dict[int, bytes] = {}
    offset = 4
    while offset + 4 <= len(info):
        attr = int.from_bytes(info[offset : offset + 2], "big")
        length = int.from_bytes(info[offset + 2 : offset + 4], "big")
        body = info[offset + 4 : offset + 4 + length]
        if len(body) < length:
            raise WirelessError("WPS attribute truncated")
        attributes[attr] = body
        offset += 4 + length
    return {"oui": "00:50:f2", "type": 4, "attributes": attributes}


def weird_reasons(frame: Frame) -> list[str]:
    """Structured, non-fatal anomalies for a management frame."""
    reasons: list[str] = []
    if frame.ie_truncated:
        reasons.append("ie-truncated")
    if len(frame.ies) >= MAX_IE_COUNT:
        reasons.append("ie-limit")
    for ie_id, value in frame.ies:
        if ie_id == 0 and len(value) > 32:
            reasons.append("ssid-too-long")
        elif ie_id == 48:
            try:
                parse_rsn(value)
            except WirelessError as exc:
                reasons.append(f"rsn-malformed:{exc}")
        elif ie_id == 221 and bytes(value[:4]) == b"\x00\x50\xf2\x04":
            try:
                parse_wps(value)
            except WirelessError as exc:
                reasons.append(f"wps-malformed:{exc}")
    return sorted(set(reasons))


# --- pcap / pcapng -----------------------------------------------------------

_PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", False),
    b"\xa1\xb2\xc3\xd4": (">", False),
    b"\x4d\x3c\xb2\xa1": ("<", True),
    b"\xa1\xb2\x3c\x4d": (">", True),
}
_PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
_PCAPNG_BOM = {
    b"\x4d\x3c\x2b\x1a": "<",
    b"\x1a\x2b\x3c\x4d": ">",
}


def _iter_pcap(handle: BinaryIO, magic: bytes) -> Iterator[tuple[float, int, memoryview]]:
    endian, nano = _PCAP_MAGIC[magic]
    header = handle.read(20)
    if len(header) < 20:
        raise WirelessError("truncated pcap header")
    _major, _minor, _zone, _sig, _snap, linktype = struct.unpack(
        endian + "HHIIII", header
    )
    scale = 1e9 if nano else 1e6
    while True:
        raw = handle.read(16)
        if not raw:
            return
        if len(raw) < 16:
            raise WirelessError("truncated pcap record header")
        ts_sec, ts_frac, incl, _orig = struct.unpack(endian + "IIII", raw)
        if incl > MAX_RECORD:
            raise WirelessError("pcap record too large")
        data = handle.read(incl)
        if len(data) < incl:
            raise WirelessError("truncated pcap record")
        yield ts_sec + ts_frac / scale, linktype, memoryview(data)


def _pcapng_options(body: bytes, endian: str, start: int) -> Iterator[tuple[int, bytes]]:
    pos = start
    while pos + 4 <= len(body):
        code, length = struct.unpack_from(endian + "HH", body, pos)
        pos += 4
        if code == 0:
            return
        if pos + length > len(body):
            raise WirelessError("truncated pcapng option")
        yield code, body[pos : pos + length]
        pos += (length + 3) & ~3


def _iter_pcapng(handle: BinaryIO) -> Iterator[tuple[float, int, memoryview]]:
    endian = "<"
    interfaces: list[tuple[int, int, int]] = []  # (linktype, units/s, ts offset)
    seen_section = False
    while True:
        head = handle.read(8)
        if not head:
            return
        if len(head) < 8:
            raise WirelessError("truncated pcapng block")
        # The section header block type is byte-order invariant; every other
        # block type follows the current section's endianness.
        block_type = struct.unpack_from(endian + "I", head, 0)[0]
        if block_type == 0x0A0D0D0A:
            # Section Header Block: its byte-order magic decides endianness,
            # and the block length must be re-read in the new byte order.
            bom = handle.read(4)
            if len(bom) < 4:
                raise WirelessError("truncated pcapng section header")
            if bom not in _PCAPNG_BOM:
                raise WirelessError("invalid pcapng byte-order magic")
            endian = _PCAPNG_BOM[bom]
            block_len = struct.unpack_from(endian + "I", head, 4)[0]
            if block_len < 28 or block_len % 4 or block_len > MAX_RECORD:
                raise WirelessError("invalid pcapng section header")
            rest = handle.read(block_len - 12)
            if len(rest) < block_len - 12:
                raise WirelessError("truncated pcapng section")
            if struct.unpack_from(endian + "I", rest, len(rest) - 4)[0] != block_len:
                raise WirelessError("pcapng section length trailer mismatch")
            interfaces = []
            seen_section = True
            continue
        if not seen_section:
            raise WirelessError("pcapng block before section header")
        block_len = struct.unpack_from(endian + "I", head, 4)[0]
        if block_len < 12 or block_len % 4 or block_len > MAX_RECORD:
            raise WirelessError("invalid pcapng block length")
        raw = handle.read(block_len - 8)
        if len(raw) < block_len - 8:
            raise WirelessError("truncated pcapng block")
        body = raw[:-4]
        if struct.unpack_from(endian + "I", raw, len(raw) - 4)[0] != block_len:
            raise WirelessError("pcapng block length trailer mismatch")
        if block_type == 1:  # interface description
            if len(body) < 8:
                raise WirelessError("truncated pcapng interface block")
            linktype, _reserved, _snaplen = struct.unpack_from(endian + "HHI", body, 0)
            ts_per_second = 1_000_000
            ts_offset = 0
            for code, value in _pcapng_options(body, endian, 8):
                if code == 9:  # if_tsresol
                    if len(value) != 1:
                        raise WirelessError("invalid pcapng if_tsresol")
                    exponent = value[0] & 0x7F
                    ts_per_second = (
                        2**exponent if value[0] & 0x80 else 10**exponent
                    )
                elif code == 14:  # if_tsoffset
                    if len(value) != 8:
                        raise WirelessError("invalid pcapng if_tsoffset")
                    ts_offset = struct.unpack(endian + "q", value)[0]
            if ts_per_second <= 0:
                raise WirelessError("invalid pcapng timestamp resolution")
            interfaces.append((linktype, ts_per_second, ts_offset))
        elif block_type == 6:  # enhanced packet
            if len(body) < 20:
                raise WirelessError("truncated pcapng packet block")
            iface, ts_high, ts_low, cap_len, _orig = struct.unpack_from(
                endian + "IIIII", body, 0
            )
            if iface >= len(interfaces):
                raise WirelessError("pcapng packet for unknown interface")
            linktype, ts_per_second, ts_offset = interfaces[iface]
            if 20 + cap_len > len(body):
                raise WirelessError("truncated pcapng packet")
            ticks = (ts_high << 32) | ts_low
            yield ticks / ts_per_second + ts_offset, linktype, memoryview(
                body[20 : 20 + cap_len]
            )
        elif block_type == 3:  # simple packet
            if len(body) < 4:
                raise WirelessError("truncated pcapng simple packet")
            if not interfaces:
                raise WirelessError("pcapng simple packet without interface")
            orig = struct.unpack_from(endian + "I", body, 0)[0]
            linktype = interfaces[0][0]
            data = body[4 : 4 + orig] if orig <= len(body) - 4 else body[4:]
            yield 0.0, linktype, memoryview(data)
        elif block_type == 2:  # obsolete packet block
            if len(body) < 20:
                raise WirelessError("truncated pcapng packet block")
            iface, _drops, ts_high, ts_low, cap_len, _orig = struct.unpack_from(
                endian + "HHIIII", body, 0
            )
            if iface >= len(interfaces):
                raise WirelessError("pcapng packet for unknown interface")
            linktype, ts_per_second, ts_offset = interfaces[iface]
            if 20 + cap_len > len(body):
                raise WirelessError("truncated pcapng packet")
            ticks = (ts_high << 32) | ts_low
            yield ticks / ts_per_second + ts_offset, linktype, memoryview(
                body[20 : 20 + cap_len]
            )
        elif block_type == 5:  # interface statistics
            continue
        # Unknown or metadata-only blocks are skipped after validation.


def iter_capture(path: str | Path) -> Iterator[tuple[float, int, memoryview]]:
    """Yield ``(timestamp, linktype, record)`` from pcap or pcapng."""
    # open() on a FIFO blocks until a writer appears. Open non-blocking, then
    # fstat the descriptor (no stat/open race) and accept regular files only.
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise WirelessError(f"cannot read capture {path}: {exc}") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise WirelessError(f"not a regular capture file: {path}")
        handle = os.fdopen(fd, "rb")
        fd = -1  # fdopen owns the descriptor now
        with handle:
            magic = handle.read(4)
            if magic in _PCAP_MAGIC:
                yield from _iter_pcap(handle, magic)
            elif magic == _PCAPNG_MAGIC:
                handle.seek(0)
                yield from _iter_pcapng(handle)
            else:
                raise WirelessError(f"unsupported capture format: {path}")
    finally:
        if fd >= 0:
            os.close(fd)


def iter_frames(
    path: str | Path, *, stats: dict[str, int] | None = None
) -> Iterator[Frame]:
    """Yield parsed :class:`Frame` objects from a capture file.

    When *stats* is passed, ``stats["skipped"]`` counts records that could not
    be parsed and were skipped.
    """
    for timestamp, linktype, record in iter_capture(path):
        try:
            yield parse_frame(record, timestamp=timestamp, linktype=linktype)
        except WirelessError:
            # A corrupt record must not stop the rest of the capture, but the
            # caller can report that coverage was incomplete.
            if stats is not None:
                stats["skipped"] = stats.get("skipped", 0) + 1
            continue
