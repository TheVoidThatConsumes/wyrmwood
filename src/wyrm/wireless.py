"""Stdlib-only 802.11 / radiotap / pcap parsing.

This module is the license-clean replacement for Scapy's parsing surface. It
handles only what a management-frame IDS needs: pcap and pcapng streams,
radiotap channel/signal metadata, 802.11 management headers and information
elements. Malformed input is rejected, never allowed to crash the caller.

Frames are parsed into :class:`Frame`; IE payloads stay as memoryviews over the
captured record so no per-element copies are made.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator

MAX_RECORD = 64 * 1024 * 1024
MAX_IE_COUNT = 512

LINKTYPE_IEEE802_11 = 105
LINKTYPE_IEEE802_11_RADIOTAP = 127

# radiotap field number -> (size, alignment)
_RT_FIELDS = {
    0: (8, 8), 1: (1, 1), 2: (1, 1), 3: (4, 2), 4: (2, 2), 5: (1, 1),
    6: (1, 1), 7: (2, 2), 8: (2, 2), 9: (2, 2), 10: (2, 2), 11: (1, 1),
    12: (1, 1), 13: (1, 1), 14: (2, 2), 15: (2, 2), 16: (1, 1), 17: (1, 1),
    18: (8, 4), 19: (3, 1), 20: (8, 4), 21: (12, 2), 22: (12, 8),
}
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
}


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

    def ie_values(self, ie_id: int) -> list[memoryview]:
        return [value for item_id, value in self.ies if item_id == ie_id]

    def has_ie(self, ie_id: int) -> bool:
        return any(item_id == ie_id for item_id, _ in self.ies)


def _mac(value: memoryview) -> str:
    return ":".join(f"{byte:02x}" for byte in value)


def freq_to_channel(freq: int | None) -> int | None:
    if not freq:
        return None
    if 2412 <= freq <= 2484:
        return 14 if freq == 2484 else (freq - 2412) // 5 + 1
    if 5000 <= freq <= 5895:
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
    while words[-1] & 0x80000000:
        if offset + 4 > length:
            raise WirelessError("truncated radiotap presence mask")
        words.append(struct.unpack_from("<I", buf, offset)[0])
        offset += 4
    data = offset
    channel = signal = noise = None
    flags = 0
    for bit in range(len(words) * 32):
        if bit % 32 == 31 or not (words[bit // 32] >> (bit % 32)) & 1:
            continue
        if bit not in _RT_FIELDS:
            # Unknown field: its size is unknown, so stop trusting later
            # fields. it_len still gives the 802.11 frame offset.
            break
        size, align = _RT_FIELDS[bit]
        data = (data + align - 1) // align * align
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


def parse_frame(
    buf: bytes | memoryview,
    *,
    timestamp: float = 0.0,
    linktype: int | None = None,
) -> Frame:
    """Parse one captured record (radiotap or raw 802.11)."""
    view = memoryview(buf)
    channel = signal = noise = None
    fcs = False
    if linktype == LINKTYPE_IEEE802_11_RADIOTAP or (
        linktype is None
        and len(view) >= 8
        and view[0] == 0
        and view[1] == 0
        and 4 <= struct.unpack_from("<H", view, 2)[0] <= len(view)
    ):
        rt_len, channel, signal, noise, fcs = _radiotap(view)
        view = view[rt_len:]
    if len(view) < 10:
        raise WirelessError("truncated 802.11 header")
    fc = struct.unpack_from("<H", view, 0)[0]
    if fc & 0x3:
        raise WirelessError("unsupported 802.11 version")
    frame_type = (fc >> 2) & 0x3
    subtype = (fc >> 4) & 0xF
    protected = bool((fc >> 14) & 1)
    addr1 = _mac(view[4:10])
    addr2 = _mac(view[10:16])
    addr3 = _mac(view[16:22]) if len(view) >= 22 else None
    if frame_type != 0:
        return Frame(
            timestamp, frame_type, subtype, protected, addr1, addr2, addr3,
            channel, signal, noise, (),
        )
    header = 24
    if len(view) < header:
        raise WirelessError("truncated management header")
    end = len(view) - 4 if fcs and len(view) >= 4 else len(view)
    offset = header + _MGMT_FIXED.get(subtype, 0)
    ies: list[tuple[int, memoryview]] = []
    truncated = False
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
        channel, signal, noise, tuple(ies), truncated,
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
        return parse_rsn(values[0])["mfpc"]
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


def parse_rsn(value: memoryview | bytes) -> dict:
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


def parse_wps(value: memoryview | bytes) -> dict | None:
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


def _iter_pcap(handle, magic: bytes) -> Iterator[tuple[float, int, memoryview]]:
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


def _iter_pcapng(handle) -> Iterator[tuple[float, int, memoryview]]:
    endian = "<"
    interfaces: list[tuple[int, int]] = []  # (linktype, ts units per second)
    while True:
        head = handle.read(8)
        if not head:
            return
        if len(head) < 8:
            raise WirelessError("truncated pcapng block")
        block_type = struct.unpack_from(endian + "I", head, 0)[0]
        block_len = struct.unpack_from(endian + "I", head, 4)[0]
        if block_type == 0x0A0D0D0A:
            # Section header: its byte-order magic decides endianness.
            if block_len < 12 or block_len > MAX_RECORD:
                raise WirelessError("invalid pcapng section header")
            body = handle.read(block_len - 12)
            magic = body[:4]
            if magic == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif magic == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise WirelessError("invalid pcapng byte-order magic")
            trailer = handle.read(4)
            if len(trailer) < 4:
                raise WirelessError("truncated pcapng section")
            interfaces = []
            continue
        if block_len < 12 or block_len % 4 or block_len > MAX_RECORD:
            raise WirelessError("invalid pcapng block length")
        body = handle.read(block_len - 12)
        if len(body) < block_len - 12:
            raise WirelessError("truncated pcapng block")
        handle.read(4)
        if block_type == 1 and len(body) >= 8:  # interface description
            linktype, _reserved, snaplen = struct.unpack_from(endian + "HHI", body, 0)
            ts_per_second = 1_000_000
            options = body[8:]
            pos = 0
            while pos + 4 <= len(options):
                code, length = struct.unpack_from(endian + "HH", options, pos)
                pos += 4
                value = options[pos : pos + length]
                pos += (length + 3) & ~3
                if code == 0:
                    break
                if code == 9 and length == 1 and value:
                    exponent = value[0] & 0x7F
                    ts_per_second = (
                        2 ** exponent if value[0] & 0x80 else 10 ** exponent
                    )
            interfaces.append((linktype, ts_per_second))
        elif block_type == 6 and len(body) >= 20:  # enhanced packet
            iface, ts_high, ts_low, cap_len, _orig = struct.unpack_from(
                endian + "IIIII", body, 0
            )
            if iface >= len(interfaces):
                raise WirelessError("pcapng packet for unknown interface")
            linktype, ts_per_second = interfaces[iface]
            data = body[20 : 20 + cap_len]
            if len(data) < cap_len:
                raise WirelessError("truncated pcapng packet")
            ticks = (ts_high << 32) | ts_low
            yield ticks / ts_per_second, linktype, memoryview(data)
        elif block_type == 3 and len(body) >= 4:  # simple packet
            if not interfaces:
                raise WirelessError("pcapng simple packet without interface")
            orig = struct.unpack_from(endian + "I", body, 0)[0]
            linktype, _ = interfaces[0]
            data = body[4 : 4 + orig]
            yield 0.0, linktype, memoryview(data)


def iter_capture(path: str | Path) -> Iterator[tuple[float, int, memoryview]]:
    """Yield ``(timestamp, linktype, record)`` from pcap or pcapng."""
    with open(path, "rb") as handle:
        magic = handle.read(4)
        if magic in _PCAP_MAGIC:
            yield from _iter_pcap(handle, magic)
        elif magic == b"\x0a\x0d\x0d\x0a":
            handle.seek(0)
            yield from _iter_pcapng(handle)
        else:
            raise WirelessError(f"unsupported capture format: {path}")


def iter_frames(path: str | Path) -> Iterator[Frame]:
    """Yield parsed :class:`Frame` objects from a capture file."""
    for timestamp, linktype, record in iter_capture(path):
        try:
            yield parse_frame(record, timestamp=timestamp, linktype=linktype)
        except WirelessError:
            # A corrupt record must not stop the rest of the capture.
            continue
