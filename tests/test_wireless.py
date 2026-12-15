from __future__ import annotations

import struct

import wyrmtap as wireless


def _radiotap(freq=2437, signal=-50, fcs=False):
    present = 0x28 | (0x02 if fcs else 0)
    fields = b""
    if fcs:
        fields += bytes([0x10])          # Flags, 1 byte
        fields += b"\x00"                # pad for 2-byte Channel alignment
    fields += struct.pack("<HH", freq, 0x00A0)
    fields += struct.pack("<b", signal)
    length = 8 + len(fields)
    return struct.pack("<BBHI", 0, 0, length, present) + fields


def _ies():
    rsn = (
        bytes.fromhex("0100")
        + bytes.fromhex("000fac04")
        + bytes.fromhex("0100")
        + bytes.fromhex("000fac04")
        + bytes.fromhex("0100")
        + bytes.fromhex("000fac02")
        + bytes.fromhex("8000")
    )
    return (
        bytes([0, 4]) + b"Test"
        + bytes([1, 4]) + bytes([0x82, 0x84, 0x8b, 0x96])
        + bytes([48, len(rsn)]) + rsn
        + bytes([45, 2]) + bytes([0x1b, 0x00])
        + bytes([221, 9]) + bytes.fromhex("0050f204104a0001ff")
    )


def _beacon(*, fcs=b"", fc=0x0080):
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
    return header + fixed + _ies() + fcs


def _pcap(records, linktype=127):
    out = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype)
    for ts, data in records:
        out += struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(data), len(data))
        out += data
    return out


def _block(block_type, body, endian="<"):
    length = 12 + len(body)
    return (
        struct.pack(endian + "II", block_type, length)
        + body
        + struct.pack(endian + "I", length)
    )


def _pcapng(records, linktype=127):
    shb_body = (
        struct.pack("<I", 0x1A2B3C4D)
        + struct.pack("<HH", 1, 0)
        + struct.pack("<q", -1)
    )
    idb_body = struct.pack("<HHI", linktype, 0, 65535)
    out = _block(0x0A0D0D0A, shb_body) + _block(1, idb_body)
    for ts, data in records:
        ticks = int(ts * 1_000_000)
        body = struct.pack(
            "<IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(data), len(data)
        ) + data + b"\x00" * ((4 - len(data) % 4) % 4)
        out += _block(6, body)
    return out


def test_parse_radiotap_metadata_and_ies():
    raw = _radiotap() + _beacon()
    frame = wireless.parse_frame(raw)
    assert frame.type == 0 and frame.subtype == 8
    assert frame.channel == 6
    assert frame.signal == -50
    assert frame.addr2 == "02:00:00:00:00:01"
    assert frame.addr3 == "02:00:00:00:00:01"
    assert wireless.ssid(frame) == "Test"
    assert wireless.ssid_len(frame) == 4
    assert wireless.rsn_mfpc(frame) is True
    assert wireless.has_wps(frame) is True
    assert wireless.rsn_digest(frame)
    assert wireless.fingerprint(frame, [48, 221]).startswith("v2:")


def test_raw_80211_without_radiotap():
    frame = wireless.parse_frame(_beacon(), linktype=105)
    assert frame.channel is None
    assert frame.signal is None
    assert wireless.ssid(frame) == "Test"


def test_fcs_is_stripped_when_radiotap_flags_say_present():
    raw = _radiotap(fcs=True) + _beacon(fcs=b"\xde\xad\xbe\xef")
    frame = wireless.parse_frame(raw)
    assert [value.tobytes() for value in frame.ie_values(0)] == [b"Test"]
    assert frame.has_ie(221)


def test_pcap_reader_yields_records():
    data = _pcap([(1000.5, _radiotap() + _beacon())])
    path = "/tmp/wyrm-wireless-test.pcap"
    open(path, "wb").write(data)
    records = list(wireless.iter_capture(path))
    assert len(records) == 1
    assert records[0][1] == 127
    assert abs(records[0][0] - 1000.5) < 0.001
    frames = list(wireless.iter_frames(path))
    assert wireless.ssid(frames[0]) == "Test"


def test_pcapng_reader_yields_records():
    data = _pcapng([(2000.25, _radiotap() + _beacon())])
    path = "/tmp/wyrm-wireless-test.pcapng"
    open(path, "wb").write(data)
    records = list(wireless.iter_capture(path))
    assert len(records) == 1
    assert abs(records[0][0] - 2000.25) < 0.01
    assert records[0][1] == 127


def test_truncated_and_malformed_inputs_do_not_crash():
    for raw in (
        b"",
        b"\x00\x00",
        _radiotap()[:6],
        _radiotap() + _beacon()[:5],
        _radiotap() + _beacon()[:22],
        _radiotap() + _beacon() + b"\x00\x01\xff",
    ):
        try:
            wireless.parse_frame(raw)
        except wireless.WirelessError:
            pass


def test_truncated_ie_is_ignored_not_read_past_buffer():
    bad = _beacon()[:-12] + bytes([0, 200]) + b"short"
    frame = wireless.parse_frame(_radiotap() + bad)
    assert wireless.ssid(frame) == "Test"
    assert 200 not in [ie_id for ie_id, _ in frame.ies]


def test_scapy_parity_for_header_fields():
    from scapy.all import Dot11, Dot11Beacon, Dot11Elt, RadioTap

    pkt = (
        RadioTap(
            present="Channel+dBm_AntSignal",
            ChannelFrequency=5180,
            dBm_AntSignal=-61,
        )
        / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff",
                addr2="02:00:00:00:00:aa", addr3="02:00:00:00:00:bb")
        / Dot11Beacon()
        / Dot11Elt(ID=0, info=b"Parity")
    )
    frame = wireless.parse_frame(bytes(pkt))
    assert frame.type == 0 and frame.subtype == 8
    assert frame.addr1 == "ff:ff:ff:ff:ff:ff"
    assert frame.addr2 == "02:00:00:00:00:aa"
    assert frame.addr3 == "02:00:00:00:00:bb"
    assert frame.channel == 36
    assert frame.signal == -61
    assert wireless.ssid(frame) == "Parity"


def test_mutated_frames_only_raise_wireless_error():
    import random

    rng = random.Random(20261215)
    seeds = [_radiotap() + _beacon(), _beacon(), _radiotap(fcs=True) + _beacon(fcs=b"\x00\x00\x00\x00")]
    for _ in range(3000):
        data = bytearray(rng.choice(seeds))
        op = rng.randrange(4)
        if op == 0:
            data = data[: rng.randrange(len(data) + 1)]
        elif op == 1:
            for _ in range(rng.randint(1, 4)):
                if data:
                    data[rng.randrange(len(data))] = rng.randrange(256)
        elif op == 2:
            data += rng.randbytes(rng.randrange(8))
        else:
            pos = rng.randrange(len(data) + 1)
            data[pos:pos] = rng.randbytes(rng.randrange(1, 6))
        try:
            wireless.parse_frame(bytes(data))
        except wireless.WirelessError:
            pass


def test_corpus_parity_with_scapy():
    import hashlib
    import itertools
    from pathlib import Path

    from scapy.all import Dot11, Dot11Elt, PcapReader, RadioTap

    def scapy_ies(pkt):
        elt = pkt.getlayer(Dot11Elt)
        while elt is not None:
            yield elt
            payload = getattr(elt, "payload", None)
            nxt = payload.getlayer(Dot11Elt) if payload is not None else None
            if nxt is elt:
                break
            elt = nxt

    def scapy_fields(pkt):
        d11 = pkt.getlayer(Dot11)
        if d11 is None:
            return None
        rt = pkt.getlayer(RadioTap)
        freq = getattr(rt, "ChannelFrequency", None) if rt is not None else None
        signal = getattr(rt, "dBm_AntSignal", None) if rt is not None else None
        ssids, mfpc, digest = [], None, None
        ies = list(scapy_ies(pkt))
        for elt in ies:
            ie_id = getattr(elt, "ID", None)
            info = getattr(elt, "info", b"")
            if ie_id == 0:
                ssids.append(info.decode("utf-8", "replace"))
            elif ie_id == 48:
                digest = hashlib.sha256(info).hexdigest()
        return (
            int(d11.type),
            int(d11.subtype),
            bool(d11.FCfield.protected),
            getattr(d11, "addr1", None),
            getattr(d11, "addr2", None),
            getattr(d11, "addr3", None),
            wireless.freq_to_channel(freq),
            signal,
            ssids,
            mfpc,
            digest,
            len(ies),
        )

    root = Path(__file__).resolve().parents[1]
    files = sorted(root.rglob("tests/**/*.pcap"))
    assert files, "corpus pcaps missing"
    frames = 0
    for path in files:
        with PcapReader(str(path)) as reader:
            for scapy_pkt, frame in itertools.zip_longest(reader, wireless.iter_frames(path)):
                if scapy_pkt is None or frame is None:
                    raise AssertionError(f"frame count mismatch in {path}")
                expected = scapy_fields(scapy_pkt)
                if expected is None:
                    continue
                frames += 1
                assert (
                    expected[0],
                    expected[1],
                    expected[2],
                    expected[3],
                    expected[4],
                    expected[5],
                    expected[6],
                    expected[7],
                ) == (
                    frame.type,
                    frame.subtype,
                    frame.protected,
                    frame.addr1,
                    frame.addr2,
                    frame.addr3,
                    frame.channel,
                    frame.signal,
                ), path
                assert expected[8] == wireless.ssids(frame), path
                assert expected[10] == wireless.rsn_digest(frame), path
                assert expected[11] == len(frame.ies), path
    assert frames > 1000


def test_parse_rsn_structured_and_malformed():
    good = bytes.fromhex("0100000fac040100000fac040100000fac028000")
    decoded = wireless.parse_rsn(good)
    assert decoded["version"] == 1
    assert decoded["mfpc"] is True
    assert decoded["pairwise_ciphers"] == [0x04AC0F00]
    for bad in (b"", b"\x01\x00", b"\x01\x00\x00\x0f\xac\x04\x02\x00"):
        try:
            wireless.parse_rsn(bad)
        except wireless.WirelessError:
            pass
        else:
            raise AssertionError(f"accepted malformed RSN {bad!r}")


def test_weird_reasons_are_structured():
    addr = bytes.fromhex("020000000001")
    header = (
        struct.pack("<H", 0x0080) + b"\x00\x00" + b"\xff" * 6 + addr + addr + b"\x00\x00"
    )
    fixed = struct.pack("<QHH", 0, 100, 0x0431)
    ies = (
        bytes([0, 40]) + b"A" * 40
        + bytes([48, 3]) + b"\x01\x00\x00"
        + bytes([221, 8]) + bytes.fromhex("0050f20400010063")
        + bytes([221, 10]) + b"short"
    )
    frame = wireless.parse_frame(_radiotap() + header + fixed + ies)
    reasons = wireless.weird_reasons(frame)
    assert "ssid-too-long" in reasons
    assert any(reason.startswith("rsn-malformed") for reason in reasons)
    assert any(reason.startswith("wps-malformed") for reason in reasons)
    assert "ie-truncated" in reasons


def test_public_api_surface_is_declared():
    for name in wireless.__all__:
        assert hasattr(wireless, name), name
    assert wireless.WIRELESS_API_VERSION == 1
    assert "parse_frame" in wireless.__all__
    assert "iter_capture" in wireless.__all__
