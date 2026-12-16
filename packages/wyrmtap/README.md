# wyrmtap

Pure-Python 802.11, radiotap, pcap and pcapng parsing with no third-party
runtime dependencies.

`wyrmtap` is the parsing layer used by Wyrmwood's wireless IDS. It is built for
long-running capture processing rather than one-off scripts: records are
streamed, information-element payloads are zero-copy `memoryview`s, and every
public entry point is total. Arbitrary input returns a value or raises
`WirelessError`; it never crashes with `struct.error`, `IndexError` or an
unbounded allocation.

```python
import wyrmtap

for frame in wyrmtap.iter_frames("capture.pcapng"):
    print(frame.addr2, frame.channel, wyrmtap.ssid(frame))
```

## What it reads

- **pcap:** little and big endian, microsecond and nanosecond timestamps.
- **pcapng:** multiple sections, per-section endianness, multiple interfaces,
  `if_tsresol`/`if_tsoffset`, Enhanced/Simple/obsolete Packet Blocks.
- **radiotap:** fixed fields through HE and L-SIG, extended presence words,
  radiotap and vendor namespaces.
- **monitor headers:** Prism and AVS.
- **802.11:** management, control and data header lengths (QoS, WDS, HT
  control), management information elements, optional FCS stripping.

## What it deliberately does not do

No protocol decryption, no TCP/IP reassembly, no detection rules. It turns
captured bytes into frames and information elements; the IDS in `wyrm-ids`
does the detection.

## Install

```bash
pip install wyrmtap
```

Requires Python 3.11 or newer. Apache-2.0.
