# wyrmtap

Dependency-free 802.11, radiotap, pcap and pcapng parsing for Python.

`wyrmtap` is the parser layer used by Wyrmwood's wireless IDS. It has no
third-party runtime dependencies and is designed for long-running capture
processing: records are streamed, information-element payloads are zero-copy
memoryviews, and every entry point is total (arbitrary input yields a value or
`WirelessError`, never a crash).

```python
import wyrmtap

for frame in wyrmtap.iter_frames("capture.pcapng"):
    print(frame.addr2, frame.channel, wyrmtap.ssid(frame))
```

Supported input:

- pcap: little/big endian, microsecond and nanosecond timestamps
- pcapng: multiple sections, per-section endianness, multiple interfaces,
  `if_tsresol`/`if_tsoffset`, Enhanced/Simple/obsolete Packet Blocks
- radiotap: fixed fields through HE and L-SIG, extended presence words,
  radiotap/vendor namespaces
- Prism and AVS monitor headers
- 802.11 management, control and data header lengths (QoS, WDS, HT control),
  management information elements, optional FCS stripping

See `docs/WIRELESS-API.md` in the Wyrmwood repository for the stability policy
and known limits.
