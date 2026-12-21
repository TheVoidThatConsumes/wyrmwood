"""Capture-format matrix: same traffic, different container/link-layer; compare detect results.

Manual harness (not collected by pytest). Usage:

    python3 tests/harness/wyrm_capture_format_matrix.py [/path/to/wyrm]

Paths are overridable: WYRM_SCENARIO_PCAP, WYRM_SCENARIO_CONFIG, WYRM_FORMAT_OUT.
"""
import collections, gzip, json, os, shutil, struct, subprocess, sys

SRC = os.environ.get("WYRM_SCENARIO_PCAP", "/home/claude/scenario/scenario.pcap")
OUT = os.environ.get("WYRM_FORMAT_OUT", "/tmp/fmt")
shutil.rmtree(OUT, ignore_errors=True); os.makedirs(OUT)
WYRM = sys.argv[1] if len(sys.argv) > 1 else (shutil.which("wyrm") or "wyrm")
CFG = os.environ.get("WYRM_SCENARIO_CONFIG", "/home/claude/scenario/cfg.json")

raw = open(SRC, "rb").read()
recs, off = [], 24
while off < len(raw):
    sec, usec, incl, orig = struct.unpack_from("<IIII", raw, off)
    recs.append((sec, usec, raw[off + 16: off + 16 + incl], orig)); off += 16 + incl


def pcap(path, recs, *, magic=b"\xd4\xc3\xb2\xa1", end="<", lt=127, ns=False, snap=65535):
    if ns:
        magic = b"\x4d\x3c\xb2\xa1"
    with open(path, "wb") as f:
        f.write(magic + struct.pack(end + "HHiIII", 2, 4, 0, 0, snap, lt))
        for sec, usec, data, orig in recs:
            f.write(struct.pack(end + "IIII", sec, usec * (1000 if ns else 1), len(data), orig) + data)


def strip_rt(data):
    return data[struct.unpack_from("<H", data, 2)[0]:]


def pcapng(path, recs):
    def block(t, body):
        pad = (-len(body)) % 4
        n = 12 + len(body) + pad
        return struct.pack("<II", t, n) + body + b"\0" * pad + struct.pack("<I", n)
    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += block(1, struct.pack("<HHI", 127, 0, 65535))
    for sec, usec, data, orig in recs:
        ts = sec * 1_000_000 + usec
        out += block(6, struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(data), orig) + data)
    open(path, "wb").write(out)


variants = {}
pcap(f"{OUT}/baseline.pcap", recs); variants["baseline radiotap pcap"] = "baseline.pcap"
pcapng(f"{OUT}/wireshark.pcapng", recs); variants["pcapng (Wireshark/Kismet style)"] = "wireshark.pcapng"
pcap(f"{OUT}/ns.pcap", recs, ns=True); variants["nanosecond pcap (magic a1b23c4d)"] = "ns.pcap"
be = [(s, u, d, o) for s, u, d, o in recs]
pcap(f"{OUT}/be.pcap", be, magic=b"\xa1\xb2\xc3\xd4", end=">"); variants["big-endian pcap"] = "be.pcap"
pcap(f"{OUT}/raw80211.pcap", [(s, u, strip_rt(d), o) for s, u, d, o in recs], lt=105); variants["linktype 105: raw 802.11, no radiotap"] = "raw80211.pcap"
pcap(f"{OUT}/snap128.pcap", [(s, u, d[:128], o) for s, u, d, o in recs], snap=128); variants["snaplen 128 (truncated frames)"] = "snap128.pcap"
pcap(f"{OUT}/ppi.pcap", recs, lt=192); variants["linktype 192: PPI (older Kismet/airodump)"] = "ppi.pcap"
pcap(f"{OUT}/sll.pcap", recs, lt=113); variants["linktype 113: Linux cooked (wrong adapter mode)"] = "sll.pcap"
with open(f"{OUT}/baseline.pcap", "rb") as i, gzip.open(f"{OUT}/cap.pcap.gz", "wb") as o:
    o.write(i.read())
variants["gzip-compressed pcap"] = "cap.pcap.gz"
open(f"{OUT}/empty.pcap", "wb").close(); variants["empty file"] = "empty.pcap"
open(f"{OUT}/hdr_only.pcap", "wb").write(raw[:24]); variants["pcap header only, zero packets"] = "hdr_only.pcap"
open(f"{OUT}/notes.txt", "w").write("hello\n"); variants["text file named .txt"] = "notes.txt"
open(f"{OUT}/half.pcap", "wb").write(raw[: len(raw) // 2 + 7]); variants["capture cut off mid-record (disk full / ctrl-c)"] = "half.pcap"
variants["file does not exist"] = "nope.pcap"

for label, name in variants.items():
    r = subprocess.run([WYRM, "--config", CFG, "detect", "--json", f"{OUT}/{name}"], capture_output=True, text=True)
    txt = r.stdout.strip()
    try:
        data = json.loads(txt) if txt.startswith("[") else [json.loads(l) for l in txt.splitlines() if l.startswith("{")]
        types = collections.Counter(a["type"] for a in data)
        summary = f"{len(data)} alerts: " + ", ".join(f"{k}x{v}" for k, v in sorted(types.items(), key=lambda kv: -kv[1])[:6])
    except Exception:
        summary = ""
    err = (r.stderr.strip().splitlines() or [""])[-1][:110]
    print(f"{label:52} rc={r.returncode}  {summary or '-'}{'  | stderr: ' + err if err else ''}")
