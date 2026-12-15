#!/usr/bin/env python3
"""Bounded full-monitor smoke test for self-hosted hardware runners.

Hosted CI runners have no Wi-Fi monitor adapter.  Run this on a labelled
self-hosted runner with a supported adapter and Npcap/BPF permissions.

Exit codes: 0 pass, 1 fail, 2 no monitor backend/interface (skip).
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path


def _run(cmd: list[str], timeout: int = 30) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd, capture_output=True, text=True, timeout=timeout, check=False
    )


def _capabilities() -> dict:
    proc = _run([sys.executable, "-m", "wyrm_ids.cli", "capabilities", "--json"])
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "capabilities failed")
    return json.loads(proc.stdout)


def _capture(interface: str, pcap: Path) -> str:
    if os.name == "nt":
        tshark = shutil.which("tshark")
        if not tshark:
            raise RuntimeError("tshark is not on PATH; install Wireshark/Npcap")
        cmd = [tshark, "-I", "-i", interface, "-a", "duration:10", "-w", str(pcap)]
        proc = _run(cmd, timeout=30)
        return proc.stderr.strip()

    tcpdump = shutil.which("tcpdump")
    if not tcpdump:
        raise RuntimeError("tcpdump is not on PATH")
    cmd = [tcpdump, "-i", interface, "-w", str(pcap)]
    if sys.platform == "darwin":
        cmd = [tcpdump, "-I", "-y", "IEEE802_11", "-i", interface, "-w", str(pcap)]
    proc = subprocess.Popen(
        cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True
    )
    time.sleep(10)
    if proc.poll() is None:
        proc.send_signal(signal.SIGINT)
    try:
        _, err = proc.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        _, err = proc.communicate()
    return (err or "").strip()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--interface", default="")
    args = parser.parse_args()

    try:
        cap = _capabilities()
    except Exception as exc:
        print(f"FAIL capabilities: {exc}")
        return 1

    interface = args.interface or cap.get("adapter") or ""
    print(json.dumps({"capability": cap}, indent=2, sort_keys=True))
    if not interface:
        print("SKIP: no interface; pass --interface or configure an adapter")
        return 2
    if not cap.get("monitor_mode") and cap.get("capture_backend") not in {"npcap", "bpf"}:
        print("SKIP: no monitor/Npcap/BPF backend reported")
        return 2

    pcap = Path("monitor-smoke.pcap")
    pcap.unlink(missing_ok=True)
    try:
        stderr = _capture(interface, pcap)
    except Exception as exc:
        print(f"FAIL capture: {exc}")
        return 1
    if not pcap.exists() or pcap.stat().st_size <= 24:
        print(f"FAIL capture: no pcap bytes; {stderr[-500:]}")
        return 1

    try:
        from scapy.all import rdpcap

        frames = len(rdpcap(str(pcap)))
    except Exception as exc:
        print(f"FAIL pcap parse: {exc}")
        return 1
    if frames <= 0:
        print(f"FAIL capture: zero frames; {stderr[-500:]}")
        return 1

    fixture = Path("tests/fixtures/deauth-flood.pcap")
    test_ok = None
    if fixture.exists():
        test = _run(
            [sys.executable, "-m", "wyrm_ids.cli", "test", "--pcap", str(fixture)],
            timeout=60,
        )
        test_ok = test.returncode == 0 and "PASS" in (test.stdout + test.stderr)

    result = {
        "os": sys.platform,
        "interface": interface,
        "frames": frames,
        "pcap": str(pcap),
        "fixture_test": test_ok,
        "result": "PASS" if test_ok is not False else "FAIL",
    }
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if test_ok is not False else 1


if __name__ == "__main__":
    raise SystemExit(main())
