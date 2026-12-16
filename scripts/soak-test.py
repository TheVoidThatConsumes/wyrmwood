#!/usr/bin/env python3
"""Bounded continuous-use soak for the canary listener and delivery outbox.

Runs real local HTTP/DNS callbacks and outbox delivery against a stub sink,
injects a sink outage, and samples RSS, file descriptors and threads. Exits
non-zero if resources grow without bound or the outbox does not drain.

Usage: scripts/soak-test.py [--seconds 120]
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for project in sorted((ROOT / "packages").iterdir()):
    source = project / "src"
    if source.is_dir():
        sys.path.insert(0, str(source))

from wyrm.config import Config  # noqa: E402
from wyrm.contracts import health_event  # noqa: E402
from wyrm_ids.outbox import Outbox  # noqa: E402
from wyrm_canary.canary import (  # noqa: E402
    HitLimiter,
    TokenStore,
    handle_dns_query,
    make_http_server,
)

_rss_floor = 0


class _Sink(BaseHTTPRequestHandler):
    code = 200

    def do_POST(self) -> None:  # noqa: N802
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.send_response(_Sink.code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"accepted": 1}' if _Sink.code == 200 else b"{}")

    def log_message(self, *args) -> None:
        pass


def _dns_query(name: str) -> bytes:
    question = b"".join(
        bytes([len(label)]) + label.encode() for label in name.split(".")
    ) + b"\x00"
    return (
        struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
        + question
        + struct.pack(">HH", 1, 1)
    )


def _rss_kb() -> int:
    for line in Path("/proc/self/status").read_text().splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1])
    return 0


def _fds() -> int:
    return len(os.listdir("/proc/self/fd"))


def _threads() -> int:
    return threading.active_count()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seconds", type=int, default=120)
    args = parser.parse_args()

    state = Path(tempfile.mkdtemp(prefix="wyrm-soak."))
    cfg = Config(state_dir=str(state / "state"), spool_dir=str(state / "spool"))
    cfg.canary.enabled = True
    cfg.canary.rate_limit_per_minute = 100000

    store = TokenStore(cfg)
    http_token = store.create("url")
    dns_token = store.create("dns")
    http = make_http_server(cfg, store, port=0)
    http_thread = threading.Thread(target=http.serve_forever, daemon=True)
    http_thread.start()
    http_port = http.server_address[1]

    dns_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dns_sock.bind(("127.0.0.1", 0))
    dns_sock.settimeout(0.2)
    dns_port = dns_sock.getsockname()[1]

    sink = HTTPServer(("127.0.0.1", 0), _Sink)
    sink_thread = threading.Thread(target=sink.serve_forever, daemon=True)
    sink_thread.start()
    cfg.outputs.oculi_url = f"http://127.0.0.1:{sink.server_address[1]}"
    cfg.outputs.oculi_token = "t" * 32
    outbox = Outbox.from_config(cfg)
    limiter = HitLimiter(cfg.canary.rate_limit_per_minute)

    errors: list[str] = []
    samples: list[dict] = []
    start = time.time()
    baseline = None
    next_fault = start + 20
    fault_until = 0.0
    sent = 0
    try:
        while time.time() - start < args.seconds:
            now = time.time()
            if now >= next_fault and now >= fault_until:
                _Sink.code = 503
                fault_until = now + 5
                next_fault = now + 40
            elif fault_until and now >= fault_until:
                _Sink.code = 200
                fault_until = 0.0

            for _ in range(5):
                try:
                    urllib.request.urlopen(
                        f"http://127.0.0.1:{http_port}/c/{http_token.id}", timeout=2
                    )
                except urllib.error.HTTPError as exc:
                    if exc.code != 404:
                        errors.append(f"http {exc.code}")
                data = _dns_query(f"{dns_token.id}.{cfg.canary.zone}")
                dns_sock.sendto(data, ("127.0.0.1", dns_port))
                try:
                    response, _ = dns_sock.recvfrom(2048)
                    handle_dns_query(cfg, store, data, ("127.0.0.1", dns_port), limiter=limiter)
                except socket.timeout:
                    pass
                event = health_event(
                    host="soak", timestamp="2026-12-16T00:00:00Z",
                    interval_start=f"2026-12-16T00:00:{sent % 60:02d}Z",
                    status="ok", health={"soak": sent},
                )
                event["id"] = f"wyrm-health:soak-{sent}"
                sent += 1
                outbox.enqueue_events([event], cfg)
                outbox.run_once(cfg, force=True)

            rss = _rss_kb()
            if baseline is None and time.time() - start > 20:
                baseline = {"rss": rss, "fds": _fds(), "threads": _threads()}
            samples.append({"t": round(time.time() - start, 1), "rss": rss,
                            "fds": _fds(), "threads": _threads()})
            time.sleep(1)
        _Sink.code = 200
        deadline = time.time() + 15
        while time.time() < deadline:
            stats = outbox.stats()
            if stats["pending"] == 0 and stats["inflight"] == 0:
                break
            if not outbox.run_once(cfg, force=True):
                time.sleep(0.1)
        stats = outbox.stats()
        final = samples[-1]
        growth = final["rss"] - (baseline or final)["rss"]
        result = {
            "seconds": round(time.time() - start, 1),
            "events_sent": sent,
            "outbox_pending": stats["pending"],
            "outbox_inflight": stats["inflight"],
            "outbox_accepted": stats["accepted"],
            "outbox_dead": stats["dead"],
            "outbox_blocked": stats["blocked"],
            "rss_growth_kb": growth,
            "fd_growth": final["fds"] - (baseline or final)["fds"],
            "thread_growth": final["threads"] - (baseline or final)["threads"],
            "errors": errors[:5],
        }
        ok = (
            stats["pending"] == 0
            and stats["inflight"] == 0
            and stats["dead"] == 0
            and stats["blocked"] == 0
            and not errors
            and growth < 20 * 1024
            and result["fd_growth"] <= 5
            and result["thread_growth"] <= 5
        )
        print(json.dumps({**result, "ok": ok}, indent=2, sort_keys=True))
        return 0 if ok else 1
    finally:
        outbox.close()
        sink.shutdown()
        http.shutdown()
        http.server_close()
        dns_sock.close()


if __name__ == "__main__":
    raise SystemExit(main())
