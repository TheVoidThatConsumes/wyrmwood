from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from urllib.request import urlopen

from wyrm_ids.cli import cmd_replay
from wyrm.config import Config
from wyrm_ids.detector import Alert
from wyrm_ids.outbox import Outbox


class FakeOcelli:
    """Tiny contract double: /ingest dedupes id, /api/search returns hits."""

    def __init__(self):
        self.events: dict[str, dict] = {}
        self.mode = "ok"
        self.fail_next = 0
        self.requests: list[dict] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length))
                outer.requests.append({"path": self.path, "payload": payload})
                if outer.fail_next:
                    outer.fail_next -= 1
                    self._json(500, {"error": "transient"})
                    return
                if outer.mode == "401":
                    self._json(401, {"error": "unauthorized"})
                    return
                if outer.mode == "500":
                    self._json(500, {"error": "server"})
                    return
                if outer.mode == "reject":
                    self._json(200, {"accepted": 0, "duplicates": 0, "rejected": [{"error": "bad"}]})
                    return
                items = payload if isinstance(payload, list) else [payload]
                accepted = duplicates = 0
                for event in items:
                    event_id = event.get("id")
                    if event_id in outer.events:
                        duplicates += 1
                    else:
                        outer.events[event_id] = event
                        accepted += 1
                self._json(200, {"accepted": accepted, "duplicates": duplicates, "rejected": []})

            def do_GET(self):  # noqa: N802
                if self.path.startswith("/api/search"):
                    self._json(200, {"total": len(outer.events), "hits": list(outer.events.values())})
                    return
                self._json(404, {"error": "not found"})

            def _json(self, code: int, obj: dict) -> None:
                body = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_port}"

    def search(self) -> list[dict]:
        with urlopen(self.url + "/api/search", timeout=5) as resp:
            return json.loads(resp.read())["hits"]

    def stop(self) -> None:
        self.server.shutdown()
        self.thread.join(timeout=2)


def web_row(event: dict) -> dict:
    alert = (event.get("data") or {}).get("alert") or {}
    return {
        "source": event.get("source"),
        "host": event.get("host"),
        "signature": alert.get("signature"),
        "severity": alert.get("severity_label"),
    }


def make_alert(count: int) -> Alert:
    return Alert(
        timestamp="2026-12-02T14:00:00Z",
        type="DEAUTH_FLOOD",
        severity="high",
        src_mac="aa:aa:aa:aa:aa:aa",
        dst_mac="ff:ff:ff:ff:ff:ff",
        bssid="bb:bb:bb:bb:bb:bb",
        ssid=None,
        channel=6,
        count=count,
        window_seconds=10,
        first_seen="2026-12-02T13:59:50Z",
        last_seen="2026-12-02T14:00:00Z",
        protected=False,
    )


def drain(outbox: Outbox, cfg: Config) -> list[dict]:
    results = []
    while True:
        result = outbox.run_once(cfg, force=True)
        if result is None:
            return results
        results.append(result)


def test_replay_ingest_search_web_row_and_dedupe(tmp_path):
    fake = FakeOcelli()
    cfg = Config(
        state_dir=str(tmp_path / "state"),
        alert_file=str(tmp_path / "alerts.jsonl"),
    )
    cfg.outputs.ocelli_url = fake.url
    cfg.outputs.ocelli_host = "sensor-1"
    cfg.outputs.ocelli_source = "wyrm-ids"
    config_path = tmp_path / "config.json"
    cfg.save(config_path)
    fixture = Path(__file__).parent / "fixtures" / "deauth-flood.pcap"

    try:
        rc = cmd_replay(
            SimpleNamespace(
                pcap=str(fixture),
                config=str(config_path),
                no_local=False,
                json=False,
            )
        )
        assert rc == 0
        outbox = Outbox.from_config(cfg)
        try:
            results = drain(outbox, cfg)
            assert results
            assert outbox.stats()["accepted"] >= 1
        finally:
            outbox.close()

        hits = fake.search()
        assert len(hits) == 1
        row = web_row(hits[0])
        assert row == {
            "source": "wyrm-ids",
            "host": "sensor-1",
            "signature": "WYRM DEAUTH_FLOOD",
            "severity": "HIGH",
        }

        # Replaying the same stable id must be a duplicate, not a second row.
        rc = cmd_replay(
            SimpleNamespace(
                pcap=str(fixture),
                config=str(config_path),
                no_local=False,
                json=False,
            )
        )
        assert rc == 0
        outbox = Outbox.from_config(cfg)
        try:
            results = drain(outbox, cfg)
            assert any(r["status"] == "duplicate" for r in results)
            assert outbox.stats()["duplicate"] >= 1
        finally:
            outbox.close()
        assert len(fake.search()) == 1
    finally:
        fake.stop()


def test_transient_failure_retries_then_accepts(tmp_path):
    fake = FakeOcelli()
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.outputs.ocelli_url = fake.url
    try:
        outbox = Outbox.from_config(cfg)
        try:
            outbox.enqueue([make_alert(13)], cfg)
            fake.mode = "500"
            result = outbox.run_once(cfg, force=True)
            assert result["status"] == "retry"
            assert outbox.stats()["pending"] == 1

            fake.mode = "ok"
            result = outbox.run_once(cfg, force=True)
            assert result["status"] == "accepted"
            assert outbox.stats()["accepted"] == 1
        finally:
            outbox.close()
    finally:
        fake.stop()


def test_permanent_reject_goes_dead_and_auth_goes_blocked(tmp_path):
    fake = FakeOcelli()
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.outputs.ocelli_url = fake.url
    try:
        outbox = Outbox.from_config(cfg)
        try:
            outbox.enqueue([make_alert(14)], cfg)
            fake.mode = "reject"
            result = outbox.run_once(cfg, force=True)
            assert result["status"] == "dead"
            assert outbox.stats()["dead"] == 1

            outbox.enqueue([make_alert(15)], cfg)
            fake.mode = "401"
            result = outbox.run_once(cfg, force=True)
            # Auth outages are retryable, not dead events.
            assert result["status"] == "retry"
            assert result["http_status"] == 401
            assert outbox.stats()["blocked"] == 0
            assert outbox.stats()["pending"] == 1
        finally:
            outbox.close()
    finally:
        fake.stop()


def test_run_once_without_ocelli_url_does_not_crash(tmp_path):
    from wyrm.config import Config
    from wyrm_ids.outbox import Outbox

    cfg = Config(
        state_dir=str(tmp_path / "state"),
        spool_dir=str(tmp_path / "spool"),
        alert_file=str(tmp_path / "alerts.jsonl"),
    )
    cfg.outputs.ocelli_url = None
    outbox = Outbox.from_config(cfg)
    try:
        assert outbox.run_once(cfg, force=True) is None
    finally:
        outbox.close()


def test_run_once_survives_storage_full(tmp_path, monkeypatch):
    import sqlite3

    from wyrm.config import Config
    from wyrm_ids.outbox import Outbox

    cfg = Config(
        state_dir=str(tmp_path / "state"),
        spool_dir=str(tmp_path / "spool"),
        alert_file=str(tmp_path / "alerts.jsonl"),
    )
    cfg.outputs.ocelli_url = "http://127.0.0.1:9"
    outbox = Outbox.from_config(cfg)
    try:
        def full(force=False):
            raise sqlite3.OperationalError("database or disk is full")

        monkeypatch.setattr(outbox, "claim_due", full)
        result = outbox.run_once(cfg, force=True)
        assert result["status"] == "retry"
        assert "disk is full" in result["error"]
    finally:
        outbox.close()


def test_enqueue_rejects_events_without_identity_or_version(tmp_path):
    import pytest

    from wyrm.config import Config
    from wyrm_ids.outbox import Outbox

    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.outputs.ocelli_url = "http://127.0.0.1:9"
    outbox = Outbox.from_config(cfg)
    try:
        for bad in (
            {"schema_version": 1, "source": "wyrm-ids"},
            {"id": "x", "source": "wyrm-ids"},
            {"id": "x", "schema_version": 1},
        ):
            with pytest.raises(ValueError):
                outbox.enqueue_events([bad], cfg)
        assert outbox.stats()["pending"] == 0
    finally:
        outbox.close()
