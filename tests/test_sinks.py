from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from wyrm.config import Config
from wyrm_ids.detector import Alert
from wyrm_ids.outbox import Outbox
from wyrm_ids.sinks import _post_json, emit, eve_event, ocelli_event


def make_alert() -> Alert:
    return Alert(
        timestamp="2026-12-02T14:00:00Z",
        type="DEAUTH_FLOOD",
        severity="high",
        src_mac="aa:aa:aa:aa:aa:aa",
        dst_mac="ff:ff:ff:ff:ff:ff",
        bssid="bb:bb:bb:bb:bb:bb",
        ssid=None,
        channel=6,
        count=12,
        window_seconds=10,
        first_seen="2026-12-02T13:59:50Z",
        last_seen="2026-12-02T14:00:00Z",
        protected=False,
    )


def test_eve_event_shape():
    ev = eve_event(make_alert())
    assert ev["event_type"] == "alert"
    assert ev["alert"]["signature"] == "WYRM DEAUTH_FLOOD"
    assert ev["alert"]["severity"] == 1
    assert ev["wifi"]["bssid"] == "bb:bb:bb:bb:bb:bb"


def test_ocelli_event_shape():
    ev = ocelli_event(make_alert(), host="sensor-1")
    assert ev["event_type"] == "alert"
    assert ev["source"] == "wyrm-ids"
    assert ev["host"] == "sensor-1"
    assert ev["data"]["alert"]["signature"] == "WYRM DEAUTH_FLOOD"
    assert ev["data"]["alert"]["severity_label"] == "HIGH"
    assert ev["data"]["alert"]["metadata"]["signature_severity"] == ["High"]
    assert ev["data"]["wyrm"]["count"] == 12


def test_emit_writes_eve_file(tmp_path):
    path = tmp_path / "eve.json"
    cfg = Config()
    cfg.outputs.eve_file = str(path)
    result = emit([make_alert()], cfg)
    assert result["eve"] == 1
    row = json.loads(path.read_text().splitlines()[0])
    assert row["event_type"] == "alert"
    assert row["alert"]["signature"] == "WYRM DEAUTH_FLOOD"


def test_emit_ignores_unconfigured_sinks(tmp_path):
    cfg = Config()
    cfg.outputs.eve_file = None
    assert emit([make_alert()], cfg) == {}


def test_post_json_rejects_file_scheme():
    with pytest.raises(ValueError, match="non-HTTP"):
        _post_json("file:///etc/passwd", {"x": 1})


def test_outbox_posts_envelope(tmp_path):
    received = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            received["path"] = self.path
            received["auth"] = self.headers.get("Authorization")
            received["payload"] = json.loads(self.rfile.read(length))
            body = json.dumps({"accepted": 1, "rejected": [], "duplicates": 0}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        cfg = Config(state_dir=str(tmp_path / "state"))
        cfg.outputs.ocelli_url = f"http://127.0.0.1:{server.server_port}"
        cfg.outputs.ocelli_token = "test-token"
        cfg.outputs.ocelli_host = "sensor-1"
        outbox = Outbox.from_config(cfg)
        try:
            assert outbox.enqueue([make_alert()], cfg) == 1
            result = outbox.run_once(cfg)
        finally:
            outbox.close()
    finally:
        server.shutdown()
        thread.join(timeout=2)

    assert result["status"] == "accepted"
    assert received["path"] == "/ingest"
    assert received["auth"] == "Bearer test-token"
    assert received["payload"]["source"] == "wyrm-ids"
    assert received["payload"]["host"] == "sensor-1"
    assert received["payload"]["data"]["alert"]["signature"] == "WYRM DEAUTH_FLOOD"


def test_post_json_refuses_credentials_over_plain_http():
    with pytest.raises(ValueError, match="plain HTTP"):
        _post_json(
            "http://192.0.2.10/ingest",
            {"x": 1},
            headers={"Authorization": "Bearer secret"},
        )
