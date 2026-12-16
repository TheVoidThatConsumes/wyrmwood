from __future__ import annotations

import sqlite3
import stat
from email.utils import format_datetime
from urllib.error import HTTPError

import pytest

from wyrm.config import Config
from wyrm_ids.detector import Alert
from wyrm_ids.outbox import Outbox, _parse_retry_after
from wyrm_ids import outbox as outbox_module


def make_alert(count: int = 12, timestamp: str = "2026-12-02T14:00:00Z") -> Alert:
    return Alert(
        timestamp=timestamp,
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


def test_enqueue_is_idempotent(tmp_path):
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.outputs.oculi_url = "https://127.0.0.1:8443"
    outbox = Outbox.from_config(cfg)
    try:
        assert outbox.enqueue([make_alert()], cfg) == 1
        assert outbox.enqueue([make_alert()], cfg) == 0
        stats = outbox.stats()
        assert stats["pending"] == 1
        assert stats["accepted"] == 0
        assert stat.S_IMODE(outbox.path.stat().st_mode) == 0o660
        wal = outbox.path.with_name(outbox.path.name + "-wal")
        assert stat.S_IMODE(wal.stat().st_mode) == 0o660
    finally:
        outbox.close()


def test_enqueue_without_oculi_is_noop(tmp_path):
    cfg = Config(state_dir=str(tmp_path / "state"))
    outbox = Outbox.from_config(cfg)
    try:
        assert outbox.enqueue([make_alert()], cfg) == 0
        assert outbox.stats()["pending"] == 0
    finally:
        outbox.close()


def test_outbox_schema_version_and_newer_rejection(tmp_path):
    path = tmp_path / "state" / "outbox.db"
    outbox = Outbox(path)
    try:
        assert outbox.stats()["schema_version"] == 1
    finally:
        outbox.close()

    conn = sqlite3.connect(str(path))
    conn.execute("PRAGMA user_version=99")
    conn.commit()
    conn.close()
    with pytest.raises(ValueError, match="newer than supported"):
        Outbox(path)


def test_claim_and_stale_inflight_recovery(tmp_path):
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.outputs.oculi_url = "https://127.0.0.1:8443"
    outbox = Outbox.from_config(cfg)
    try:
        outbox.enqueue([make_alert()], cfg)
        claimed = outbox.claim_due()
        assert claimed is not None
        assert claimed["state"] == "inflight"
        assert outbox.stats()["inflight"] == 1
        # Replaying the lease makes the row claimable again.
        outbox._conn.execute(
            "UPDATE outbox SET lease_until='2000-01-01T00:00:00Z' WHERE id=?",
            (claimed["id"],),
        )
        outbox._conn.commit()
        again = outbox.claim_due()
        assert again is not None
        assert again["id"] == claimed["id"]
    finally:
        outbox.close()


def _cfg(tmp_path) -> Config:
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.outputs.oculi_url = "https://127.0.0.1:8443"
    return cfg


def _enqueue_one(outbox, cfg, timestamp="2026-12-02T14:00:00Z") -> str:
    import socket

    from wyrm.contracts import alert_envelope

    alert = make_alert(timestamp=timestamp)
    host = cfg.outputs.oculi_host or socket.gethostname()
    envelope = alert_envelope(
        alert,
        host,
        source=cfg.outputs.oculi_source or "wyrm-ids",
        sensor_id=cfg.outputs.sensor_id,
    )
    outbox.enqueue([alert], cfg)
    return envelope["id"]


def test_parse_retry_after_seconds():
    assert _parse_retry_after("5") == 5.0
    assert _parse_retry_after("  30 ") == 30.0
    assert _parse_retry_after(None) is None
    assert _parse_retry_after("garbage") is None


def test_parse_retry_after_http_date():
    from datetime import datetime, timedelta, timezone

    when = datetime.now(timezone.utc) + timedelta(seconds=60)
    parsed = _parse_retry_after(format_datetime(when, usegmt=True))
    assert parsed is not None and 50 <= parsed <= 70


def _raise_http(code: int, headers: dict | None = None):
    def raiser(*args, **kwargs):
        raise HTTPError(
            args[0] if args else "https://127.0.0.1:8443/ingest",
            code,
            "boom",
            headers or {},
            None,
        )

    return raiser


def test_429_respects_retry_after(monkeypatch, tmp_path):
    cfg = _cfg(tmp_path)
    outbox = Outbox.from_config(cfg)
    try:
        event_id = _enqueue_one(outbox, cfg)
        monkeypatch.setattr(
            outbox_module, "_post_json", _raise_http(429, {"Retry-After": "30"})
        )
        result = outbox.run_once(cfg, force=True)
        assert result["status"] == "retry"
        assert result["http_status"] == 429
        row = outbox._conn.execute(
            "SELECT state, next_attempt_at, last_http_status FROM outbox WHERE id=?",
            (event_id,),
        ).fetchone()
        assert row["state"] == "pending"
        assert row["last_http_status"] == 429
        assert row["next_attempt_at"] is not None
        assert outbox.stats()["rate_limited"] == 1
    finally:
        outbox.close()


def test_413_is_dead_lettered(monkeypatch, tmp_path):
    cfg = _cfg(tmp_path)
    outbox = Outbox.from_config(cfg)
    try:
        event_id = _enqueue_one(outbox, cfg)
        monkeypatch.setattr(outbox_module, "_post_json", _raise_http(413))
        result = outbox.run_once(cfg, force=True)
        assert result["status"] == "dead"
        assert result["http_status"] == 413
        row = outbox._conn.execute(
            "SELECT state FROM outbox WHERE id=?", (event_id,)
        ).fetchone()
        assert row["state"] == "dead"
    finally:
        outbox.close()


def test_rejected_id_mismatch_retries(monkeypatch, tmp_path):
    cfg = _cfg(tmp_path)
    outbox = Outbox.from_config(cfg)
    try:
        event_id = _enqueue_one(outbox, cfg)
        monkeypatch.setattr(
            outbox_module,
            "_post_json",
            lambda *a, **k: {
                "accepted": 0,
                "duplicates": 0,
                "rejected": [{"id": "wyrm-ids:other"}],
            },
        )
        result = outbox.run_once(cfg, force=True)
        assert result["status"] == "retry"
        row = outbox._conn.execute(
            "SELECT state FROM outbox WHERE id=?", (event_id,)
        ).fetchone()
        assert row["state"] == "pending"
    finally:
        outbox.close()


def test_rejected_id_match_is_dead(monkeypatch, tmp_path):
    cfg = _cfg(tmp_path)
    outbox = Outbox.from_config(cfg)
    try:
        event_id = _enqueue_one(outbox, cfg)
        monkeypatch.setattr(
            outbox_module,
            "_post_json",
            lambda *a, **k: {
                "accepted": 0,
                "duplicates": 0,
                "rejected": [{"id": event_id, "reason": "schema"}],
            },
        )
        result = outbox.run_once(cfg, force=True)
        assert result["status"] == "dead"
    finally:
        outbox.close()


def test_pending_cap_promotes_to_dead_and_counts_dropped(tmp_path):
    cfg = _cfg(tmp_path)
    outbox = Outbox.from_config(cfg)
    try:
        for i in range(5):
            outbox.enqueue([make_alert(count=i + 1)], cfg)
        assert outbox.stats()["pending"] == 5
        result = outbox.prune(
            delivered_days=30, dead_days=90, max_rows=100000, max_pending=2
        )
        assert result["pending_capped"] == 3
        stats = outbox.stats()
        assert stats["pending"] == 2
        assert stats["dead"] == 3
        assert stats["dropped_total"] == 3
        # Accumulates across runs.
        outbox.enqueue([make_alert(count=99)], cfg)
        outbox.prune(delivered_days=30, dead_days=90, max_rows=100000, max_pending=2)
        assert outbox.stats()["dropped_total"] == 4
    finally:
        outbox.close()


def test_replay_skips_events_older_than_retention(tmp_path):
    cfg = _cfg(tmp_path)
    cfg.retention.outbox_replay_max_days = 90
    outbox = Outbox.from_config(cfg)
    try:
        alert = make_alert(timestamp="2020-01-01T00:00:00Z")
        assert outbox.enqueue([alert], cfg, replay=True) == 0
        alert2 = make_alert(timestamp="2026-12-03T14:00:00Z")
        assert outbox.enqueue([alert2], cfg, replay=True) == 1
    finally:
        outbox.close()


def test_run_batch_drains_multiple_and_stops_on_retry(tmp_path):
    outbox = Outbox(tmp_path / "outbox.db")
    calls = []

    def fake_run_once(config, force=False):
        calls.append(1)
        if len(calls) < 3:
            return {"status": "accepted"}
        return {"status": "retry"}

    outbox.run_once = fake_run_once  # type: ignore[method-assign]
    try:
        results = outbox.run_batch(None, limit=10)
        assert [r["status"] for r in results] == ["accepted", "accepted", "retry"]
        assert len(calls) == 3
    finally:
        outbox.close()


def _health_event():
    from wyrm.contracts import health_event

    return health_event(
        host="test",
        timestamp="2026-12-16T00:00:00Z",
        interval_start="2026-12-16T00:00:00Z",
        status="ok",
        health={},
    )


def _outbox_config(tmp_path) -> Config:
    cfg = Config(
        state_dir=str(tmp_path / "state"),
        spool_dir=str(tmp_path / "spool"),
        alert_file=str(tmp_path / "alerts.jsonl"),
    )
    cfg.outputs.oculi_url = "http://127.0.0.1:9"
    cfg.outputs.oculi_token = None
    return cfg


def test_outbox_reads_a_private_token_file(tmp_path, monkeypatch):
    cfg = _outbox_config(tmp_path)
    token = tmp_path / "ingest.token"
    token.write_text("file-token\n")
    token.chmod(0o600)
    cfg.outputs.oculi_token_file = str(token)
    seen = {}
    monkeypatch.setattr(
        outbox_module,
        "_post_json",
        lambda url, payload, **kwargs: seen.update(kwargs) or {"accepted": 1},
    )
    box = Outbox.from_config(cfg)
    try:
        assert box.enqueue_events([_health_event()], cfg) == 1
        result = box.run_once(cfg, force=True)
    finally:
        box.close()
    assert result["status"] == "accepted"
    assert seen["headers"]["Authorization"] == "Bearer file-token"


def test_outbox_rejects_exposed_or_symlinked_token_files(tmp_path, monkeypatch):
    cfg = _outbox_config(tmp_path)
    token = tmp_path / "ingest.token"
    token.write_text("file-token\n")
    token.chmod(0o644)
    cfg.outputs.oculi_token_file = str(token)
    box = Outbox.from_config(cfg)
    try:
        box.enqueue_events([_health_event()], cfg)
        result = box.run_once(cfg, force=True)
        assert result["status"] == "retry"
        assert "group/world" in result["error"]
        token.chmod(0o600)
        link = tmp_path / "link.token"
        link.symlink_to(token)
        cfg.outputs.oculi_token_file = str(link)
        box.enqueue_events([_health_event()], cfg)
        result = box.run_once(cfg, force=True)
        assert result["status"] == "retry"
        assert "symlink" in result["error"]
    finally:
        box.close()
