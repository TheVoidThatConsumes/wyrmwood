from __future__ import annotations

import sqlite3
import stat

import pytest

from wyrm.config import Config
from wyrm.detector import Alert
from wyrm.outbox import Outbox


def make_alert(count: int = 12) -> Alert:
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


def test_enqueue_is_idempotent(tmp_path):
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.outputs.ocelli_url = "https://127.0.0.1:8443"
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


def test_enqueue_without_ocelli_is_noop(tmp_path):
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
    cfg.outputs.ocelli_url = "https://127.0.0.1:8443"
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
