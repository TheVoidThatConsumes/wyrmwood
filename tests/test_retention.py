from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from datetime import datetime, timedelta, timezone

from wyrm.config import Config
from wyrm_ids.outbox import Outbox
from wyrm_ids.system import retention
from wyrm_ids.vpn_watch import prune_watch_state


def iso(days_ago: float) -> str:
    return (
        datetime.now(timezone.utc) - timedelta(days=days_ago)
    ).isoformat().replace("+00:00", "Z")


def insert_row(
    outbox: Outbox,
    event_id: str,
    state: str,
    *,
    created_days: float,
    delivered_days: float | None = None,
) -> None:
    outbox._conn.execute(
        """
        INSERT INTO outbox (id, created_at, payload, state, delivered_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            event_id,
            iso(created_days),
            "{}",
            state,
            iso(delivered_days) if delivered_days is not None else None,
        ),
    )
    outbox._conn.commit()


def test_outbox_prune_by_age_preserves_pending(tmp_path):
    cfg = Config(state_dir=str(tmp_path / "state"))
    outbox = Outbox.from_config(cfg)
    try:
        insert_row(outbox, "old-accepted", "accepted", created_days=40, delivered_days=40)
        insert_row(outbox, "new-accepted", "accepted", created_days=1, delivered_days=1)
        insert_row(outbox, "old-dead", "dead", created_days=100, delivered_days=100)
        insert_row(outbox, "new-dead", "dead", created_days=10, delivered_days=10)
        insert_row(outbox, "old-blocked", "blocked", created_days=100)
        insert_row(outbox, "old-pending", "pending", created_days=100)

        result = outbox.prune(delivered_days=30, dead_days=90, max_rows=100)
        assert result["delivered_removed"] == 1
        assert result["dead_removed"] == 2
        assert result["capped_removed"] == 0
        states = {
            row["id"]: row["state"]
            for row in outbox._conn.execute("SELECT id, state FROM outbox")
        }
        assert states == {
            "new-accepted": "accepted",
            "new-dead": "dead",
            "old-pending": "pending",
        }
        assert result["remaining_terminal"] == 2
        assert stat.S_IMODE(outbox.path.stat().st_mode) == 0o660
    finally:
        outbox.close()


def test_outbox_prune_caps_terminal_history(tmp_path):
    cfg = Config(state_dir=str(tmp_path / "state"))
    outbox = Outbox.from_config(cfg)
    try:
        for index in range(5):
            insert_row(
                outbox,
                f"accepted-{index}",
                "accepted",
                created_days=index,
                delivered_days=index,
            )
        result = outbox.prune(delivered_days=3650, dead_days=3650, max_rows=3)
        assert result["capped_removed"] == 2
        assert result["remaining_terminal"] == 3
        assert outbox._conn.execute("SELECT COUNT(*) FROM outbox").fetchone()[0] == 3
    finally:
        outbox.close()


def test_watcher_state_prune_and_permissions(tmp_path):
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.vpn.interface = "wg0"
    cfg.retention.watcher_state_days = 1
    cfg.retention.watcher_state_max_peers = 2
    state_path = tmp_path / "state" / "vpn-watch.json"
    state_path.parent.mkdir(parents=True)
    state = {
        "schema_version": 1,
        "interface": "wg0",
        "peers": {
            "connected": {"last_handshake": 1, "connected": True},
            "old": {"last_handshake": 1, "connected": False},
            "new": {"last_handshake": 2_000_000_000, "connected": False},
        },
    }
    state_path.write_text(json.dumps(state), encoding="utf-8")
    os.chmod(state_path, 0o644)

    result = prune_watch_state(cfg, state_path)
    assert result["removed"] == 1
    assert result["remaining"] == 2
    assert stat.S_IMODE(state_path.stat().st_mode) == 0o600
    saved = json.loads(state_path.read_text(encoding="utf-8"))
    assert set(saved["peers"]) == {"connected", "new"}


def test_watcher_state_max_peer_cap(tmp_path):
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.vpn.interface = "wg0"
    cfg.retention.watcher_state_days = 3650
    cfg.retention.watcher_state_max_peers = 2
    state_path = tmp_path / "state" / "vpn-watch.json"
    state_path.parent.mkdir(parents=True)
    state = {
        "schema_version": 1,
        "interface": "wg0",
        "peers": {
            f"peer-{index}": {
                "last_handshake": 2_000_000_000 + index,
                "connected": index == 0,
            }
            for index in range(5)
        },
    }
    state_path.write_text(json.dumps(state), encoding="utf-8")

    result = prune_watch_state(cfg, state_path)
    assert result["removed"] == 3
    assert result["remaining"] == 2
    saved = json.loads(state_path.read_text(encoding="utf-8"))
    assert len(saved["peers"]) == 2


def test_retention_includes_outbox_and_watcher(tmp_path):
    cfg = Config(
        spool_dir=str(tmp_path / "spool"),
        alert_file=str(tmp_path / "alerts" / "alerts.jsonl"),
        state_dir=str(tmp_path / "state"),
        log_dir=str(tmp_path / "log"),
    )
    (tmp_path / "spool").mkdir()
    result = retention(cfg)
    assert set(result) == {
        "pcaps_removed",
        "mirror_pcaps_removed",
        "alerts_removed",
        "alerts_malformed",
        "outbox",
        "watcher",
        "devices",
    }
    assert result["outbox"]["remaining_terminal"] == 0
    assert result["watcher"]["removed"] == 0
    assert (tmp_path / "state" / "outbox.db").exists()


def test_retention_caps_mirror_capture_size(tmp_path):
    from wyrm.config import Config
    from wyrm_ids.system import retention

    mirror = tmp_path / "mirror"
    mirror.mkdir()
    cfg = Config(
        spool_dir=str(tmp_path / "spool"),
        alert_file=str(tmp_path / "alerts.jsonl"),
        state_dir=str(tmp_path / "state"),
    )
    cfg.mirror.spool_dir = str(mirror)
    cfg.retention.mirror_days = 3650
    cfg.retention.mirror_max_gb = 0
    (mirror / "mirror-a.pcap").write_bytes(b"a" * 1024)
    (mirror / "mirror-b.pcap").write_bytes(b"b" * 1024)
    result = retention(cfg)
    assert result["mirror_pcaps_removed"] == 2
    assert not list(mirror.glob("*.pcap"))


def test_retention_keeps_unparseable_alert_rows(tmp_path):
    from wyrm_ids.system import retention

    cfg = Config(
        state_dir=str(tmp_path / "state"),
        spool_dir=str(tmp_path / "spool"),
        alert_file=str(tmp_path / "alerts.jsonl"),
    )
    cfg.retention.alert_days = 1
    Path(cfg.alert_file).write_text('{"timestamp": "2000-01-01T00:00:00Z"}\nnot-json\n')
    result = retention(cfg)
    assert result["alerts_malformed"] == 1
    assert "not-json" in Path(cfg.alert_file).read_text()
