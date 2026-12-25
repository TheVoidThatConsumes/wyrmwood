"""Durable store-and-forward outbox for Oculi.

The detector only writes local alerts + outbox rows. A separate worker owns
network delivery, retry/backoff, and the accepted/duplicate/rejected state.
"""
from __future__ import annotations

try:  # Windows has no grp module; SQLite side files stay caller-owned.
    import grp
except ImportError:  # pragma: no cover - exercised on Windows CI
    grp = None
import json
import logging
import os
import random
import socket
import sqlite3
import stat
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable
from urllib.error import HTTPError, URLError

from wyrm.config import Config
from wyrm.contracts import SOURCE_IDS, alert_envelope
from .sinks import _oculi_context, _post_json

LOG = logging.getLogger("wyrm_ids.outbox")


def _oculi_token(config: Config) -> str | None:
    """Inline token, or a 0600 regular file owned by root/this user."""
    if config.outputs.oculi_token:
        return config.outputs.oculi_token
    path = config.outputs.oculi_token_file
    if not path:
        return None
    p = Path(path)
    info = os.lstat(p)
    if stat.S_ISLNK(info.st_mode):
        raise OSError(f"{path} must not be a symlink")
    if not stat.S_ISREG(info.st_mode):
        raise OSError(f"{path} must be a regular file")
    if stat.S_IMODE(info.st_mode) & 0o077:
        raise OSError(f"{path} must not be group/world readable")
    if info.st_uid not in {0, os.geteuid()}:
        raise OSError(f"{path} must be owned by root or the current user")
    fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        value = os.read(fd, 1 << 20).decode("utf-8").strip()
    finally:
        os.close(fd)
    if not value:
        raise OSError(f"{path} is empty")
    return value

OUTBOX_SCHEMA_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS outbox (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    payload TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TEXT,
    lease_until TEXT,
    last_error TEXT,
    last_http_status INTEGER,
    delivered_at TEXT
);
CREATE INDEX IF NOT EXISTS outbox_due
    ON outbox(state, next_attempt_at);
CREATE TABLE IF NOT EXISTS outbox_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _backoff_seconds(attempts: int) -> float:
    base = min(3600, 2 ** min(max(attempts, 1), 12))
    return base + random.uniform(0, max(1.0, base * 0.2))


def _parse_retry_after(value: str | None) -> float | None:
    """Parse an HTTP Retry-After header (seconds or HTTP date) to seconds."""
    if not value:
        return None
    value = value.strip()
    # Only ASCII digits are a plain-seconds value; isdigit() alone also accepts
    # Unicode digits that float() cannot parse. Bound the result so a hostile
    # or overflowed header cannot schedule an infinite retry.
    if value.isascii() and value.isdigit():
        try:
            seconds = float(value)
        except (TypeError, ValueError, OverflowError):
            return None
        if seconds == float("inf"):
            return None
        return max(0.0, seconds)
    try:
        from email.utils import parsedate_to_datetime

        when = parsedate_to_datetime(value)
        if when is None:
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        return max(0.0, (when - datetime.now(timezone.utc)).total_seconds())
    except (TypeError, ValueError, OverflowError):
        return None


class Outbox:
    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path), timeout=10)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.executescript(_SCHEMA)
        version = int(self._conn.execute("PRAGMA user_version").fetchone()[0])
        if version > OUTBOX_SCHEMA_VERSION:
            self._conn.close()
            raise ValueError(
                f"outbox schema {version} is newer than supported "
                f"{OUTBOX_SCHEMA_VERSION}: {self.path}"
            )
        if version < OUTBOX_SCHEMA_VERSION:
            self._conn.execute(f"PRAGMA user_version={OUTBOX_SCHEMA_VERSION}")
        self._conn.commit()
        self._secure_files()

    def _secure_files(self) -> None:
        """Keep DB/WAL/SHM group-writable for the wyrm worker.

        Services run with UMask=0077, so SQLite side files can otherwise be
        created root-only during a CLI replay and block the worker.
        """
        gid = None
        if grp is not None and hasattr(os, "geteuid") and os.geteuid() == 0:
            try:
                gid = grp.getgrnam("wyrm").gr_gid
            except KeyError:
                gid = None
        for path in (
            self.path,
            Path(str(self.path) + "-wal"),
            Path(str(self.path) + "-shm"),
        ):
            if not path.exists():
                continue
            try:
                os.chmod(path, 0o660)  # nosec B103
                if gid is not None:
                    os.chown(path, -1, gid)
            except OSError:
                pass

    @classmethod
    def from_config(cls, config: Config) -> "Outbox":
        return cls(Path(config.state_dir) / "outbox.db")

    def close(self) -> None:
        self._conn.close()

    def enqueue_events(self, events: Iterable[dict], config: Config, *, replay: bool = False) -> int:
        if not config.outputs.oculi_url:
            return 0
        rows = list(events)
        if not rows:
            return 0
        for row in rows:
            # Producer boundary: never ship an event Oculi cannot identify,
            # version or attribute to a source.
            if not isinstance(row, dict):
                raise ValueError("outbox event must be a JSON object")
            if not isinstance(row.get("id"), str) or not row["id"]:
                raise ValueError("outbox event requires a stable non-empty id")
            if not isinstance(row.get("schema_version"), int):
                raise ValueError("outbox event requires an integer schema_version")
            if not isinstance(row.get("source"), str) or not row["source"]:
                raise ValueError("outbox event requires a non-empty source")
        if replay:
            # Oculi's dedupe memory is bounded by its retention; replaying an
            # event older than that would be re-accepted, and late delivery
            # misses correlation windows (Oculi uses event time). Skip them.
            max_days = int(config.retention.outbox_replay_max_days or 90)
            cutoff = (
                (datetime.now(timezone.utc) - timedelta(days=max_days))
                .isoformat()
                .replace("+00:00", "Z")
            )
            kept = []
            for row in rows:
                timestamp = str(row.get("timestamp") or "")
                if timestamp and timestamp < cutoff:
                    LOG.warning(
                        "outbox replay: skipping event older than %d days: %s",
                        max_days,
                        row.get("id"),
                    )
                    continue
                kept.append(row)
            rows = kept
        if not rows:
            return 0
        created = _now()
        inserted = 0
        with self._conn:
            for row in rows:
                payload = json.dumps(row, separators=(",", ":"), sort_keys=True)
                if replay:
                    cur = self._conn.execute(
                        """
                        INSERT INTO outbox (id, created_at, payload, state)
                        VALUES (?, ?, ?, 'pending')
                        ON CONFLICT(id) DO UPDATE SET
                            payload = excluded.payload,
                            state = 'pending',
                            attempts = 0,
                            next_attempt_at = NULL,
                            lease_until = NULL,
                            last_error = NULL,
                            last_http_status = NULL,
                            delivered_at = NULL
                        WHERE outbox.state IN ('accepted','duplicate','dead','blocked')
                        """,
                        (row["id"], created, payload),
                    )
                else:
                    cur = self._conn.execute(
                        """
                        INSERT OR IGNORE INTO outbox (id, created_at, payload, state)
                        VALUES (?, ?, ?, 'pending')
                        """,
                        (row["id"], created, payload),
                    )
                inserted += max(0, cur.rowcount)
        return inserted

    def enqueue(self, alerts: Iterable, config: Config, *, replay: bool = False) -> int:
        host = config.outputs.oculi_host or socket.gethostname()
        source = config.outputs.oculi_source or SOURCE_IDS
        sensor_id = config.outputs.sensor_id
        rows = [
            alert_envelope(a, host, source=source, sensor_id=sensor_id) for a in alerts
        ]
        return self.enqueue_events(rows, config, replay=replay)

    def stats(self) -> dict:
        counts = {row["state"]: row["n"] for row in self._conn.execute(
            "SELECT state, COUNT(*) AS n FROM outbox GROUP BY state"
        )}
        oldest = self._conn.execute(
            "SELECT created_at FROM outbox WHERE state='pending' ORDER BY created_at LIMIT 1"
        ).fetchone()
        last = self._conn.execute(
            "SELECT last_error, last_http_status FROM outbox WHERE last_error IS NOT NULL ORDER BY created_at DESC LIMIT 1"
        ).fetchone()
        oldest_age = None
        if oldest:
            then = _parse_ts(oldest["created_at"])
            if then:
                oldest_age = max(0, int((datetime.now(timezone.utc) - then).total_seconds()))
        wal = Path(str(self.path) + "-wal")
        meta = {
            row["key"]: row["value"]
            for row in self._conn.execute("SELECT key, value FROM outbox_meta")
        }
        rate_limited = self._conn.execute(
            "SELECT COUNT(*) FROM outbox WHERE last_http_status=429 AND state='pending'"
        ).fetchone()[0]
        return {
            "path": str(self.path),
            "schema_version": int(
                self._conn.execute("PRAGMA user_version").fetchone()[0]
            ),
            "db_bytes": self.path.stat().st_size if self.path.exists() else 0,
            "wal_bytes": wal.stat().st_size if wal.exists() else 0,
            "pending": counts.get("pending", 0),
            "inflight": counts.get("inflight", 0),
            "accepted": counts.get("accepted", 0),
            "duplicate": counts.get("duplicate", 0),
            "dead": counts.get("dead", 0),
            "blocked": counts.get("blocked", 0),
            "rate_limited": int(rate_limited or 0),
            "dropped_total": int(meta.get("dropped_total", 0) or 0),
            "oldest_pending_age_s": oldest_age,
            "last_error": last["last_error"] if last else None,
            "last_http_status": last["last_http_status"] if last else None,
        }

    def prune(
        self,
        *,
        delivered_days: int,
        dead_days: int,
        max_rows: int,
        max_pending: int | None = None,
    ) -> dict:
        """Remove old terminal rows, cap terminal history and pending rows.

        Pending and inflight rows are never pruned by age, but the oldest
        pending rows are promoted to dead letters when they exceed
        ``max_pending``, and the count is accumulated in ``dropped_total`` so
        a stuck sink can never fill the disk silently. ``max_rows`` applies to
        accepted/duplicate/dead/blocked rows so a dead-letter backlog cannot
        grow without bound.
        """
        now = datetime.now(timezone.utc)
        delivered_cutoff = (now - timedelta(days=delivered_days)).isoformat().replace(
            "+00:00", "Z"
        )
        dead_cutoff = (now - timedelta(days=dead_days)).isoformat().replace(
            "+00:00", "Z"
        )
        capped_pending = 0
        with self._conn:
            delivered = self._conn.execute(
                """
                DELETE FROM outbox
                WHERE state IN ('accepted','duplicate')
                  AND COALESCE(delivered_at, created_at) < ?
                """,
                (delivered_cutoff,),
            ).rowcount
            dead = self._conn.execute(
                """
                DELETE FROM outbox
                WHERE state IN ('dead','blocked')
                  AND COALESCE(delivered_at, created_at) < ?
                """,
                (dead_cutoff,),
            ).rowcount

            terminal = self._conn.execute(
                """
                SELECT COUNT(*) FROM outbox
                WHERE state IN ('accepted','duplicate','dead','blocked')
                """
            ).fetchone()[0]
            excess = max(0, int(terminal) - int(max_rows))
            capped = 0
            if excess:
                ids = [
                    row["id"]
                    for row in self._conn.execute(
                        """
                        SELECT id FROM outbox
                        WHERE state IN ('accepted','duplicate','dead','blocked')
                        ORDER BY COALESCE(delivered_at, created_at) ASC
                        LIMIT ?
                        """,
                        (excess,),
                    )
                ]
                for start in range(0, len(ids), 500):
                    chunk = ids[start : start + 500]
                    placeholders = ",".join("?" for _ in chunk)
                    capped += self._conn.execute(
                        f"DELETE FROM outbox WHERE id IN ({placeholders})",
                        chunk,
                    ).rowcount

            if max_pending is not None:
                pending_total = self._conn.execute(
                    """
                    SELECT COUNT(*) FROM outbox
                    WHERE state IN ('pending','inflight')
                    """
                ).fetchone()[0]
                pending_excess = max(0, int(pending_total) - int(max_pending))
                if pending_excess:
                    ids = [
                        row["id"]
                        for row in self._conn.execute(
                            """
                            SELECT id FROM outbox WHERE state='pending'
                            ORDER BY created_at ASC
                            LIMIT ?
                            """,
                            (pending_excess,),
                        )
                    ]
                    for start in range(0, len(ids), 500):
                        chunk = ids[start : start + 500]
                        placeholders = ",".join("?" for _ in chunk)
                        cur = self._conn.execute(
                            f"""
                            UPDATE outbox
                            SET state='dead',
                                lease_until=NULL,
                                next_attempt_at=NULL,
                                last_error='pending cap exceeded (sink unreachable)'
                            WHERE id IN ({placeholders})
                            """,
                            chunk,
                        )
                        capped_pending += max(0, cur.rowcount)
                    self._conn.execute(
                        """
                        INSERT INTO outbox_meta (key, value) VALUES ('dropped_total', ?)
                        ON CONFLICT(key) DO UPDATE SET
                            value = CAST(CAST(value AS INTEGER) + ? AS TEXT)
                        """,
                        (str(capped_pending), str(capped_pending)),
                    )
            remaining = self._conn.execute(
                """
                SELECT COUNT(*) FROM outbox
                WHERE state IN ('accepted','duplicate','dead','blocked')
                """
            ).fetchone()[0]

        removed = delivered + dead + capped
        try:
            self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.OperationalError:
            pass
        vacuumed = False
        if removed:
            try:
                self._conn.execute("VACUUM")
                vacuumed = True
            except sqlite3.OperationalError:
                pass
        self._secure_files()
        return {
            "delivered_removed": delivered,
            "dead_removed": dead,
            "capped_removed": capped,
            "pending_capped": capped_pending,
            "remaining_terminal": int(remaining),
            "vacuumed": vacuumed,
        }

    def _meta_get(self, key: str) -> str | None:
        row = self._conn.execute(
            "SELECT value FROM outbox_meta WHERE key=?", (key,)
        ).fetchone()
        return str(row["value"]) if row else None

    def _meta_set(self, key: str, value: str) -> None:
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO outbox_meta (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value=excluded.value
                """,
                (key, value),
            )

    def _clear_auth_block(self) -> None:
        with self._conn:
            self._conn.execute(
                "DELETE FROM outbox_meta WHERE key='auth_blocked_until'"
            )

    def claim_due(self, *, force: bool = False) -> dict | None:
        now = _now()
        if not force:
            blocked = self._meta_get("auth_blocked_until")
            if blocked and blocked > now:
                return None
        lease = (datetime.now(timezone.utc) + timedelta(seconds=30)).isoformat().replace("+00:00", "Z")
        with self._conn:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    """
                    SELECT * FROM outbox
                    WHERE (state='pending' AND (? OR next_attempt_at IS NULL OR next_attempt_at <= ?))
                       OR (state='inflight' AND lease_until IS NOT NULL AND lease_until <= ?)
                    ORDER BY CASE json_extract(payload, '$.severity')
                        WHEN 'critical' THEN 0
                        WHEN 'high' THEN 1
                        WHEN 'medium' THEN 2
                        WHEN 'low' THEN 3
                        ELSE 4 END,
                        created_at
                    LIMIT 1
                    """,
                    (1 if force else 0, now, now),
                ).fetchone()
                if row is None:
                    self._conn.commit()
                    return None
                self._conn.execute(
                    "UPDATE outbox SET state='inflight', attempts=attempts+1, lease_until=? WHERE id=?",
                    (lease, row["id"]),
                )
                self._conn.commit()
                claimed = dict(row)
                claimed["state"] = "inflight"
                claimed["attempts"] = int(row["attempts"]) + 1
                claimed["lease_until"] = lease
                return claimed
            except Exception:
                self._conn.rollback()
                raise

    def _finish(self, event_id: str, state: str, *, error: str | None = None, status: int | None = None) -> None:
        delivered = _now() if state in {"accepted", "duplicate"} else None
        with self._conn:
            self._conn.execute(
                """
                UPDATE outbox
                SET state=?, lease_until=NULL, last_error=?, last_http_status=?, delivered_at=COALESCE(?, delivered_at)
                WHERE id=?
                """,
                (state, error, status, delivered, event_id),
            )

    def _retry(self, row: dict, error: str, status: int | None = None) -> None:
        delay = _backoff_seconds(int(row["attempts"]))
        self._retry_with_delay(row, delay, error, status)

    def _retry_with_delay(
        self, row: dict, delay: float, error: str, status: int | None = None
    ) -> None:
        next_at = (datetime.now(timezone.utc) + timedelta(seconds=delay)).isoformat().replace("+00:00", "Z")
        with self._conn:
            self._conn.execute(
                """
                UPDATE outbox
                SET state='pending', lease_until=NULL, next_attempt_at=?, last_error=?, last_http_status=?
                WHERE id=?
                """,
                (next_at, error, status, row["id"]),
            )

    def run_once(self, config: Config, *, force: bool = False) -> dict | None:
        if not config.outputs.oculi_url:
            # No sink configured: leave queued rows pending rather than
            # crashing the worker on a None URL.
            return None
        try:
            return self._deliver_once(config, force=force)
        except sqlite3.OperationalError as exc:
            # Disk full / I/O error: keep the worker alive and retry later.
            # Any leased row returns to pending when its lease expires.
            LOG.error("outbox storage unavailable: %s", exc)
            return {"status": "retry", "error": f"outbox storage: {exc}"}

    def _deliver_once(self, config: Config, *, force: bool = False) -> dict | None:
        row = self.claim_due(force=force)
        if row is None:
            return None
        payload = json.loads(row["payload"])
        url = config.outputs.oculi_url.rstrip("/") + "/ingest"
        headers = {}
        try:
            token = _oculi_token(config)
        except OSError as exc:
            LOG.error("outbox token unavailable: %s", exc)
            self._retry(row, f"token: {exc}")
            return {"id": row["id"], "status": "retry", "error": f"token: {exc}"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            result = _post_json(
                url,
                payload,
                timeout=config.outputs.webhook_timeout,
                headers=headers,
                context=_oculi_context(config.outputs),
            )
        except HTTPError as exc:
            status = int(exc.code)
            if status in (401, 403):
                # Token rotation / WAF hiccup is an outage, not a dead event.
                # Keep the row pending and trip a short circuit breaker so a
                # batch loop cannot consume the queue one row per pass.
                delay = 300.0
                self._retry_with_delay(row, delay, f"HTTP {status}", status)
                until = (
                    datetime.now(timezone.utc) + timedelta(seconds=delay)
                ).isoformat().replace("+00:00", "Z")
                self._meta_set("auth_blocked_until", until)
                return {
                    "id": row["id"],
                    "status": "retry",
                    "http_status": status,
                    "retry_after_s": delay,
                }
            if status in (400, 422):
                self._finish(row["id"], "dead", error=f"HTTP {status}", status=status)
                return {"id": row["id"], "status": "dead", "http_status": status}
            if status == 413:
                # Body larger than the sink's 16 MiB limit will never succeed.
                self._finish(
                    row["id"], "dead", error="HTTP 413 payload too large", status=413
                )
                return {"id": row["id"], "status": "dead", "http_status": 413}
            if status == 429:
                # Respect Retry-After with jitter; a tenant quota can persist,
                # and the row stays pending until the quota clears (visible via
                # rate_limited and oldest_pending_age_s in stats/health).
                headers = getattr(exc, "headers", None) or {}
                retry_after = (
                    headers.get("Retry-After") if isinstance(headers, dict) else None
                )
                delay = _parse_retry_after(retry_after)
                if delay is None:
                    delay = _backoff_seconds(int(row["attempts"]))
                delay = delay + random.uniform(0, max(1.0, delay * 0.1))
                self._retry_with_delay(row, delay, f"HTTP 429", status)
                return {
                    "id": row["id"],
                    "status": "retry",
                    "http_status": 429,
                    "retry_after_s": round(delay, 1),
                }
            self._retry(row, f"HTTP {status}", status)
            return {"id": row["id"], "status": "retry", "http_status": status}
        except (URLError, TimeoutError, OSError) as exc:
            self._retry(row, str(exc))
            return {"id": row["id"], "status": "retry", "error": str(exc)}
        except ValueError as exc:
            self._finish(row["id"], "blocked", error=str(exc))
            return {"id": row["id"], "status": "blocked", "error": str(exc)}

        # A sink that returns a non-object body (an array, a string, a number,
        # or a decode fallback) must not crash the worker on result.get().
        if not isinstance(result, dict):
            result = {}
        accepted = int(result.get("accepted", 0) or 0)
        duplicates = int(result.get("duplicates", 0) or 0)
        rejected = result.get("rejected") or []
        if accepted:
            self._clear_auth_block()
            self._finish(row["id"], "accepted", status=200)
            return {"id": row["id"], "status": "accepted"}
        if duplicates:
            self._clear_auth_block()
            self._finish(row["id"], "duplicate", status=200)
            return {"id": row["id"], "status": "duplicate"}
        if rejected:
            # Wyrm posts single-event batches today, so a rejected entry is
            # this row. Once Oculi >= ed81e9f deploys, rejected entries carry
            # the producer id; if the ids do not match ours, do not dead-letter
            # (pre-fix Oculi could not attribute rows) — retry instead.
            ids = [
                str(entry.get("id"))
                for entry in rejected
                if isinstance(entry, dict) and entry.get("id")
            ]
            if ids and row["id"] not in ids:
                self._retry(row, "Oculi rejected ids do not match payload", 200)
                return {"id": row["id"], "status": "retry", "error": "rejected id mismatch"}
            error = json.dumps(rejected[:1], separators=(",", ":"))[:1000]
            self._finish(row["id"], "dead", error=error, status=200)
            return {"id": row["id"], "status": "dead", "error": error}
        self._retry(row, "Oculi returned no accepted/duplicate/rejected counts", 200)
        return {"id": row["id"], "status": "retry", "error": "empty oculi response"}

    def run_batch(self, config: Config, *, limit: int = 10) -> list[dict]:
        """Deliver up to ``limit`` due rows, stopping on a retry/blocked row.

        A batch keeps a one-time inventory backfill from taking hours at one
        row per poll. The caller still sleeps ``interval`` between batches, so
        the default rate stays well below Oculi's 600/min limiter.
        """
        results: list[dict] = []
        for _ in range(max(1, min(int(limit), 100))):
            result = self.run_once(config)
            if not result:
                break
            results.append(result)
            if result.get("status") in ("retry", "blocked"):
                break
        return results

    def run_forever(self, config: Config, *, interval: float = 2.0,
                    batch_size: int = 10, once: bool = False) -> int:
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
        if once:
            result = self.run_once(config, force=True)
            print(json.dumps(result or {"status": "idle"}, sort_keys=True))
            return 0
        LOG.info("outbox worker watching %s (batch=%d, interval=%ss)",
                 self.path, batch_size, interval)
        try:
            while True:
                try:
                    results = self.run_batch(config, limit=batch_size)
                    for result in results:
                        LOG.info("outbox: %s", result)
                except Exception:
                    LOG.exception("outbox pass failed; retrying")
                time.sleep(interval)
        except KeyboardInterrupt:
            return 0


def publish_events(events: list[dict], config: Config) -> int:
    """Deliver events through the configured outbox.

    Registered in ``wyrm.events`` so optional components can emit events
    without importing this package.
    """
    outbox = Outbox.from_config(config)
    try:
        return outbox.enqueue_events(events, config)
    finally:
        outbox.close()
