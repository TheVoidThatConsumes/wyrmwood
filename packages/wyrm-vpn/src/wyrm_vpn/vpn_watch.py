"""WireGuard handshake watcher.

The watcher polls ``wg show`` for handshake epochs and emits only transitions
that actually occurred:

- ``auth_success`` when a new completed WireGuard handshake is observed. This is
  link-layer handshake authentication, not user/IAM authentication.
- ``peer_connected`` when a peer becomes recently active.
- ``peer_disconnected`` when a peer's handshake expires or the peer disappears.

``auth_failure`` is intentionally never emitted: WireGuard does not expose
failed handshakes through ``wg`` or a kernel log source. The watcher does not
open a listener or capture packets to manufacture one.

State is a local 0600 JSON file containing public keys and handshake epochs only.
It is committed only after events are durably queued, so a crash can at worst
re-emit the same stable ids, which the outbox deduplicates.
"""
from __future__ import annotations

import json
import logging
import os
import socket
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from wyrm.config import Config
from wyrm.contracts import vpn_event
from wyrm.events import publish
from wyrm_vpn.vpn import VPN_CONNECTED_WITHIN_SECONDS, Peer, VpnError, WireGuardPeerStore, read_wg_peers

LOG = logging.getLogger("wyrm_ids.vpn_watch")

AUTH_FAILURE_LIMITATION = (
    "auth_failure is not emitted: WireGuard does not expose failed handshakes"
)
STATE_VERSION = 1


def _now_iso(ts: int) -> str:
    return datetime.fromtimestamp(int(ts), tz=timezone.utc).isoformat().replace(
        "+00:00", "Z"
    )


def _fresh_state(interface: str) -> dict:
    return {
        "schema_version": STATE_VERSION,
        "interface": interface,
        "peers": {},
    }


def _bounded_peers(
    peers: dict[str, dict],
    *,
    now: int,
    days: int,
    max_peers: int,
) -> tuple[dict[str, dict], int]:
    cutoff = now - days * 86400
    kept: dict[str, dict] = {}
    for public_key, item in peers.items():
        try:
            handshake = int(item.get("last_handshake") or 0)
        except (TypeError, ValueError):
            handshake = 0
        if bool(item.get("connected")) or handshake >= cutoff:
            kept[public_key] = item
    if len(kept) > max_peers:
        ordered = sorted(
            kept.items(),
            key=lambda pair: (
                bool(pair[1].get("connected")),
                int(pair[1].get("last_handshake") or 0),
            ),
            reverse=True,
        )
        kept = dict(ordered[:max_peers])
    return kept, len(peers) - len(kept)


class HandshakeWatcher:
    """Compute handshake transitions from parsed ``wg show dump`` data."""

    def __init__(
        self,
        config: Config,
        state_path: str | os.PathLike[str] | None = None,
    ) -> None:
        self.config = config
        self.state_path = (
            Path(state_path)
            if state_path is not None
            else Path(config.state_dir) / "vpn-watch.json"
        )
        self._pending: dict | None = None
        self._peer_meta: dict[str, Peer] = {}

    def _load_state(self) -> dict:
        iface = self.config.vpn.interface
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return _fresh_state(iface)
        except (OSError, ValueError) as exc:
            LOG.warning("vpn watch: ignoring unreadable state: %s", exc)
            return _fresh_state(iface)
        if (
            not isinstance(data, dict)
            or data.get("schema_version") != STATE_VERSION
            or data.get("interface") != iface
            or not isinstance(data.get("peers"), dict)
        ):
            return _fresh_state(iface)
        peers: dict[str, dict] = {}
        for public_key, item in data["peers"].items():
            if not isinstance(public_key, str) or not isinstance(item, dict):
                continue
            try:
                handshake = int(item.get("last_handshake") or 0)
            except (TypeError, ValueError):
                handshake = 0
            peers[public_key] = {
                "last_handshake": max(0, handshake),
                "connected": bool(item.get("connected")),
            }
        return {
            "schema_version": STATE_VERSION,
            "interface": iface,
            "peers": peers,
        }

    def _save_state(self, state: dict) -> int:
        retention = self.config.retention
        state["peers"], removed = _bounded_peers(
            state["peers"],
            now=int(time.time()),
            days=retention.watcher_state_days,
            max_peers=retention.watcher_state_max_peers,
        )
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.state_path.parent),
            prefix=".vpn-watch.",
            suffix=".tmp",
        )
        tmp = Path(tmp_name)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(state, fh, indent=2, sort_keys=True)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.state_path)
        except Exception:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise
        return removed

    def commit(self) -> None:
        if self._pending is not None:
            self._save_state(self._pending)
            self._pending = None

    def _store_peers(self) -> dict[str, Peer]:
        try:
            peers = WireGuardPeerStore(
                self.config.vpn.peer_dir, self.config.vpn.address
            ).list_peers()
        except (VpnError, OSError):
            return {}
        return {peer.public_key: peer for peer in peers}

    def _event(
        self,
        event: str,
        public_key: str,
        live: dict,
        timestamp: str,
        reason: str,
        auth_scope: str | None = None,
    ) -> dict:
        peer = self._peer_meta.get(public_key)
        allowed = live.get("allowed_ips") or (
            list(peer.allowed_ips) if peer is not None else []
        )
        return vpn_event(
            host=self.config.outputs.oculi_host or socket.gethostname(),
            timestamp=timestamp,
            event=event,
            interface=self.config.vpn.interface,
            peer=peer.name if peer is not None else None,
            public_key=public_key,
            endpoint=live.get("endpoint"),
            allowed_ips=allowed,
            reason=reason,
            auth_scope=auth_scope,
            sensor_id=self.config.outputs.sensor_id,
        )

    def poll(self, dump: dict[str, dict] | None = None, now: int | None = None) -> list[dict]:
        """Return transition events; call ``commit`` after they are queued."""
        if not self.config.vpn.enabled:
            return []
        current = int(time.time()) if now is None else int(now)
        if dump is None:
            dump = read_wg_peers(self.config.vpn.interface)
        state = self._load_state()
        self._peer_meta = self._store_peers()
        peers: dict[str, dict] = state["peers"]
        events: list[dict] = []
        live_keys = set(dump)

        for public_key, live in dump.items():
            handshake = int(live.get("latest_handshake") or 0)
            previous = peers.get(public_key, {})
            previous_handshake = int(previous.get("last_handshake") or 0)
            was_connected = bool(previous.get("connected"))
            connected = (
                handshake > 0
                and current - handshake <= VPN_CONNECTED_WITHIN_SECONDS
            )

            if handshake > previous_handshake and connected:
                events.append(
                    self._event(
                        "auth_success",
                        public_key,
                        live,
                        _now_iso(handshake),
                        "WireGuard handshake completed",
                        auth_scope="wireguard_handshake",
                    )
                )
            if connected and not was_connected:
                events.append(
                    self._event(
                        "peer_connected",
                        public_key,
                        live,
                        _now_iso(handshake if handshake else current),
                        "recent WireGuard handshake",
                    )
                )
            if was_connected and not connected:
                expiry = (
                    previous_handshake + VPN_CONNECTED_WITHIN_SECONDS
                    if previous_handshake
                    else current
                )
                events.append(
                    self._event(
                        "peer_disconnected",
                        public_key,
                        live,
                        _now_iso(expiry),
                        "WireGuard handshake expired",
                    )
                )

            peers[public_key] = {
                "last_handshake": max(previous_handshake, handshake),
                "connected": connected,
            }

        for public_key, previous in list(peers.items()):
            if public_key in live_keys or not previous.get("connected"):
                continue
            handshake = int(previous.get("last_handshake") or 0)
            # Use the last handshake time rather than "now" so a retry after a
            # failed state commit produces the same stable event id.
            observed = handshake if handshake else current
            events.append(
                self._event(
                    "peer_disconnected",
                    public_key,
                    {},
                    _now_iso(observed),
                    "peer absent from wg",
                )
            )
            previous["connected"] = False

        self._pending = state
        return events


def prune_watch_state(
    config: Config,
    state_path: str | os.PathLike[str] | None = None,
) -> dict:
    """Bound the watcher state by age and peer count; never creates it."""
    path = (
        Path(state_path)
        if state_path is not None
        else Path(config.state_dir) / "vpn-watch.json"
    )
    if not path.exists():
        return {"path": str(path), "removed": 0, "remaining": 0}
    try:
        json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return {
            "path": str(path),
            "removed": 0,
            "remaining": 0,
            "error": f"invalid watcher state: {exc}",
        }
    watcher = HandshakeWatcher(config, state_path=path)
    state = watcher._load_state()
    before = len(state["peers"])
    removed = watcher._save_state(state)
    return {
        "path": str(path),
        "removed": removed,
        "remaining": before - removed,
    }


def _enqueue(config: Config, events: list[dict]) -> int:
    return publish(events, config)


def _reconcile_uplink(config: Config) -> None:
    """Keep the enabled outbound uplink healthy without killing the watcher."""
    if not config.uplink.enabled:
        return
    try:
        from .engine import UplinkEngine

        UplinkEngine(config).reconcile()
    except Exception as exc:
        LOG.warning("vpn watch: uplink reconcile failed: %s", exc)


def run_strongswan_watch(
    config: Config,
    *,
    interval: float = 15.0,
    once: bool = False,
    config_path: str | None = None,
) -> dict:
    """Tail the strongSwan charon log and enqueue IKE/CHILD_SA events.

    Mirrors :func:`run_watch`, but strongSwan owns SA establishment/rekeying/
    DPD, so events come from the daemon file log rather than a ``wg`` dump.
    Best-effort: a missing or syslog-only log yields no events, never an error.
    """
    if interval < 1 or interval > 3600:
        raise VpnError("watch interval must be 1..3600 seconds")
    if not config.vpn.enabled:
        return {
            "status": "disabled",
            "reason": "vpn.enabled=false",
            "events": 0,
            "queued": 0,
        }

    from .strongswan_events import StrongSwanLogTail

    strong = config.vpn.strongswan
    tail = StrongSwanLogTail(
        strong.log_file,
        host=config.outputs.oculi_host or socket.gethostname(),
        connection=strong.connection,
        remote_gateway=strong.remote_gateway or "-",
    )

    def poll() -> list[dict]:
        return tail.read_new(_now_iso(int(time.time())))

    if once:
        events = poll()
        try:
            queued = _enqueue(config, events)
        except Exception as exc:
            return {
                "status": "error",
                "error": str(exc),
                "events": len(events),
                "queued": 0,
            }
        return {"status": "ok", "events": len(events), "queued": queued}

    enabled = config.vpn.enabled
    active_config = config
    while True:
        if config_path is not None:
            try:
                active_config = Config.load(config_path)
                enabled = active_config.vpn.enabled
            except Exception as exc:
                LOG.warning(
                    "vpn watch (strongswan): cannot reload config (%s); keeping enabled=%s",
                    exc,
                    enabled,
                )
            if not enabled:
                return {
                    "status": "stopped",
                    "reason": "vpn.enabled=false",
                    "events": 0,
                    "queued": 0,
                }
        elif not enabled:
            return {
                "status": "stopped",
                "reason": "vpn.enabled=false",
                "events": 0,
                "queued": 0,
            }

        _reconcile_uplink(active_config)
        try:
            events = poll()
        except OSError as exc:
            LOG.warning("vpn watch (strongswan): poll failed: %s", exc)
            events = []
        if events:
            try:
                _enqueue(config, events)
            except Exception as exc:
                LOG.error("vpn watch (strongswan): outbox enqueue failed: %s", exc)
        time.sleep(interval)


def run_watch(
    config: Config,
    *,
    interval: float = 15.0,
    once: bool = False,
    config_path: str | None = None,
    watcher: HandshakeWatcher | None = None,
) -> dict:
    """Poll handshakes and enqueue transitions.

    Returns immediately when the feature is disabled. In service mode, the
    enabled flag is re-read from ``config_path`` each cycle so turning the
    feature off stops the watcher cleanly.
    """
    if interval < 1 or interval > 3600:
        raise VpnError("watch interval must be 1..3600 seconds")
    if not config.vpn.enabled:
        return {
            "status": "disabled",
            "reason": "vpn.enabled=false",
            "auth_failure": AUTH_FAILURE_LIMITATION,
        }
    if watcher is None:
        watcher = HandshakeWatcher(config)

    if once:
        try:
            events = watcher.poll()
        except VpnError as exc:
            return {
                "status": "unavailable",
                "error": str(exc),
                "events": 0,
                "queued": 0,
                "auth_failure": AUTH_FAILURE_LIMITATION,
            }
        try:
            queued = _enqueue(config, events)
        except Exception as exc:
            return {
                "status": "error",
                "error": str(exc),
                "events": len(events),
                "queued": 0,
                "auth_failure": AUTH_FAILURE_LIMITATION,
            }
        try:
            watcher.commit()
        except OSError as exc:
            return {
                "status": "error",
                "error": str(exc),
                "events": len(events),
                "queued": queued,
                "auth_failure": AUTH_FAILURE_LIMITATION,
            }
        return {
            "status": "ok",
            "events": len(events),
            "queued": queued,
            "auth_failure": AUTH_FAILURE_LIMITATION,
        }

    enabled = config.vpn.enabled
    active_config = config
    while True:
        if config_path is not None:
            try:
                active_config = Config.load(config_path)
                enabled = active_config.vpn.enabled
            except Exception as exc:
                # Never kill the watcher over an unreadable config (e.g.
                # version-skew mid-deploy); keep the previous state.
                LOG.warning(
                    "vpn watch: cannot reload config (%s); keeping enabled=%s",
                    exc,
                    enabled,
                )
            if not enabled:
                return {
                    "status": "stopped",
                    "reason": "vpn.enabled=false",
                    "auth_failure": AUTH_FAILURE_LIMITATION,
                }
        elif not enabled:
            return {
                "status": "stopped",
                "reason": "vpn.enabled=false",
                "auth_failure": AUTH_FAILURE_LIMITATION,
            }

        _reconcile_uplink(active_config)
        try:
            events = watcher.poll()
        except VpnError as exc:
            LOG.warning("vpn watch: poll failed: %s", exc)
            events = []

        if events:
            try:
                _enqueue(config, events)
            except Exception as exc:
                LOG.error("vpn watch: outbox enqueue failed: %s", exc)
                time.sleep(interval)
                continue

        try:
            watcher.commit()
        except OSError as exc:
            LOG.error("vpn watch: cannot save state: %s", exc)
        time.sleep(interval)
