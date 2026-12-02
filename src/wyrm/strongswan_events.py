"""Map real strongSwan/charon log lines to the approved wyrm-vpn v1 events."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

from .contracts import strongswan_event

_IKE_RE = re.compile(r"IKE_SA\s+'?([^'\s]+)'?", re.IGNORECASE)
_CHILD_RE = re.compile(r"CHILD_SA\s+'?([^'\s]+)'?", re.IGNORECASE)
_TS_RE = re.compile(
    r"(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)


def _timestamp(line: str, fallback: str) -> str:
    match = _TS_RE.search(line)
    if not match:
        return fallback
    value = match.group("ts").replace(" ", "T").replace(",", ".")
    if value.endswith("Z"):
        return value
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return fallback
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _first(regex: re.Pattern[str], line: str) -> str | None:
    match = regex.search(line)
    return match.group(1) if match else None


def _initiator(line: str) -> bool | None:
    lower = line.lower()
    if "initiator" in lower:
        return True
    if "responder" in lower:
        return False
    return None


def parse_strongswan_line(
    line: str,
    *,
    host: str,
    connection: str,
    remote_gateway: str,
    timestamp: str,
    peer: str | None = None,
) -> dict | None:
    """Return one approved event for a real charon line, or None.

    The parser only emits auth_failure for an explicit authentication-failure
    log line. Timeouts, disconnects, and absent SAs are not treated as auth
    failures.
    """
    text = line.strip()
    if not text:
        return None
    lower = text.lower()
    event: str | None = None
    if re.search(r"authentication of .* (?:failed|not found|no matching)", lower):
        event = "ike_auth_failure"
    elif "authentication failed" in lower:
        event = "ike_auth_failure"
    elif re.search(r"no (?:shared|matching) key found", lower):
        event = "ike_auth_failure"
    elif "child_sa" in lower and any(
        token in lower for token in ("established", "installed", "up")
    ):
        event = "child_sa_up"
    elif "child_sa" in lower and any(
        token in lower for token in ("deleted", "closed", "down", "terminated")
    ):
        event = "child_sa_down"
    elif "ike_sa" in lower and "established" in lower:
        event = "ike_sa_established"
    elif any(token in lower for token in ("loaded private key", "loaded psk", "loaded certificate")):
        event = "key_added"
    elif any(token in lower for token in ("deleted private key", "deleted psk", "unloaded certificate")):
        event = "key_revoked"
    if event is None:
        return None
    return strongswan_event(
        host=host,
        timestamp=_timestamp(text, timestamp),
        outcome=event,
        connection=connection,
        remote_gateway=remote_gateway,
        ike_sa=_first(_IKE_RE, text),
        child_sa=_first(_CHILD_RE, text),
        initiator=_initiator(text),
        peer=peer,
        reason=None,
    )


class StrongSwanLogTail:
    """Incrementally parse a real charon file log with stable event ids."""

    def __init__(
        self,
        path: str | Path,
        *,
        host: str,
        connection: str,
        remote_gateway: str,
        peer: str | None = None,
    ) -> None:
        self.path = Path(path)
        self.host = host
        self.connection = connection
        self.remote_gateway = remote_gateway
        self.peer = peer
        self.offset = 0
        self._partial = ""

    def read_new(self, timestamp: str) -> list[dict]:
        if not self.path.exists():
            return []
        with self.path.open("r", encoding="utf-8", errors="replace") as fh:
            fh.seek(self.offset)
            chunk = fh.read()
            self.offset = fh.tell()
        if not chunk:
            return []
        data = self._partial + chunk
        lines = data.splitlines(keepends=True)
        if lines and not lines[-1].endswith(("\n", "\r")):
            self._partial = lines.pop()
        else:
            self._partial = ""
        events: list[dict] = []
        for line in lines:
            event = parse_strongswan_line(
                line,
                host=self.host,
                connection=self.connection,
                remote_gateway=self.remote_gateway,
                timestamp=timestamp,
                peer=self.peer,
            )
            if event is not None:
                events.append(event)
        return events
