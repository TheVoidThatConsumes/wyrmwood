"""Map real strongSwan/charon log lines to the approved wyrm-vpn v1 events."""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

from wyrm.contracts import strongswan_event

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


def _unquoted(line: str) -> str:
    """Remove attacker-controlled identity text between the first and last
    quote on the line.

    A quote-escape in an IKE identity (an identity that itself contains a
    quote) must not leave injected keywords outside the quoted span: stripping
    everything from the first to the last quote (greedy) guarantees no
    attacker text survives for the event matcher to read.
    """
    openings = [i for i in (line.find("'"), line.find('"')) if i != -1]
    closings = [i for i in (line.rfind("'"), line.rfind('"')) if i != -1]
    if not openings or not closings:
        return line
    first = min(openings)
    last = max(closings)
    if last <= first:
        return line
    return line[:first] + " " + line[last + 1:]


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
    # Match structure, not attacker-controlled identity text inside quotes.
    clean = _unquoted(text)
    lower = clean.lower()
    # Require a charon component tag. Attacker-controlled identity text in a
    # log line must not be able to manufacture an event without the tag.
    if not re.search(r"\[(?:ike|chd|lib)\]", lower):
        return None
    event: str | None = None
    if re.search(r"authentication of .* (?:failed|not found|no matching)", lower):
        event = "ike_auth_failure"
    elif "authentication failed" in lower:
        event = "ike_auth_failure"
    elif re.search(r"no (?:shared|matching) key found", lower):
        event = "ike_auth_failure"
    elif "child_sa" in lower and any(
        token in lower for token in ("deleted", "closed", "down", "terminated", "deleting", "closing")
    ):
        event = "child_sa_down"
    elif "child_sa" in lower and (
        "established" in lower
        or "installed" in lower
        or re.search(r"\bup\b", lower)
    ):
        event = "child_sa_up"
    elif "ike_sa" in lower and "established" in lower:
        event = "ike_sa_established"
    elif "[lib]" in lower and any(
        token in lower for token in ("loaded private key", "loaded psk", "loaded certificate")
    ):
        event = "key_added"
    elif "[lib]" in lower and any(
        token in lower for token in ("deleted private key", "deleted psk", "unloaded certificate")
    ):
        event = "key_revoked"
    if event is None:
        return None
    return strongswan_event(
        host=host,
        timestamp=_timestamp(clean, timestamp),
        outcome=event,
        connection=connection,
        remote_gateway=remote_gateway,
        ike_sa=_first(_IKE_RE, clean),
        child_sa=_first(_CHILD_RE, clean),
        initiator=_initiator(clean),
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
        self._inode = None
        self._offset_path = self.path.with_name(self.path.name + ".offset")
        self._partial = ""
        try:
            data = json.loads(self._offset_path.read_text(encoding="utf-8"))
            self.offset = int(data.get("offset", 0))
            self._inode = data.get("inode")
        except (OSError, ValueError, TypeError):
            pass

    def read_new(self, timestamp: str) -> list[dict]:
        if not self.path.exists():
            return []
        try:
            stat = self.path.stat()
        except OSError:
            return []
        if stat.st_size < self.offset or (
            self._inode is not None and stat.st_ino != self._inode
        ):
            self.offset = 0
        self._inode = stat.st_ino
        with self.path.open("r", encoding="utf-8", errors="replace") as fh:
            fh.seek(self.offset)
            chunk = fh.read()
            self.offset = fh.tell()
        if not chunk:
            return []
        # Persist the offset only when new data arrived; a no-op poll must not
        # rewrite the offset file (flash wear / needless writes).
        try:
            self._offset_path.write_text(
                json.dumps({"offset": self.offset, "inode": self._inode}),
                encoding="utf-8",
            )
        except OSError:
            pass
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
