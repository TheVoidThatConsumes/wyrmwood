"""Minimal mDNS A-record responder for the Wyrmwood LAN name.

No Avahi/systemd-resolved dependency. Answers queries for one <name>.local
with the sensor's current LAN IPv4. Not a full RFC 6762 stack: no service
discovery, no probing/conflict resolution, no AAAA. It is only started when no
existing mDNS backend is active.
"""
from __future__ import annotations

import logging
import socket
import struct
import threading
import time
from typing import Callable

LOG = logging.getLogger("wyrm.mdnsd")

MDNS_GROUP = "224.0.0.251"
MDNS_PORT = 5353
MAX_PACKET = 1500
RATE_LIMIT = 50  # responses per second


def _parse_name(data: bytes, offset: int) -> tuple[str | None, int]:
    labels: list[str] = []
    while offset < len(data):
        length = data[offset]
        if length == 0:
            return ".".join(labels).lower(), offset + 1
        if length & 0xC0:
            return None, offset
        offset += 1
        if offset + length > len(data):
            return None, offset
        try:
            labels.append(data[offset : offset + length].decode("ascii"))
        except UnicodeDecodeError:
            return None, offset
        offset += length
        if len(labels) > 32:
            return None, offset
    return None, offset


class Responder:
    def __init__(
        self,
        name: str,
        address: Callable[[], str | None],
        *,
        port: int = MDNS_PORT,
    ) -> None:
        self.name = name.rstrip(".").lower()
        self.address = address
        self.port = port
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._responses: list[float] = []

    def build_response(self, data: bytes, address: str | None = None) -> bytes | None:
        if len(data) < 12 or len(data) > MAX_PACKET:
            return None
        qid, flags, qdcount, _an, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
        if flags & 0x8000 or qdcount < 1:
            return None
        name, offset = _parse_name(data, 12)
        if name != self.name or offset + 4 > len(data):
            return None
        qtype, qclass = struct.unpack("!HH", data[offset : offset + 4])
        if qclass & 0x7FFF != 1 or qtype not in (1, 255):
            return None
        address = address or self.address()
        if not address:
            return None
        try:
            packed = socket.inet_aton(address)
        except OSError:
            return None
        question = data[12 : offset + 4]
        header = struct.pack("!HHHHHH", qid, 0x8400, 1, 1, 0, 0)
        answer = (
            b"\xc0\x0c"
            + struct.pack("!HHIH", 1, 0x8001, 120, 4)
            + packed
        )
        return header + question + answer

    def start(self) -> None:
        if self._thread is not None:
            return
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError:
                pass
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        sock.bind(("", self.port))
        sock.setsockopt(
            socket.IPPROTO_IP,
            socket.IP_ADD_MEMBERSHIP,
            socket.inet_aton(MDNS_GROUP) + socket.inet_aton("0.0.0.0"),
        )
        sock.settimeout(1.0)
        self._sock = sock
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="wyrm-mdns", daemon=True)
        self._thread.start()
        LOG.info("mDNS responder advertising %s", self.name)

    def _loop(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                data, _addr = self._sock.recvfrom(MAX_PACKET)
            except socket.timeout:
                continue
            except OSError:
                break
            now = time.monotonic()
            self._responses = [value for value in self._responses if now - value < 1.0]
            if len(self._responses) >= RATE_LIMIT:
                continue
            response = self.build_response(data)
            if not response:
                continue
            self._responses.append(now)
            try:
                self._sock.sendto(response, (MDNS_GROUP, self.port))
            except OSError:
                pass

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None

    @property
    def running(self) -> bool:
        return self._thread is not None
