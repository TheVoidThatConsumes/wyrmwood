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

LOG = logging.getLogger("wyrm_vpn.mdnsd")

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
        self._joined: str | None = None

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

    def _join(self, sock: socket.socket, address: str | None) -> None:
        # These are mDNS multicast address comparisons, not listener binds.
        address = address or "0.0.0.0"  # nosec B104
        if address == self._joined:
            return
        try:
            if self._joined and self._joined != "0.0.0.0":  # nosec B104
                sock.setsockopt(
                    socket.IPPROTO_IP,
                    socket.IP_DROP_MEMBERSHIP,
                    socket.inet_aton(MDNS_GROUP) + socket.inet_aton(self._joined),
                )
            if address != "0.0.0.0":  # nosec B104
                sock.setsockopt(
                    socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(address)
                )
            sock.setsockopt(
                socket.IPPROTO_IP,
                socket.IP_ADD_MEMBERSHIP,
                socket.inet_aton(MDNS_GROUP) + socket.inet_aton(address),
            )
            self._joined = address
        except OSError as exc:
            LOG.warning("mDNS interface %s unavailable: %s", address, exc)

    def start(self) -> None:
        if self.running:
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
        sock.settimeout(1.0)
        self._sock = sock
        self._stop.clear()
        self._joined = None
        self._join(sock, self.address())
        self._thread = threading.Thread(target=self._loop, name="wyrm-mdns", daemon=True)
        self._thread.start()
        LOG.info("mDNS responder advertising %s", self.name)

    def _loop(self) -> None:
        while not self._stop.is_set():
            sock = self._sock
            if sock is None:
                break
            try:
                data, _addr = sock.recvfrom(MAX_PACKET)
            except socket.timeout:
                continue
            except OSError:
                break
            now = time.monotonic()
            self._responses = [value for value in self._responses if now - value < 1.0]
            if len(self._responses) >= RATE_LIMIT:
                continue
            # Validate the query name before touching the (potentially
            # expensive) address provider: build_response returns None for any
            # packet that does not name this host, so ambient multicast
            # chatter no longer re-resolves the LAN IP on every packet.
            response = self.build_response(data, None)
            if not response:
                continue
            address = self.address()
            if address:
                self._join(sock, address)
            self._responses.append(now)
            try:
                sock.sendto(response, (MDNS_GROUP, self.port))
            except OSError:
                pass

    def stop(self) -> None:
        self._stop.set()
        sock = self._sock
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None
        self._sock = None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()
