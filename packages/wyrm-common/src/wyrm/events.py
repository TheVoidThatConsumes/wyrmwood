"""Process-local event delivery hook for optional components.

The IDS package registers a publisher when its CLI plugin loads. Add-ons
(honeypot, VPN watcher) call :func:`publish` without importing the IDS, so
they keep their dependency on this common package only.
"""
from __future__ import annotations

import logging
from typing import Any, Callable

LOG = logging.getLogger("wyrm.events")

Publisher = Callable[[list[dict], Any], int]
_publisher: Publisher | None = None


def register_publisher(publisher: Publisher | None) -> None:
    global _publisher
    _publisher = publisher


def publish(events: list[dict], config: Any) -> int:
    if _publisher is None:
        LOG.debug("event publisher not registered; dropping %d event(s)", len(events))
        return 0
    return _publisher(events, config)
