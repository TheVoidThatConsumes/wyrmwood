"""Linux network interface-name validation.

``IFNAMSIZ`` is 16 including the trailing NUL, so a name is at most 15
characters. The installer and the Python config validator share this rule so
they cannot drift apart.
"""
from __future__ import annotations

import re

IFACE_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,14}$"
_IFACE_RE = re.compile(IFACE_PATTERN)


def valid_interface_name(name: object) -> bool:
    """True when *name* is a legal Linux interface name."""
    return isinstance(name, str) and bool(_IFACE_RE.fullmatch(name))
