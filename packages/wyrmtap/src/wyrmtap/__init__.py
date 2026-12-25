"""wyrmtap: dependency-free 802.11 / radiotap / pcap / pcapng parsing."""

from ._parser import *  # noqa: F401,F403
from ._parser import __all__ as __all__

_FALLBACK_VERSION = "0.1.3"


def _dist_version() -> str:
    try:
        from importlib.metadata import PackageNotFoundError, version
    except ImportError:  # pragma: no cover - Python 3.7
        return _FALLBACK_VERSION
    try:
        return version("wyrmtap")
    except PackageNotFoundError:  # pragma: no cover - unpackaged source tree
        return _FALLBACK_VERSION


__version__ = _dist_version()
