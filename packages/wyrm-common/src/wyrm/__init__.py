"""Wyrm: a small, installable 802.11 IDS for Linux."""

# The wyrmwood product train. Components (wyrm-common, wyrm-ids, ...) patch
# independently; `wyrm update` compares release bundles against this.
PRODUCT_VERSION = "0.4.3"

_FALLBACK_VERSION = "0.4.3"


def _dist_version() -> str:
    """The installed wyrm-common version, or the source-tree fallback."""
    try:
        from importlib.metadata import PackageNotFoundError, version
    except ImportError:  # pragma: no cover - Python 3.7
        return _FALLBACK_VERSION
    try:
        return version("wyrm-common")
    except PackageNotFoundError:  # pragma: no cover - unpackaged source tree
        return _FALLBACK_VERSION


__version__ = _dist_version()
