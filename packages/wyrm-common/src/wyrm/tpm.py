"""Opt-in TPM 2.0 sealing for the enforcer audit key (best effort).

The HMAC key that authenticates the enforcement audit chain is normally a
0600 file under /etc/wyrm. On a host with a TPM 2.0 and tpm2-tools, it can
instead be *sealed* so the key exists in plaintext only inside the TPM (and,
briefly, in the unsealing process). A root attacker who reads the disk, or a
stolen disk image, can then no longer recover the key to forge the chain.

This module drives tpm2-tools directly (proven to work where systemd-creds may
not be provisioned). It is strictly best-effort: when the TPM or the tools are
absent, callers keep the plaintext file and the sensor runs unchanged.

The sealing primary is derived deterministically from the owner hierarchy
seed, so it is recreated transiently on each seal/unseal rather than persisted
at a (collision-prone) fixed handle. The per-secret blobs (``<name>.pub`` /
``<name>.priv``) are the only per-secret state on disk.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

_REQUIRED = (
    "tpm2_createprimary",
    "tpm2_create",
    "tpm2_load",
    "tpm2_unseal",
)


class TpmUnavailable(RuntimeError):
    """No usable TPM, or sealing/unsealing failed (best-effort failure)."""


def tpm_available() -> bool:
    """True when a TPM 2.0 device and the tpm2-tools CLI are present."""
    if not os.path.exists("/dev/tpmrm0"):
        return False
    return all(shutil.which(name) for name in _REQUIRED)


def _run(cmd: list[str], *, check: bool = True) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if check and proc.returncode != 0:
        raise TpmUnavailable(
            f"{cmd[0]} failed ({proc.returncode}): "
            + (proc.stderr or proc.stdout or "").strip()[:300]
        )
    return proc


def _primary(tmp: Path) -> Path:
    """Create the (deterministic) sealing primary and return its context."""
    ctx = tmp / "primary.ctx"
    _run(["tpm2_createprimary", "-C", "o", "-c", str(ctx)])
    return ctx


def seal_secret(secret: bytes, *, directory: Path, name: str = "audit") -> Path:
    """Seal ``secret`` under the TPM; returns the ``<name>.priv`` blob path."""
    if not tpm_available():
        raise TpmUnavailable("no TPM 2.0 / tpm2-tools available")
    directory.mkdir(parents=True, exist_ok=True)
    pub = directory / f"{name}.pub"
    priv = directory / f"{name}.priv"
    with tempfile.NamedTemporaryFile("wb", delete=False) as fh:
        fh.write(secret)
        secret_file = fh.name
    try:
        with tempfile.TemporaryDirectory() as tmp:
            primary = _primary(Path(tmp))
            _run(
                [
                    "tpm2_create",
                    "-C",
                    str(primary),
                    "-u",
                    str(pub),
                    "-r",
                    str(priv),
                    "-i",
                    secret_file,
                ]
            )
    finally:
        try:
            os.unlink(secret_file)
        except OSError:
            pass
    return priv


def unseal_secret(directory: Path, name: str = "audit") -> bytes:
    """Unseal the secret from ``<name>.pub`` / ``<name>.priv``."""
    pub = directory / f"{name}.pub"
    priv = directory / f"{name}.priv"
    if not tpm_available() or not pub.exists() or not priv.exists():
        raise TpmUnavailable("sealed secret not available")
    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = Path(tmp)
        primary = _primary(tmpdir)
        ctx = tmpdir / "obj.ctx"
        out = tmpdir / "unsealed.bin"
        _run(
            [
                "tpm2_load",
                "-C",
                str(primary),
                "-u",
                str(pub),
                "-r",
                str(priv),
                "-c",
                str(ctx),
            ]
        )
        _run(["tpm2_unseal", "-c", str(ctx), "-o", str(out)])
        return out.read_bytes()
