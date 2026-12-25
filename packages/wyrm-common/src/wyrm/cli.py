"""The ``wyrm`` command dispatcher.

Subcommands are contributed by installed component packages through the
``wyrm.commands`` entry-point group, so this module never imports a component
directly. Each entry point is a callable ``register(subparsers)``.
"""
from __future__ import annotations

import argparse
import os
import sys
from importlib.metadata import entry_points
from pathlib import Path

from . import __version__
from .config import default_config_path

# Well-known enforcer audit-key locations (kept in sync with wyrm_ids.enforcer).
AUDIT_KEY_PATH = Path("/etc/wyrm/enforcer-audit.key")
RUNTIME_AUDIT_KEY_PATH = Path("/run/wyrm-enforcer/enforcer-audit.key")


def _register_commands(subparsers) -> None:
    for entry in entry_points(group="wyrm.commands"):
        try:
            register = entry.load()
            register(subparsers)
        except Exception as exc:  # a broken add-on must not brick the CLI
            print(
                f"wyrm: skipping command {entry.name!r} ({entry.value}): {exc}",
                file=sys.stderr,
            )


def _register_tpm(subparsers) -> None:
    """Opt-in TPM 2.0 sealing of the enforcer audit key (best effort)."""
    from . import tpm as tpm_mod

    def _cmd_tpm(args) -> int:
        if args.tpm_action == "status":
            if tpm_mod.tpm_available():
                print("tpm: available (TPM 2.0 + tpm2-tools)")
                return 0
            print("tpm: unavailable (no /dev/tpmrm0 or tpm2-tools)")
            return 1

        if args.tpm_action == "seal-audit-key":
            if not tpm_mod.tpm_available():
                print(
                    "wyrm: no TPM available; keeping the plaintext audit key "
                    "(audit chain remains forgeable by root)",
                    file=sys.stderr,
                )
                return 1
            from .util import write_private_atomic

            try:
                key = AUDIT_KEY_PATH.read_bytes()
            except FileNotFoundError:
                key = os.urandom(32)
                AUDIT_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
                write_private_atomic(AUDIT_KEY_PATH, key)
            if len(key) != 32:
                print(
                    "wyrm: audit key has an unexpected length; refusing to seal",
                    file=sys.stderr,
                )
                return 2
            try:
                tpm_mod.seal_secret(
                    key, directory=AUDIT_KEY_PATH.parent, name="enforcer-audit"
                )
            except tpm_mod.TpmUnavailable as exc:
                print(f"wyrm: sealing failed: {exc}", file=sys.stderr)
                return 1
            AUDIT_KEY_PATH.unlink(missing_ok=True)
            print("wyrm: sealed the audit key to the TPM; plaintext key removed")
            return 0

        if args.tpm_action == "unseal-audit-key":
            from .util import write_private_atomic

            try:
                key = tpm_mod.unseal_secret(
                    AUDIT_KEY_PATH.parent, name="enforcer-audit"
                )
            except tpm_mod.TpmUnavailable as exc:
                print(f"wyrm: unsealing failed: {exc}", file=sys.stderr)
                return 1
            RUNTIME_AUDIT_KEY_PATH.parent.mkdir(parents=True, exist_ok=True)
            write_private_atomic(RUNTIME_AUDIT_KEY_PATH, key)
            os.chmod(RUNTIME_AUDIT_KEY_PATH, 0o600)
            print(f"wyrm: unsealed the audit key to {RUNTIME_AUDIT_KEY_PATH}")
            return 0

        if args.tpm_action == "self-test":
            # Standalone seal→unseal→compare, safe to run from *inside* the
            # enforcer's systemd sandbox to prove the TPM ioctl path isn't
            # blocked by SystemCallFilter/@system-service etc.
            if not tpm_mod.tpm_available():
                print("tpm self-test: SKIP (no /dev/tpmrm0 or tpm2-tools)")
                return 1
            import tempfile

            with tempfile.TemporaryDirectory(prefix="wyrm-tpm-selftest-") as tmp:
                secret = os.urandom(32)
                try:
                    tpm_mod.seal_secret(secret, directory=Path(tmp), name="selftest")
                    unsealed = tpm_mod.unseal_secret(Path(tmp), name="selftest")
                except tpm_mod.TpmUnavailable as exc:
                    print(f"tpm self-test: FAIL — {exc}", file=sys.stderr)
                    return 1
                if unsealed != secret:
                    print(
                        "tpm self-test: FAIL — unsealed bytes differ from sealed",
                        file=sys.stderr,
                    )
                    return 1
            print("tpm self-test: OK (seal→unseal round-trip, transient primary)")

            # If the real audit key is sealed, prove those exact blobs unseal
            # too (read-only; exercises the blobs the service will consume).
            # Path.exists() raises on an untraversable parent in Python 3.12,
            # so treat any OSError here as "not sealed / unreadable".
            pub = AUDIT_KEY_PATH.parent / "enforcer-audit.pub"
            priv = AUDIT_KEY_PATH.parent / "enforcer-audit.priv"
            try:
                has_blobs = pub.exists() and priv.exists()
            except OSError:
                has_blobs = False
            if not has_blobs:
                print("tpm self-test: audit key not yet sealed (plaintext mode)")
                return 0
            try:
                real = tpm_mod.unseal_secret(
                    AUDIT_KEY_PATH.parent, name="enforcer-audit"
                )
            except (tpm_mod.TpmUnavailable, OSError) as exc:
                print(
                    f"tpm self-test: FAIL — sealed audit key: {exc}",
                    file=sys.stderr,
                )
                return 1
            if len(real) != 32:
                print(
                    "tpm self-test: FAIL — sealed audit key has unexpected "
                    f"length {len(real)}",
                    file=sys.stderr,
                )
                return 1
            print("tpm self-test: sealed audit key unseals (32 bytes) OK")
            return 0

        parser.error(f"unknown tpm action {args.tpm_action!r}")
        return 2

    tpm = subparsers.add_parser("tpm", help="opt-in TPM 2.0 sealing (best effort)")
    tpm.add_argument("--config", default=default_config_path())
    tsub = tpm.add_subparsers(dest="tpm_action", required=True)
    tsub.add_parser("status", help="report TPM availability")
    tsub.add_parser("seal-audit-key", help="seal the enforcer audit key to the TPM")
    tsub.add_parser("unseal-audit-key", help="unseal the audit key to a runtime file")
    tsub.add_parser(
        "self-test",
        help="seal→unseal→compare round-trip (safe inside the service sandbox)",
    )
    tpm.set_defaults(handler=_cmd_tpm)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wyrm",
        description="Monitor-mode 802.11 IDS: deauth, disassoc and beacon-flood detection.",
    )
    parser.add_argument("--config", default=default_config_path())
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    _register_tpm(sub)
    _register_commands(sub)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    handler = getattr(args, "handler", None)
    if handler is None:
        parser.error(f"no handler for command {args.command!r}")
    try:
        return handler(args)
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"wyrm: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
