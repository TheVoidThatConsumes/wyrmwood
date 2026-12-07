#!/usr/bin/env python3
"""Build and sign a container image attestation for Wyrmwood.

The attestation binds the built image to its source commit, Dockerfile, and
the SPDX/CycloneDX SBOMs. It is signed offline with the existing Ed25519
release key using OpenSSL (no cosign dependency).

Usage:
    docker build -t wyrmwood:0.3.0 .
    python3 scripts/container-attestation.py \
        --image wyrmwood:0.3.0 \
        --spdx dist/wyrmwood-0.3.0.spdx.json \
        --cyclonedx dist/wyrmwood-0.3.0.cdx.json \
        --output dist/wyrmwood-0.3.0-image-attestation.json \
        --sign-key /mnt/lexar-offline/wyrm-secrets/wyrm-release-ed25519.pem \
        --pass-file /mnt/lexar-offline/wyrm-secrets/passphrase

The signature is written next to the JSON as ``<name>.sig`` and covers the
exact JSON bytes. Verify with:

    python3 scripts/container-attestation.py --verify \
        --attestation dist/wyrmwood-0.3.0-image-attestation.json \
        --signature dist/wyrmwood-0.3.0-image-attestation.json.sig \
        --public-key wyrm-release-ed25519.pub
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = ROOT / "Dockerfile"
CHUNK = 1024 * 1024


@dataclass(frozen=True)
class ImageInfo:
    reference: str
    image_id: str
    export_tar_sha256: str
    size_bytes: int
    created: str
    diff_ids: tuple[str, ...] = ()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def project_version() -> str:
    try:
        import tomllib
    except ImportError:  # Python 3.10
        text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        match = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
        if not match:
            raise SystemExit("container-attestation: version not found in pyproject.toml")
        return match.group(1)
    with (ROOT / "pyproject.toml").open("rb") as handle:
        return tomllib.load(handle)["project"]["version"]


def base_image(dockerfile: Path = DOCKERFILE) -> str:
    for line in dockerfile.read_text(encoding="utf-8").splitlines():
        match = re.match(r"\s*FROM\s+(\S+)", line, re.IGNORECASE)
        if match:
            return match.group(1)
    return "unknown"


def git_state() -> tuple[str, bool, list[str]]:
    commit = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    porcelain = subprocess.run(
        ["git", "-C", str(ROOT), "status", "--porcelain", "--untracked-files=no"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.splitlines()
    return commit, bool(porcelain), porcelain[:20]


def inspect_image(reference: str) -> ImageInfo:
    raw = subprocess.run(
        ["docker", "image", "inspect", reference],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    data = json.loads(raw)[0]
    digest = hashlib.sha256()
    size = 0
    save = subprocess.Popen(
        ["docker", "save", reference],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert save.stdout is not None
    for chunk in iter(lambda: save.stdout.read(CHUNK), b""):
        digest.update(chunk)
        size += len(chunk)
    stderr = save.stderr.read().decode("utf-8", "replace") if save.stderr else ""
    if save.wait() != 0:
        raise SystemExit(f"container-attestation: docker save failed: {stderr.strip()}")
    return ImageInfo(
        reference=reference,
        image_id=data["Id"],
        export_tar_sha256=digest.hexdigest(),
        size_bytes=size,
        created=data.get("Created", ""),
        diff_ids=tuple(data.get("RootFS", {}).get("Layers", [])),
    )


def build_document(
    image: ImageInfo,
    *,
    spdx: Path,
    cyclonedx: Path,
    version: str | None = None,
    commit: str | None = None,
    dirty: bool | None = None,
    dirty_paths: list[str] | None = None,
    dockerfile: Path = DOCKERFILE,
) -> dict:
    if commit is None or dirty is None:
        commit, dirty, dirty_paths = git_state()
    document = {
        "schema_version": 1,
        "product": "wyrmwood",
        "version": version or project_version(),
        "image": {
            "reference": image.reference,
            "id": image.image_id,
            "rootfs_diff_ids": list(image.diff_ids),
            "export": {
                "tar_sha256": image.export_tar_sha256,
                "size_bytes": image.size_bytes,
                "note": "docker save output; byte hash is export-specific, "
                "not stable across re-exports of the same image id",
            },
            "created": image.created,
        },
        "source": {
            "commit": commit,
            "dirty": dirty,
            "dirty_paths": dirty_paths or [],
            "dockerfile": "Dockerfile",
            "dockerfile_sha256": sha256_file(dockerfile),
        },
        "sbom": {
            "spdx": {"path": str(spdx), "sha256": sha256_file(spdx)},
            "cyclonedx": {"path": str(cyclonedx), "sha256": sha256_file(cyclonedx)},
        },
        "base_image": base_image(),
        "attested_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "signing": {
            "algorithm": "Ed25519",
            "tool": "openssl pkeyutl -rawin",
            "status": "unsigned",
            "signature": None,
        },
    }
    return document


def canonical_bytes(document: dict) -> bytes:
    return (json.dumps(document, sort_keys=True, indent=2) + "\n").encode("utf-8")


def _check_key_perms(key: Path, pass_file: Path | None) -> None:
    if key.stat().st_mode & 0o077:
        raise SystemExit(f"container-attestation: key must not be group/world readable: {key}")
    if key.parent.stat().st_mode & 0o077:
        raise SystemExit(f"container-attestation: key directory must be 0700: {key.parent}")
    if pass_file is not None and pass_file.stat().st_mode & 0o077:
        raise SystemExit(
            f"container-attestation: passphrase file must be 0600: {pass_file}"
        )


def sign_file(path: Path, key: Path, pass_file: Path) -> Path:
    _check_key_perms(key, pass_file)
    signature = path.with_name(path.name + ".sig")
    subprocess.run(
        [
            "openssl",
            "pkeyutl",
            "-sign",
            "-rawin",
            "-in",
            str(path),
            "-inkey",
            str(key),
            "-passin",
            f"file:{pass_file}",
            "-out",
            str(signature),
        ],
        check=True,
    )
    return signature


def verify_file(attestation: Path, signature: Path, public_key: Path) -> None:
    subprocess.run(
        [
            "openssl",
            "pkeyutl",
            "-verify",
            "-rawin",
            "-pubin",
            "-inkey",
            str(public_key),
            "-in",
            str(attestation),
            "-sigfile",
            str(signature),
        ],
        check=True,
        capture_output=True,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="wyrmwood:0.3.0")
    parser.add_argument("--spdx", type=Path)
    parser.add_argument("--cyclonedx", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--sign-key", type=Path)
    parser.add_argument("--pass-file", type=Path)
    parser.add_argument("--public-key", type=Path)
    parser.add_argument("--verify", action="store_true")
    parser.add_argument("--attestation", type=Path)
    parser.add_argument("--signature", type=Path)
    args = parser.parse_args(argv)

    if args.verify:
        if not (args.attestation and args.signature and args.public_key):
            parser.error("--verify requires --attestation, --signature and --public-key")
        verify_file(args.attestation, args.signature, args.public_key)
        print(f"verified: {args.attestation}")
        return 0

    if not (args.spdx and args.cyclonedx and args.output):
        parser.error("--spdx, --cyclonedx and --output are required when building")

    image = inspect_image(args.image)
    document = build_document(image, spdx=args.spdx, cyclonedx=args.cyclonedx)
    if args.sign_key:
        if not args.pass_file:
            parser.error("--sign-key requires --pass-file")
        document["signing"] = {
            "algorithm": "Ed25519",
            "tool": "openssl pkeyutl -rawin",
            "status": "signed",
            "signature": args.output.name + ".sig",
            "signed_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(canonical_bytes(document))

    if args.sign_key:
        signature = None
        try:
            signature = sign_file(args.output, args.sign_key, args.pass_file)
            if args.public_key:
                verify_file(args.output, signature, args.public_key)
                print(f"signed and verified: {args.output} / {signature.name}")
            else:
                print(f"signed: {args.output} / {signature.name}")
        except Exception:
            # Do not leave a document claiming status=signed without a
            # verifiable signature next to it.
            if signature is not None:
                try:
                    signature.unlink()
                except OSError:
                    pass
            document["signing"] = {
                "algorithm": "Ed25519",
                "tool": "openssl pkeyutl -rawin",
                "status": "unsigned",
                "signature": None,
            }
            args.output.write_bytes(canonical_bytes(document))
            raise
    else:
        print(f"unsigned (no --sign-key): {args.output}")
    print(f"image: {image.image_id} export_tar_sha256={image.export_tar_sha256}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
