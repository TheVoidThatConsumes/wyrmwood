from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "container-attestation.py"
_spec = importlib.util.spec_from_file_location("container_attestation", SCRIPT)
assert _spec and _spec.loader
ca = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = ca
_spec.loader.exec_module(ca)


def _inputs(tmp_path: Path) -> tuple[Path, Path, Path]:
    spdx = tmp_path / "wyrm.spdx.json"
    spdx.write_text('{"spdxVersion": "SPDX-2.3"}\n', encoding="utf-8")
    cdx = tmp_path / "wyrm.cdx.json"
    cdx.write_text('{"bomFormat": "CycloneDX"}\n', encoding="utf-8")
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text("FROM python:3.12-slim\nUSER 10001\n", encoding="utf-8")
    return spdx, cdx, dockerfile


def test_document_binds_image_source_and_sboms(tmp_path):
    spdx, cdx, dockerfile = _inputs(tmp_path)
    image = ca.ImageInfo(
        reference="wyrmwood:test",
        image_id="sha256:" + "a" * 64,
        export_tar_sha256="b" * 64,
        size_bytes=1234,
        created="2026-12-07T00:00:00Z",
        diff_ids=("sha256:" + "d" * 64,),
    )
    document = ca.build_document(
        image,
        spdx=spdx,
        cyclonedx=cdx,
        version="0.3.0",
        commit="c" * 40,
        dirty=False,
        dockerfile=dockerfile,
    )
    assert document["product"] == "wyrmwood"
    assert document["version"] == "0.3.0"
    assert document["image"]["id"] == image.image_id
    assert document["image"]["id"] == "sha256:" + "a" * 64
    assert document["image"]["rootfs_diff_ids"] == ["sha256:" + "d" * 64]
    assert document["image"]["export"]["tar_sha256"] == "b" * 64
    assert "export-specific" in document["image"]["export"]["note"]
    assert document["source"]["commit"] == "c" * 40
    assert document["source"]["dirty"] is False
    assert document["source"]["dockerfile_sha256"] == ca.sha256_file(dockerfile)
    assert document["sbom"]["spdx"]["sha256"] == ca.sha256_file(spdx)
    assert document["sbom"]["cyclonedx"]["sha256"] == ca.sha256_file(cdx)
    assert document["base_image"].startswith("python:3.12-slim")
    assert "@sha256:" in document["base_image"]
    assert document["signing"]["status"] == "unsigned"
    payload = ca.canonical_bytes(document)
    assert payload.endswith(b"\n")
    assert json.loads(payload)["schema_version"] == 1


def test_signing_round_trip_and_tamper_detection(tmp_path):
    if not shutil.which("openssl"):
        pytest.skip("openssl not available")
    keys = tmp_path / "keys"
    keys.mkdir(mode=0o700)
    key = keys / "release.pem"
    pub = keys / "release.pub"
    pass_file = tmp_path / "passphrase"
    pass_file.write_text("test-passphrase\n", encoding="utf-8")
    pass_file.chmod(0o600)
    subprocess.run(
        [
            "openssl", "genpkey", "-algorithm", "ED25519",
            "-aes-256-cbc", "-pass", "pass:test-passphrase", "-out", str(key),
        ],
        check=True,
        capture_output=True,
    )
    key.chmod(0o600)
    subprocess.run(
        ["openssl", "pkey", "-in", str(key), "-passin", "pass:test-passphrase",
         "-pubout", "-out", str(pub)],
        check=True,
        capture_output=True,
    )
    artifact = tmp_path / "attestation.json"
    artifact.write_text('{"binds": "image"}\n', encoding="utf-8")
    signature = ca.sign_file(artifact, key, pass_file)
    assert signature.exists()
    ca.verify_file(artifact, signature, pub)
    artifact.write_text('{"binds": "tampered"}\n', encoding="utf-8")
    with pytest.raises(subprocess.CalledProcessError):
        ca.verify_file(artifact, signature, pub)


def test_key_permissions_are_enforced(tmp_path):
    keys = tmp_path / "keys"
    keys.mkdir(mode=0o700)
    key = keys / "release.pem"
    key.write_text("not-a-key\n", encoding="utf-8")
    key.chmod(0o644)
    with pytest.raises(SystemExit):
        ca._check_key_perms(key, None)
