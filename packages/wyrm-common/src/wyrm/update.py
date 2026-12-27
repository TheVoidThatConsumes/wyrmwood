"""QOL signed-release update path.

`wyrm update` is the user-facing update verb: no paths, key files or version
flags on the happy path. It discovers a signed release in the standard update
locations (or a mounted offline USB), verifies it with the pinned release key,
and hands it to the packaged deploy helper.

The long-form deploy script remains an operator/bootstrap tool; it is shipped
in ``packaging/`` so the update path works without a git checkout.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path

from . import PRODUCT_VERSION

DEFAULT_PUBKEY = Path("/etc/wyrm/wyrm-release-ed25519.pub")
DEFAULT_MLDSA_PUBKEY = Path("/etc/wyrm/wyrm-release-mldsa.pub")
DEFAULT_UPDATE_DIRS = (
    Path("/var/lib/wyrm/updates"),
    Path("/var/cache/wyrm/updates"),
)
MEDIA_ROOTS = (Path("/media"), Path("/run/media"), Path("/mnt"))
RELEASE_RE = re.compile(r"^(?:wyrm|wyrmwood)-(\d+\.\d+\.\d+)\.tar\.gz$")


class UpdateError(Exception):
    """A user-actionable update failure."""


@dataclass(frozen=True)
class Release:
    version: str
    tarball: Path
    sums: Path
    signature: Path

    @property
    def directory(self) -> Path:
        return self.tarball.parent


def _version_tuple(value: str) -> tuple[int, int, int]:
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", value)
    if not match:
        raise UpdateError(f"unsupported version: {value}")
    return tuple(int(part) for part in match.groups())  # type: ignore[return-value]


def is_product_bundle(tarball: Path) -> bool:
    """True only for a Wyrmwood product bundle, never the PyPI sdist.

    The sdist shares the legacy wyrmwood-<version>.tar.gz name but has no
    ``packages/`` tree, so content is the only reliable discriminator.
    """
    try:
        with tarfile.open(tarball, "r:gz") as archive:
            for member in archive:
                name = member.name[2:] if member.name.startswith("./") else member.name
                if name.startswith("packages/wyrm-common/"):
                    return True
    except (OSError, tarfile.TarError):
        return False
    return False


def _candidate_from_tarball(tarball: Path) -> Release | None:
    match = RELEASE_RE.fullmatch(tarball.name)
    if not match:
        return None
    sums = tarball.with_name("SHA256SUMS")
    signature = tarball.with_name("SHA256SUMS.sig")
    if not (sums.is_file() and signature.is_file()):
        return None
    if _manifest_hash(sums, tarball.name) is None:
        return None
    if not is_product_bundle(tarball):
        return None
    return Release(match.group(1), tarball, sums, signature)


def _candidate_dirs() -> list[Path]:
    dirs = list(DEFAULT_UPDATE_DIRS) + [Path.cwd() / "dist", Path.cwd()]
    for root in MEDIA_ROOTS:
        if not root.is_dir():
            continue
        for pattern in ("*/*/", "*/"):
            for name in ("wyrm-*.tar.gz", "wyrmwood-*.tar.gz"):
                dirs.extend(path.parent for path in root.glob(pattern + name))
    seen: set[Path] = set()
    unique: list[Path] = []
    for directory in dirs:
        try:
            resolved = directory.resolve()
        except OSError:
            continue
        if resolved in seen or not resolved.is_dir():
            continue
        seen.add(resolved)
        unique.append(resolved)
    return unique


def _prefer(candidate: Release, current: Release) -> bool:
    """Prefer the wyrm- product name; otherwise the newest file."""
    new_name = candidate.tarball.name.startswith("wyrm-")
    old_name = current.tarball.name.startswith("wyrm-")
    if new_name != old_name:
        return new_name
    return candidate.tarball.stat().st_mtime > current.tarball.stat().st_mtime


def discover(explicit: Path | None = None) -> list[Release]:
    """Return signed release candidates, newest first."""
    if explicit is not None:
        tarball = explicit.expanduser()
        candidate = _candidate_from_tarball(tarball)
        if candidate is None:
            hint = ""
            if RELEASE_RE.fullmatch(tarball.name) and not is_product_bundle(tarball):
                hint = (
                    " (this looks like the PyPI sdist; use the product "
                    "bundle wyrm-<version>.tar.gz)"
                )
            raise UpdateError(
                f"{tarball} is not a signed release; SHA256SUMS and "
                f"SHA256SUMS.sig must sit next to wyrm-<version>.tar.gz{hint}"
            )
        return [candidate]
    releases: dict[str, Release] = {}
    for directory in _candidate_dirs():
        for tarball in sorted(
            {
                *directory.glob("wyrm-*.tar.gz"),
                *directory.glob("wyrmwood-*.tar.gz"),
            }
        ):
            candidate = _candidate_from_tarball(tarball)
            if candidate is None:
                continue
            current = releases.get(candidate.version)
            if current is None or _prefer(candidate, current):
                releases[candidate.version] = candidate
    return sorted(releases.values(), key=lambda item: _version_tuple(item.version), reverse=True)


def newest(releases: list[Release]) -> Release | None:
    return releases[0] if releases else None


def find_pubkey(explicit: Path | None = None) -> Path:
    """Return the pinned key, or an explicitly supplied key.

    Never fall back to a key in the current directory or repository: a root
    update must not trust a key that happens to sit next to an untrusted
    release. The bootstrap/operator path may pass --pubkey explicitly.
    """
    for candidate in (explicit, DEFAULT_PUBKEY):
        if candidate is not None and candidate.is_file():
            return candidate
    raise UpdateError(
        "no trusted release key found; install a signed Wyrmwood package or "
        "place wyrm-release-ed25519.pub in /etc/wyrm/ (advanced: --pubkey)"
    )


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _manifest_hash(sums: Path, name: str) -> str | None:
    for line in sums.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1] == name:
            return parts[0]
    return None


def verify(release: Release, pubkey: Path) -> None:
    """Verify the Ed25519 manifest and the exact tarball hash."""
    if not shutil.which("openssl"):
        raise UpdateError("openssl is required to verify the update")
    proc = subprocess.run(
        [
            "openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
            "-inkey", str(pubkey), "-in", str(release.sums),
            "-sigfile", str(release.signature),
        ],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise UpdateError("release signature verification failed")
    expected = _manifest_hash(release.sums, release.tarball.name)
    if expected is None:
        raise UpdateError(f"{release.tarball.name} is not covered by SHA256SUMS")
    actual = _sha256(release.tarball)
    if actual.lower() != expected.lower():
        raise UpdateError("release tarball checksum does not match SHA256SUMS")
    mldsa_sig = release.directory / "SHA256SUMS.mldsa.sig"
    mldsa_pub = DEFAULT_MLDSA_PUBKEY

    def _present(path: Path) -> bool:
        try:
            return path.is_file()
        except OSError:
            return False

    mldsa_pub_ok = _present(mldsa_pub)
    mldsa_sig_ok = _present(mldsa_sig)
    if mldsa_pub_ok and not mldsa_sig_ok:
        raise UpdateError(
            "the ML-DSA key is pinned but this release has no ML-DSA signature"
        )
    if mldsa_sig_ok and not mldsa_pub_ok:
        raise UpdateError(
            "this release has an ML-DSA signature but no pinned ML-DSA key"
        )
    if mldsa_sig_ok and mldsa_pub_ok:
        proc = subprocess.run(
            [
                "openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
                "-inkey", str(mldsa_pub), "-in", str(release.sums),
                "-sigfile", str(mldsa_sig),
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise UpdateError("post-quantum release signature verification failed")


def installed_mismatches() -> list[str]:
    """Component distributions that are missing from the install.

    Components patch independently of the product train, so versions are
    reported, not compared against a single constant.
    """
    from importlib.metadata import PackageNotFoundError, version

    problems: list[str] = []
    for name in (
        "wyrm-common",
        "wyrm-ids",
        "wyrm-vpn",
        "wyrm-pot",
        "wyrm-canary",
        "wyrm-uplink",
        "wyrmwood",
        "wyrmtap",
    ):
        try:
            version(name)
        except PackageNotFoundError:
            problems.append(f"{name} missing")
    return problems


def check(explicit: Path | None = None, pubkey: Path | None = None) -> Release | None:
    """Return the newest release newer than the install, or a same-version repair."""
    candidates = discover(explicit)
    current = _version_tuple(PRODUCT_VERSION)
    problems = installed_mismatches()
    for release in candidates:
        candidate = _version_tuple(release.version)
        if candidate < current:
            continue
        if candidate == current and not problems:
            continue
        verify(release, find_pubkey(pubkey))
        return release
    return None


def _stage(release: Release) -> tuple[Release, Path]:
    """Copy a candidate into a root-only directory before verification/use.

    This closes the verify/extract TOCTOU window when the release was found in
    a user-writable directory such as a USB mount or the current directory.
    """
    directory = Path(tempfile.mkdtemp(prefix="wyrm-update-stage-"))
    directory.chmod(0o700)
    try:
        for path in (release.tarball, release.sums, release.signature):
            target = directory / path.name
            shutil.copyfile(path, target)
            target.chmod(0o600)
        mldsa = release.directory / "SHA256SUMS.mldsa.sig"
        if mldsa.is_file():
            target = directory / mldsa.name
            shutil.copyfile(mldsa, target)
            target.chmod(0o600)
        return Release(
            release.version,
            directory / release.tarball.name,
            directory / "SHA256SUMS",
            directory / "SHA256SUMS.sig",
        ), directory
    except Exception:
        shutil.rmtree(directory, ignore_errors=True)
        raise


def _deploy_script(release: Release) -> Path:
    temporary = Path(tempfile.mkdtemp(prefix="wyrm-update-"))
    with tarfile.open(release.tarball, "r:gz") as archive:
        member = next(
            (
                item
                for item in archive.getmembers()
                if item.name.endswith("packaging/deploy-host.sh")
            ),
            None,
        )
        if member is None or not member.isfile():
            raise UpdateError(
                "this release does not contain the deploy helper; "
                "run the signed bootstrap once (deploy-host.sh or the .deb)"
            )
        source = archive.extractfile(member)
        if source is None:
            raise UpdateError("cannot read the deploy helper from the release")
        target = temporary / "deploy-host.sh"
        target.write_bytes(source.read())
        target.chmod(0o700)
    return target


def run_update(
    *,
    explicit: Path | None = None,
    pubkey: Path | None = None,
    check_only: bool = False,
    dry_run: bool = False,
) -> int:
    release = check(explicit, pubkey)
    if release is None:
        print(
            f"wyrm: no newer signed release found (installed {PRODUCT_VERSION}); "
            "checked local update locations only"
        )
        return 0
    if check_only:
        print(f"update available: {release.version} (installed {PRODUCT_VERSION})")
        return 0
    if dry_run:
        print(f"verified {release.version}; would install {release.tarball}")
        return 0
    if os.geteuid() != 0:
        raise UpdateError("updates need root; run: sudo wyrm update")
    trusted = find_pubkey(pubkey)
    staged, stage_dir = _stage(release)
    script = _deploy_script(staged)
    problems = installed_mismatches()
    repair = f" (repair: {', '.join(problems)})" if problems else ""
    print(f"installing {release.version} (installed {PRODUCT_VERSION}){repair}")
    try:
        verify(staged, trusted)
        proc = subprocess.run(
            [
                "bash", str(script), "--release", str(staged.tarball),
                "--verify-openssl", str(trusted),
            ]
        )
        return proc.returncode
    finally:
        shutil.rmtree(script.parent, ignore_errors=True)
        shutil.rmtree(stage_dir, ignore_errors=True)
