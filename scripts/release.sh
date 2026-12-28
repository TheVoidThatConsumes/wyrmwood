#!/usr/bin/env bash
# Build and sign a Wyrmwood release (OpenSSL Ed25519 + ML-DSA-65).
#
# New releases no longer produce minisign signatures. The minisign public key
# remains in the repository only to verify <= 0.2.x artifacts during the
# transition.
#
# Usage:
#   WYRM_SIGN_PASS_FILE=/path/passphrase scripts/release.sh [KEY_DIR]
#
# KEY_DIR is the first argument or $WYRM_KEY_DIR. A file path is accepted for
# backward compatibility and its directory is used.
#
# Key custody (offline model, directory 0700, private keys 0600):
#   - wyrm-release-ed25519.pem + .pub (required)
#   - wyrm-release-mldsa.pem + .pub (optional, post-quantum)
#   - the public keys must match packaging/wyrm-release-ed25519.pub and
#     packaging/wyrm-release-mldsa.pub
#   - the passphrase comes from WYRM_SIGN_PASS_FILE or a sealed
#     systemd-creds --user credential (WYRM_SIGN_CRED); it is never exported
#
# Outputs:
#   dist/wyrm-<version>.tar.gz
#   dist/SHA256SUMS
#   dist/SHA256SUMS.sig          (Ed25519, OpenSSL, required)
#   dist/SHA256SUMS.mldsa.sig    (ML-DSA-65, optional)
# The tarball is product-only: no research/, tests/, docs/, or scripts/.
set -euo pipefail

KEY_ARG="${1:-${WYRM_KEY_DIR:-}}"
if [ -z "$KEY_ARG" ]; then
  echo "release: pass the signing key directory or set WYRM_KEY_DIR" >&2
  exit 2
fi
SRC_REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="$SRC_REPO/dist"

if [ -n "$(git -C "$SRC_REPO" status --porcelain)" ]; then
  echo "release: working tree is dirty (staged, unstaged or untracked); commit first" >&2
  exit 1
fi
if ! command -v openssl >/dev/null 2>&1; then
  echo "release: openssl is required" >&2
  exit 1
fi

# --- key custody preflight --------------------------------------------------
if [ -d "$KEY_ARG" ]; then
  KEY_DIR="$(cd "$KEY_ARG" && pwd)"
else
  KEY_DIR="$(cd "$(dirname "$KEY_ARG")" && pwd)"
fi
case "$KEY_DIR" in
  "$SRC_REPO"|"$SRC_REPO"/*)
    echo "release: the signing keys must not live inside the repository" >&2
    exit 1
    ;;
esac
[ "$(stat -c %a "$KEY_DIR" 2>/dev/null || echo 0)" = "700" ] || {
  echo "release: key directory must be mode 0700: $KEY_DIR" >&2
  exit 1
}

ED_KEY="$KEY_DIR/wyrm-release-ed25519.pem"
ED_PUB="$KEY_DIR/wyrm-release-ed25519.pub"
ML_KEY="$KEY_DIR/wyrm-release-mldsa.pem"
ML_PUB="$KEY_DIR/wyrm-release-mldsa.pub"

for key in "$ED_KEY" "$ML_KEY"; do
  [ -f "$key" ] || continue
  [ "$(stat -c %a "$key" 2>/dev/null || echo 0)" = "600" ] || {
    echo "release: private key must be mode 0600: $key" >&2
    exit 1
  }
done
[ -f "$ED_KEY" ] || {
  echo "release: Ed25519 key not found: $ED_KEY" >&2
  exit 1
}
[ -f "$ED_PUB" ] || {
  echo "release: Ed25519 public key not found: $ED_PUB" >&2
  exit 1
}
cmp -s "$ED_PUB" "$SRC_REPO/packaging/wyrm-release-ed25519.pub" || {
  echo "release: public key does not match packaging/wyrm-release-ed25519.pub: $ED_PUB" >&2
  exit 1
}
if [ -f "$ML_KEY" ]; then
  [ -f "$ML_PUB" ] || {
    echo "release: ML-DSA public key not found: $ML_PUB" >&2
    exit 1
  }
  cmp -s "$ML_PUB" "$SRC_REPO/packaging/wyrm-release-mldsa.pub" || {
    echo "release: public key does not match packaging/wyrm-release-mldsa.pub: $ML_PUB" >&2
    exit 1
  }
fi

# --- passphrase -------------------------------------------------------------
PASS_FILE=""
PASS_TEMP=""
trap 'if [ -n "${PASS_TEMP:-}" ]; then rm -f "$PASS_TEMP"; fi; if [ -n "${STAGE:-}" ]; then rm -rf "$STAGE"; fi' EXIT
if [ -n "${WYRM_SIGN_PASS_FILE:-}" ]; then
  [ -f "$WYRM_SIGN_PASS_FILE" ] || {
    echo "release: passphrase file not found: $WYRM_SIGN_PASS_FILE" >&2
    exit 1
  }
  [ "$(stat -c %a "$WYRM_SIGN_PASS_FILE" 2>/dev/null || echo 0)" = "600" ] || {
    echo "release: passphrase file must be mode 0600: $WYRM_SIGN_PASS_FILE" >&2
    exit 1
  }
  PASS_FILE="$WYRM_SIGN_PASS_FILE"
elif [ -n "${WYRM_SIGN_CRED:-}" ]; then
  CRED_FILE="${WYRM_SIGN_CRED_FILE:-$HOME/.config/wyrm-signing/passphrase.cred}"
  if command -v systemd-creds >/dev/null 2>&1 && [ -f "$CRED_FILE" ]; then
    PASS_TEMP="$(mktemp /tmp/wyrm-sign-pass.XXXXXX)"
    chmod 600 "$PASS_TEMP"
    if ! systemd-creds --user decrypt --no-ask-password \
      --name="$WYRM_SIGN_CRED" "$CRED_FILE" - > "$PASS_TEMP" 2>/dev/null; then
      echo "release: cannot decrypt the signing passphrase credential" >&2
      exit 1
    fi
    PASS_FILE="$PASS_TEMP"
  else
    echo "release: WYRM_SIGN_CRED set but the credential is unavailable" >&2
    exit 1
  fi
else
  echo "release: OpenSSL signing requires WYRM_SIGN_PASS_FILE or WYRM_SIGN_CRED" >&2
  exit 1
fi

# Read the version from HEAD, the same revision the tarball is built from.
VERSION="$(git -C "$SRC_REPO" show HEAD:pyproject.toml \
  | python3 -c 'import sys,tomllib; print(tomllib.load(sys.stdin.buffer)["project"]["version"])')"
REF="$(git -C "$SRC_REPO" rev-parse HEAD)"
mkdir -p "$DIST"
OUT="$DIST/wyrm-$VERSION.tar.gz"

STAGE="$(mktemp -d /tmp/wyrm-release.XXXXXX)"
git -C "$SRC_REPO" archive --format=tar "$REF" \
  -- pyproject.toml README.md README-pypi.md upgrade LICENSE NOTICE SUPPORT.md SECURITY.md TRADEMARK.md MANIFEST.in \
  requirements.lock requirements-hashes.txt packaging ':(exclude)packaging/deb' packages | tar -x -C "$STAGE"
if [ -d "$DIST/wheelhouse" ]; then
  cp -a "$DIST/wheelhouse" "$STAGE/wheelhouse"
fi
tar --sort=name --mtime='UTC 1970-01-01' --owner=0 --group=0 --numeric-owner \
  -C "$STAGE" -cf - . | gzip -n > "$OUT"

# Generate deterministic SBOMs before hashing so every signed release includes
# them even when the operator did not pre-build them.
python3 "$SRC_REPO/scripts/sbom.py" --format spdx --output "$DIST/wyrmwood-${VERSION}.spdx.json"
python3 "$SRC_REPO/scripts/sbom.py" --format cyclonedx --output "$DIST/wyrmwood-${VERSION}.cdx.json"

# A signed manifest covers the tarball and convenience artifacts. Build,
# verify and sign a temporary manifest first: a failure must never destroy
# the previous good one.
SUMS_TMP="$DIST/SHA256SUMS.new"
SIG_TMP="$DIST/SHA256SUMS.sig.new"
ML_TMP="$DIST/SHA256SUMS.mldsa.sig.new"
rm -f "$SUMS_TMP" "$SIG_TMP" "$ML_TMP"
(
  cd "$DIST"
  files=()
  add() {
    if [ -f "$1" ]; then
      files+=("$1")
    else
      echo "release: missing artifact: $1" >&2
      return 1
    fi
  }
  add "wyrm-$VERSION.tar.gz"
  add "wyrmwood_${VERSION}_all.deb"
  add "wyrmwood-$VERSION-image-attestation.json"
  add "wyrmwood-$VERSION-image-attestation.json.sig"
  add "wyrmwood-$VERSION.spdx.json"
  add "wyrmwood-$VERSION.cdx.json"
  # Every workspace distribution: the meta-package and each component.
  while IFS= read -r project; do
    read -r name version < <(python3 - "$project" <<'PYEOF'
import sys, tomllib
project = tomllib.load(open(sys.argv[1], "rb"))["project"]
print(project["name"], project["version"])
PYEOF
)
    normalized="${name//-/_}"
    add "${normalized}-${version}-py3-none-any.whl"
    add "${normalized}-${version}.tar.gz"
  done < <(
    printf '%s\n' "$SRC_REPO/pyproject.toml"
    find "$SRC_REPO/packages" -name pyproject.toml | sort
  )
  sha256sum "${files[@]}" > "$(basename "$SUMS_TMP")"
)
( cd "$DIST" && sha256sum -c "$(basename "$SUMS_TMP")" >/dev/null )

# --- OpenSSL Ed25519 (required) and ML-DSA-65 (optional) --------------------
echo "release: signing SHA256SUMS with Ed25519 (OpenSSL)"
openssl pkeyutl -sign -rawin -in "$SUMS_TMP" -inkey "$ED_KEY" \
  -passin "file:$PASS_FILE" -out "$SIG_TMP"
openssl pkeyutl -verify -rawin -pubin -inkey "$ED_PUB" \
  -in "$SUMS_TMP" -sigfile "$SIG_TMP"

if [ -f "$ML_KEY" ]; then
  _pkeyutl_help="$(openssl pkeyutl -help 2>&1 || true)"
  if printf '%s' "$_pkeyutl_help" | grep -q -- '-rawin'; then
    echo "release: signing SHA256SUMS with ML-DSA-65 (OpenSSL)"
    openssl pkeyutl -sign -rawin -in "$SUMS_TMP" -inkey "$ML_KEY" \
      -passin "file:$PASS_FILE" -out "$ML_TMP"
    openssl pkeyutl -verify -rawin -pubin -inkey "$ML_PUB" \
      -in "$SUMS_TMP" -sigfile "$ML_TMP"
  else
    echo "release: warning: openssl pkeyutl -rawin is unavailable; skipping optional ML-DSA-65 signature" >&2
  fi
fi

# Publish the new manifest only after every signature verified.
mv "$SUMS_TMP" "$DIST/SHA256SUMS"
mv "$SIG_TMP" "$DIST/SHA256SUMS.sig"
[ -f "$ML_TMP" ] && mv "$ML_TMP" "$DIST/SHA256SUMS.mldsa.sig"
rm -f "$DIST/SHA256SUMS.minisig" "$OUT.minisig"

cat <<EOF
release:
  version:  $VERSION
  commit:   $REF
  tarball:  $OUT
  checksums: $DIST/SHA256SUMS
  ed25519 signature: $DIST/SHA256SUMS.sig
EOF
if [ -f "$DIST/SHA256SUMS.mldsa.sig" ]; then
  echo "  mldsa signature:   $DIST/SHA256SUMS.mldsa.sig"
fi
cat <<EOF
  update:   sudo wyrm update
  bootstrap: sudo bash packaging/deploy-host.sh   # discovers this release
  legacy:   no new minisign signature; <= 0.2.x still verifies with packaging/deploy-minisign.pub
EOF
