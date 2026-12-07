#!/usr/bin/env bash
# Build and sign a Wyrmwood release tarball (minisign + OpenSSL).
#
# The secret keys never touch a networked machine in an airtight build: run
# this on the offline signing host and copy the artifacts + signatures to the
# deployment point. Deploy hosts verify with scripts/deploy-host.sh
# --release <tarball> --verify <minisign.pub>
# --verify-openssl <wyrm-release-ed25519.pub>.
#
# Signature chain (minisign remains the compatibility trust anchor):
#   - wyrmwood-<version>.tar.gz.minisig + SHA256SUMS.minisig: minisign
#   - SHA256SUMS.sig: Ed25519 via OpenSSL (required when the key is present)
#   - SHA256SUMS.mldsa.sig: optional ML-DSA-65 via OpenSSL (post-quantum)
#
# Key custody (offline model):
#   - the minisign secret key lives on the offline Lexar drive
#     (wyrm-secrets/, 0700); it must be mode 0600, inside a 0700 directory,
#     outside the repository
#   - the OpenSSL private keys sit next to it in the same 0700 directory:
#     wyrm-release-ed25519.pem (required) and wyrm-release-mldsa.pem
#     (optional), each with a matching .pub alongside. The encrypted PEM keys
#     use the same passphrase as the minisign key.
#   - the public minisign key next to the secret key must match
#     packaging/deploy-minisign.pub
#   - the passphrase is read from WYRM_SIGN_PASS_FILE (the offline copy on the
#     drive), or a sealed systemd-creds --user credential (WYRM_SIGN_CRED,
#     default file ~/.config/wyrm-signing/passphrase.cred), or entered
#     interactively for minisign. OpenSSL signing requires one of the
#     non-interactive sources (WYRM_SIGN_PASS_FILE or WYRM_SIGN_CRED); the
#     passphrase is never exported or left plaintext on this host.
#
# Usage:
#   WYRM_SIGN_PASS_FILE=/mnt/lexar-offline/wyrm-secrets/passphrase \
#     scripts/release.sh /mnt/lexar-offline/wyrm-secrets/wyrm-release.key
# Outputs:
#   dist/wyrmwood-<version>.tar.gz (+ .minisig)
#   dist/SHA256SUMS + .minisig (minisign), .sig (Ed25519), optional .mldsa.sig
# The tarball is product-only: no research/, tests/, docs/, or scripts/.
set -euo pipefail

SECRET_KEY="${1:?usage: scripts/release.sh <minisign-secret-key>}"
SRC_REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST="$SRC_REPO/dist"

if ! command -v minisign >/dev/null 2>&1; then
  echo "release: minisign is required (apt install minisign)" >&2
  exit 1
fi
if ! git -C "$SRC_REPO" diff --quiet --exit-code; then
  echo "release: working tree is dirty; commit or stash first" >&2
  exit 1
fi

# --- key custody preflight --------------------------------------------------
KEY_ABS="$(cd "$(dirname "$SECRET_KEY")" && pwd)/$(basename "$SECRET_KEY")"
KEY_DIR="$(dirname "$KEY_ABS")"
[ -f "$KEY_ABS" ] || { echo "release: secret key not found: $KEY_ABS" >&2; exit 1; }
[ "$(stat -c %a "$KEY_ABS" 2>/dev/null || echo 0)" = "600" ] || {
  echo "release: secret key must be mode 0600: $KEY_ABS" >&2
  exit 1
}
[ "$(stat -c %a "$KEY_DIR" 2>/dev/null || echo 0)" = "700" ] || {
  echo "release: key directory must be mode 0700: $KEY_DIR" >&2
  exit 1
}
case "$KEY_ABS" in
  "$SRC_REPO"/*)
    echo "release: the secret key must not live inside the repository" >&2
    exit 1
    ;;
esac
for pub in "$KEY_ABS.pub" "$KEY_DIR/wyrm-release.pub"; do
  [ -f "$pub" ] || continue
  cmp -s "$pub" "$SRC_REPO/packaging/deploy-minisign.pub" || {
    echo "release: public key does not match packaging/deploy-minisign.pub: $pub" >&2
    exit 1
  }
  break
done

# --- passphrase via the offline passphrase file, a sealed user credential,
# --- or an interactive prompt ------------------------------------------------
PASS_FILE=""
if [ -z "$PASS_FILE" ] && [ -n "${WYRM_SIGN_PASS_FILE:-}" ]; then
  [ -f "$WYRM_SIGN_PASS_FILE" ] || {
    echo "release: passphrase file not found: $WYRM_SIGN_PASS_FILE" >&2
    exit 1
  }
  [ "$(stat -c %a "$WYRM_SIGN_PASS_FILE" 2>/dev/null || echo 0)" = "600" ] || {
    echo "release: passphrase file must be mode 0600: $WYRM_SIGN_PASS_FILE" >&2
    exit 1
  }
  PASS_FILE="$(mktemp /tmp/wyrm-minisign-pass.XXXXXX)"
  chmod 600 "$PASS_FILE"
  cp "$WYRM_SIGN_PASS_FILE" "$PASS_FILE"
fi
if [ -z "$PASS_FILE" ] && [ -n "${WYRM_SIGN_CRED:-}" ]; then
  CRED_FILE="${WYRM_SIGN_CRED_FILE:-$HOME/.config/wyrm-signing/passphrase.cred}"
  if command -v systemd-creds >/dev/null 2>&1 && [ -f "$CRED_FILE" ]; then
    PASS_FILE="$(mktemp /tmp/wyrm-minisign-pass.XXXXXX)"
    chmod 600 "$PASS_FILE"
    if ! systemd-creds --user decrypt --no-ask-password \
      --name="$WYRM_SIGN_CRED" "$CRED_FILE" - > "$PASS_FILE" 2>/dev/null; then
      echo "release: cannot decrypt the signing passphrase credential" >&2
      rm -f "$PASS_FILE"
      exit 1
    fi
  else
    echo "release: WYRM_SIGN_CRED set but the credential is unavailable" >&2
    exit 1
  fi
fi
trap 'rm -f "${PASS_FILE:-}"' EXIT

VERSION="$(python3 -c "import tomllib,sys; print(tomllib.load(open('$SRC_REPO/pyproject.toml','rb'))['project']['version'])")"
REF="$(git -C "$SRC_REPO" rev-parse HEAD)"
mkdir -p "$DIST"
OUT="$DIST/wyrmwood-$VERSION.tar.gz"

git -C "$SRC_REPO" archive --format=tar --prefix="wyrmwood-$VERSION/" "$REF" \
  -- pyproject.toml README.md LICENSE MANIFEST.in packaging \
  ':(exclude)packaging/deb' src \
  | gzip -n > "$OUT"

sign_file() {
  local file="$1"
  if [ -n "$PASS_FILE" ]; then
    if ! command -v expect >/dev/null 2>&1; then
      echo "release: expect is required to sign non-interactively with minisign 0.12" >&2
      exit 1
    fi
    export MINISIGN_SECRET="$KEY_ABS" MINISIGN_MESSAGE="$file" PASS_FILE
    expect <<'EOF'
set timeout 120
log_user 0
set fp [open $env(PASS_FILE) r]
set PASS [gets $fp]
close $fp
spawn minisign -S -s $env(MINISIGN_SECRET) -m $env(MINISIGN_MESSAGE)
expect "Password:"
send -- "$PASS\r"
expect eof
log_user 1
catch wait result
exit [lindex $result 3]
EOF
  else
    minisign -S -s "$KEY_ABS" -m "$file"
  fi
}

sign_file "$OUT"

# A signed manifest covers the convenience .deb/wheel/sdist too. Build those
# artifacts before this script if you want them included.
rm -f "$DIST/SHA256SUMS" "$DIST/SHA256SUMS.minisig" \
  "$DIST/SHA256SUMS.sig" "$DIST/SHA256SUMS.mldsa.sig"
(
  cd "$DIST"
  files=()
  for file in \
    "wyrmwood-$VERSION.tar.gz" \
    "wyrmwood_${VERSION}_all.deb" \
    "wyrm-${VERSION}-py3-none-any.whl" \
    "wyrm-${VERSION}.tar.gz" \
    "wyrmwood-$VERSION-image-attestation.json"; do
    [ -f "$file" ] && files+=("$file")
  done
  if [ "${#files[@]}" -gt 0 ]; then
    sha256sum "${files[@]}" > SHA256SUMS
    sign_file "$DIST/SHA256SUMS"
  fi
)

# --- OpenSSL dual signatures (Ed25519 required, ML-DSA-65 optional) --------
# The PEM private keys live beside the minisign key on the offline drive and
# use the same passphrase. Missing OpenSSL keys only downgrade to minisign-only
# with a warning; a signing or local verification failure aborts the release.
ED25519_KEY="$KEY_DIR/wyrm-release-ed25519.pem"
ED25519_PUB="$KEY_DIR/wyrm-release-ed25519.pub"
MLDSA_KEY="$KEY_DIR/wyrm-release-mldsa.pem"
MLDSA_PUB="$KEY_DIR/wyrm-release-mldsa.pub"
OPENSSL_KEY_FOUND=0

if [ -f "$ED25519_KEY" ] || [ -f "$MLDSA_KEY" ]; then
  OPENSSL_KEY_FOUND=1
  if ! command -v openssl >/dev/null 2>&1; then
    echo "release: OpenSSL signing keys found but openssl is not installed" >&2
    exit 1
  fi
  if [ -z "$PASS_FILE" ]; then
    echo "release: OpenSSL signing requires WYRM_SIGN_PASS_FILE or WYRM_SIGN_CRED" >&2
    exit 1
  fi
  if [ ! -f "$DIST/SHA256SUMS" ]; then
    echo "release: SHA256SUMS not found; cannot OpenSSL-sign the release" >&2
    exit 1
  fi
fi

if [ -f "$ED25519_KEY" ]; then
  echo "release: signing SHA256SUMS with Ed25519 (OpenSSL)"
  openssl pkeyutl -sign -rawin -in "$DIST/SHA256SUMS" -inkey "$ED25519_KEY" -passin "file:$PASS_FILE" -out "$DIST/SHA256SUMS.sig"
  if [ -f "$ED25519_PUB" ]; then
    openssl pkeyutl -verify -rawin -pubin -inkey "$ED25519_PUB" -in "$DIST/SHA256SUMS" -sigfile "$DIST/SHA256SUMS.sig"
  else
    echo "release: warning: $ED25519_PUB not found; Ed25519 signature not verified locally" >&2
  fi
fi

if [ -f "$MLDSA_KEY" ]; then
  if openssl pkeyutl -help 2>&1 | grep -q -- '-rawin'; then
    echo "release: signing SHA256SUMS with ML-DSA-65 (OpenSSL)"
    openssl pkeyutl -sign -rawin -in "$DIST/SHA256SUMS" -inkey "$MLDSA_KEY" -passin "file:$PASS_FILE" -out "$DIST/SHA256SUMS.mldsa.sig"
    if [ -f "$MLDSA_PUB" ]; then
      openssl pkeyutl -verify -rawin -pubin -inkey "$MLDSA_PUB" -in "$DIST/SHA256SUMS" -sigfile "$DIST/SHA256SUMS.mldsa.sig"
    else
      echo "release: warning: $MLDSA_PUB not found; ML-DSA signature not verified locally" >&2
    fi
  else
    echo "release: warning: openssl pkeyutl -rawin is unavailable; skipping optional ML-DSA-65 signature" >&2
  fi
fi

if [ "$OPENSSL_KEY_FOUND" = 0 ]; then
  echo "release: openssl signing keys not found; minisign only" >&2
fi

cat <<EOF
release:
  version:  $VERSION
  commit:   $REF
  tarball:  $OUT
  signature: $OUT.minisig
  checksums: $DIST/SHA256SUMS
  checksum signature: $DIST/SHA256SUMS.minisig
  deploy:   sudo bash scripts/deploy-host.sh --release $OUT --verify <minisign-public-key> --verify-openssl <ed25519-public-key>
EOF
if [ -f "$DIST/SHA256SUMS.sig" ]; then
  echo "  ed25519 signature: $DIST/SHA256SUMS.sig"
fi
if [ -f "$DIST/SHA256SUMS.mldsa.sig" ]; then
  echo "  mldsa signature:   $DIST/SHA256SUMS.mldsa.sig"
fi
