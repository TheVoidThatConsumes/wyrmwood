#!/usr/bin/env bash
# Build and sign a Wyrmwood release tarball (minisign).
#
# The secret key never touches a networked machine in an airtight build: run
# this on the offline signing host and copy the artifacts + .minisig files to
# the deployment point. Deploy hosts verify with scripts/deploy-host.sh
# --release <tarball> --verify <minisign.pub>.
#
# Usage:
#   scripts/release.sh <secret-key-file>
# Outputs:
#   dist/wyrmwood-<version>.tar.gz
#   dist/wyrmwood-<version>.tar.gz.minisig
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

VERSION="$(python3 -c "import tomllib,sys; print(tomllib.load(open('$SRC_REPO/pyproject.toml','rb'))['project']['version'])")"
REF="$(git -C "$SRC_REPO" rev-parse HEAD)"
mkdir -p "$DIST"
OUT="$DIST/wyrmwood-$VERSION.tar.gz"

git -C "$SRC_REPO" archive --format=tar --prefix="wyrmwood-$VERSION/" "$REF" \
  -- pyproject.toml README.md LICENSE MANIFEST.in packaging src \
  | gzip -n > "$OUT"

sign_file() {
  local file="$1"
  if [ -n "${MINISIGN_PASSWORD:-}" ]; then
    if ! command -v expect >/dev/null 2>&1; then
      echo "release: expect is required to sign non-interactively with minisign 0.12" >&2
      exit 1
    fi
    export MINISIGN_SECRET="$SECRET_KEY" MINISIGN_MESSAGE="$file" MINISIGN_PASSWORD
    expect <<'EOF'
set timeout 120
log_user 0
spawn minisign -S -s $env(MINISIGN_SECRET) -m $env(MINISIGN_MESSAGE)
expect "Password:"
send -- "$env(MINISIGN_PASSWORD)\r"
expect eof
log_user 1
catch wait result
exit [lindex $result 3]
EOF
  else
    minisign -S -s "$SECRET_KEY" -m "$file"
  fi
}

sign_file "$OUT"

# A signed manifest covers the convenience .deb/wheel/sdist too.  Build
# those artifacts before this script if you want them included.
(
  cd "$DIST"
  files=()
  for file in \
    "wyrmwood-$VERSION.tar.gz" \
    "wyrmwood_${VERSION}_all.deb" \
    "wyrm-${VERSION}-py3-none-any.whl" \
    "wyrm-${VERSION}.tar.gz"; do
    [ -f "$file" ] && files+=("$file")
  done
  if [ "${#files[@]}" -gt 0 ]; then
    sha256sum "${files[@]}" > SHA256SUMS
    sign_file "$DIST/SHA256SUMS"
  fi
)

cat <<EOF
release:
  version:  $VERSION
  commit:   $REF
  tarball:  $OUT
  signature: $OUT.minisig
  checksums: $DIST/SHA256SUMS
  checksum signature: $DIST/SHA256SUMS.minisig
  deploy:   sudo bash scripts/deploy-host.sh --release $OUT --verify <public-key-file>
EOF
