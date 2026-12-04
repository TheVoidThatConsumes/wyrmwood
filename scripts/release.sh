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
#   dist/wyrm-<version>.tar.gz
#   dist/wyrm-<version>.tar.gz.minisig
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
OUT="$DIST/wyrm-$VERSION.tar.gz"

git -C "$SRC_REPO" archive --format=tar --prefix="wyrm-$VERSION/" "$REF" \
  | gzip -n > "$OUT"

minisign -S -s "$SECRET_KEY" -m "$OUT" ${MINISIGN_PASSWORD:+-p "$MINISIGN_PASSWORD"}

cat <<EOF
release:
  version:  $VERSION
  commit:   $REF
  tarball:  $OUT
  signature: $OUT.minisig
  deploy:   sudo bash scripts/deploy-host.sh --release $OUT --verify <public-key-file>
EOF
