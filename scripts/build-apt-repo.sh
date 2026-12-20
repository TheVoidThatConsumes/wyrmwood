#!/usr/bin/env bash
# Build or refresh a signed APT repository from Wyrmwood .deb files.
#
# Usage: scripts/build-apt-repo.sh OUTPUT_DIR [DEB...]
#
# Existing .deb files under OUTPUT_DIR/pool are kept, so each publish retains
# older versions for apt to resolve. The resulting tree is a standard Debian
# archive that any static web server (GitHub Pages included) can host:
#
#   OUTPUT_DIR/pool/main/w/wyrmwood/wyrmwood_<version>_all.deb
#   OUTPUT_DIR/dists/<suite>/main/binary-all/Packages{,.gz}
#   OUTPUT_DIR/dists/<suite>/Release
#   OUTPUT_DIR/dists/<suite>/InRelease
#   OUTPUT_DIR/dists/<suite>/Release.gpg
#   OUTPUT_DIR/wyrmwood-archive-keyring.asc
#
# Environment:
#   APT_GPG_KEY             OpenPGP key id/fingerprint used to sign the
#                           Release file (required unless APT_UNSIGNED=1)
#   APT_GPG_PASSPHRASE_FILE  optional passphrase file for the signing key
#   APT_SUITE               suite name (default: stable)
#   APT_COMPONENT           component name (default: main)
#   APT_ORIGIN              Release Origin (default: Wyrmwood)
#   APT_LABEL               Release Label (default: Wyrmwood)
#   APT_DESCRIPTION         Release Description
#   APT_UNSIGNED=1          skip signing (local testing only)
set -euo pipefail

OUT="${1:?usage: $0 OUTPUT_DIR [DEB...]}"
shift

SUITE="${APT_SUITE:-stable}"
COMPONENT="${APT_COMPONENT:-main}"
ORIGIN="${APT_ORIGIN:-Wyrmwood}"
LABEL="${APT_LABEL:-Wyrmwood}"
DESCRIPTION="${APT_DESCRIPTION:-Wyrmwood 802.11 intrusion detection sensor}"

for tool in apt-ftparchive gzip dpkg-deb; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "build-apt-repo: $tool is required" >&2
    exit 1
  fi
done

POOL="$OUT/pool/main/w/wyrmwood"
INDEX="$OUT/dists/$SUITE/$COMPONENT/binary-all"
mkdir -p "$POOL" "$INDEX"

for deb in "$@"; do
  if [ ! -f "$deb" ]; then
    echo "build-apt-repo: not a file: $deb" >&2
    exit 1
  fi
  package="$(dpkg-deb --field "$deb" Package)"
  if [ "$package" != "wyrmwood" ]; then
    echo "build-apt-repo: $deb is '$package', expected wyrmwood" >&2
    exit 1
  fi
  cp -p "$deb" "$POOL/"
done

if [ -z "$(find "$POOL" -maxdepth 1 -name '*.deb' -print -quit)" ]; then
  echo "build-apt-repo: no .deb in $POOL; pass at least one" >&2
  exit 1
fi

echo "indexing $(find "$POOL" -maxdepth 1 -name '*.deb' | wc -l) package(s) into $OUT"
(
  cd "$OUT"
  apt-ftparchive packages pool > "dists/$SUITE/$COMPONENT/binary-all/Packages"
  gzip -9 -n -c "dists/$SUITE/$COMPONENT/binary-all/Packages" \
    > "dists/$SUITE/$COMPONENT/binary-all/Packages.gz"
  apt-ftparchive \
    -o APT::FTPArchive::Release::Origin="$ORIGIN" \
    -o APT::FTPArchive::Release::Label="$LABEL" \
    -o APT::FTPArchive::Release::Suite="$SUITE" \
    -o APT::FTPArchive::Release::Codename="$SUITE" \
    -o APT::FTPArchive::Release::Architectures="all" \
    -o APT::FTPArchive::Release::Components="$COMPONENT" \
    -o APT::FTPArchive::Release::Description="$DESCRIPTION" \
    release "dists/$SUITE" > "dists/$SUITE/Release"
)

if [ "${APT_UNSIGNED:-0}" = "1" ]; then
  rm -f "$OUT/dists/$SUITE/InRelease" "$OUT/dists/$SUITE/Release.gpg"
  echo "warning: repository is unsigned (APT_UNSIGNED=1)" >&2
else
  KEY="${APT_GPG_KEY:?set APT_GPG_KEY (or APT_UNSIGNED=1 for local tests)}"
  if ! gpg --batch --list-secret-keys "$KEY" >/dev/null 2>&1; then
    echo "build-apt-repo: no secret key for $KEY in GNUPGHOME" >&2
    exit 1
  fi
  GPG=(gpg --batch --yes --armor --default-key "$KEY")
  if [ -n "${APT_GPG_PASSPHRASE_FILE:-}" ]; then
    GPG+=(--pinentry-mode loopback --passphrase-file "$APT_GPG_PASSPHRASE_FILE")
  fi
  "${GPG[@]}" --detach-sign -o "$OUT/dists/$SUITE/Release.gpg" \
    "$OUT/dists/$SUITE/Release"
  "${GPG[@]}" --clearsign -o "$OUT/dists/$SUITE/InRelease" \
    "$OUT/dists/$SUITE/Release"
  gpg --batch --armor --export "$KEY" > "$OUT/wyrmwood-archive-keyring.asc"
fi

echo "repository: $OUT"
echo "  suite: $SUITE  component: $COMPONENT"
echo "  install line: deb [signed-by=/etc/apt/keyrings/wyrmwood.asc] <URL> $SUITE $COMPONENT"
