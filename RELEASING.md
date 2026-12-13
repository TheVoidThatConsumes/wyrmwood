# Releasing Wyrmwood

Every release is signed from keys that stay on the offline signing drive:

- **Ed25519 (OpenSSL)** — required, `SHA256SUMS.sig` over the checksum manifest.
- **ML-DSA-65 (post-quantum)** — optional, `SHA256SUMS.mldsa.sig`, FIPS 204.

The signed `SHA256SUMS` manifest is the trust anchor: the tarball, deb, wheel,
sdist and container attestation are checked against it. New releases do not
produce minisign signatures. `packaging/deploy-minisign.pub` is retained only
to verify 0.2.x and older artifacts during the transition.

## One-time setup (offline signing drive)

```bash
# OpenSSL Ed25519 (the public key ships at packaging/wyrm-release-ed25519.pub)
openssl genpkey -algorithm ED25519 -aes-256-cbc \
  -pass file:/mnt/lexar-offline/wyrm-secrets/passphrase \
  -out wyrm-release-ed25519.pem
openssl pkey -in wyrm-release-ed25519.pem \
  -passin file:/mnt/lexar-offline/wyrm-secrets/passphrase \
  -pubout -out wyrm-release-ed25519.pub

# ML-DSA-65 (requires OpenSSL >= 3.5; optional)
openssl genpkey -algorithm ML-DSA-65 -aes-256-cbc \
  -pass file:/mnt/lexar-offline/wyrm-secrets/passphrase \
  -out wyrm-release-mldsa.pem
openssl pkey -in wyrm-release-mldsa.pem \
  -passin file:/mnt/lexar-offline/wyrm-secrets/passphrase \
  -pubout -out wyrm-release-mldsa.pub
```

No minisign key generation is required for new releases. The Ed25519
bootstrap fingerprint is pinned in `packaging/deploy-host.sh` and
`packaging/install.sh` as `WYRM_RELEASE_ED25519_SHA256`; update it as part of a
key rotation.

EdDSA note: Ed25519 and ML-DSA are signed with
`openssl pkeyutl -sign -rawin`; explicit digests (`dgst -sha256`) are rejected
for EdDSA. The release script handles this.

## Building and signing a release

```bash
# clean tree required; KEY_DIR holds the OpenSSL keys (0700, keys 0600).
# The default is /mnt/lexar-offline/wyrm-secrets. A legacy key file path is
# also accepted and its directory is used.
WYRM_SIGN_PASS_FILE=/mnt/lexar-offline/wyrm-secrets/passphrase \
  scripts/release.sh /mnt/lexar-offline/wyrm-secrets

# outputs:
#   dist/wyrmwood-<version>.tar.gz
#   dist/SHA256SUMS
#   dist/SHA256SUMS.sig          (Ed25519, OpenSSL, required)
#   dist/SHA256SUMS.mldsa.sig    (ML-DSA-65, optional)
```

The signed manifest is the trust anchor for the convenience .deb/wheel/sdist
artifacts: build those before running the script to include them.

## Verifying

```bash
# required Ed25519 manifest signature
openssl pkeyutl -verify -rawin -pubin \
  -inkey packaging/wyrm-release-ed25519.pub \
  -in SHA256SUMS -sigfile SHA256SUMS.sig

# optional post-quantum manifest signature
openssl pkeyutl -verify -rawin -pubin \
  -inkey packaging/wyrm-release-mldsa.pub \
  -in SHA256SUMS -sigfile SHA256SUMS.mldsa.sig

sha256sum -c SHA256SUMS

# legacy 0.2.x artifacts only (no new .minisig is produced)
minisign -Vm wyrmwood-<old-version>.tar.gz \
  -x wyrmwood-<old-version>.tar.gz.minisig -p packaging/deploy-minisign.pub
```

## Container image attestation

The container image is bound to its source commit and SBOMs by a signed JSON
attestation. It uses the same offline Ed25519 release key via OpenSSL; there is
no cosign dependency.

```bash
# after the 0.3.0 SBOMs exist (scripts/sbom.py)
docker build -t wyrmwood:0.3.0 .
python3 scripts/container-attestation.py \
  --image wyrmwood:0.3.0 \
  --spdx dist/wyrmwood-0.3.0.spdx.json \
  --cyclonedx dist/wyrmwood-0.3.0.cdx.json \
  --output dist/wyrmwood-0.3.0-image-attestation.json \
  --sign-key /mnt/lexar-offline/wyrm-secrets/wyrm-release-ed25519.pem \
  --pass-file /mnt/lexar-offline/wyrm-secrets/passphrase \
  --public-key packaging/wyrm-release-ed25519.pub
```

The output records the stable image ID, rootfs layer digests, the
`docker save` export hash (export-specific, not reproduced by a later save),
source commit and dirty state, Dockerfile hash, SPDX/CycloneDX hashes, base
image and signing metadata. `--sign-key` is required for a releasable artifact; without it the
document is written with `"status": "unsigned"` and must not be published.

```bash
python3 scripts/container-attestation.py --verify \
  --attestation dist/wyrmwood-0.3.0-image-attestation.json \
  --signature dist/wyrmwood-0.3.0-image-attestation.json.sig \
  --public-key packaging/wyrm-release-ed25519.pub
```

The release manifest includes the attestation JSON when it is present. Verify the image id locally with
`docker image inspect --format '{{.Id}}' wyrmwood:0.3.0`; a signed attestation
is only valid for the image id and layer digests it records.

## Publishing and deploying

```bash
gh release create v<version> \
  dist/wyrmwood_<version>_all.deb \
  dist/wyrmwood-<version>-py3-none-any.whl \
  dist/wyrmwood-<version>.tar.gz \
  dist/wyrmwood-<version>.tar.gz \
  dist/wyrmwood-<version>-image-attestation.json \
  dist/wyrmwood-<version>-image-attestation.json.sig \
  dist/SHA256SUMS dist/SHA256SUMS.sig dist/SHA256SUMS.mldsa.sig \
  --title "Wyrmwood <version>"

End users update with the first-class command:

```bash
sudo wyrm update          # discovers, verifies and installs the newest release
wyrm update --check       # check only, no root
```

The 0.2.x bootstrap is one command with no arguments:

```bash
sudo bash packaging/deploy-host.sh
```

It discovers the newest signed release next to `dist/`, in the update
directory or on a mounted USB, and uses the pinned or repository Ed25519 key.
The explicit form below remains available for a fixed path or a legacy key:

```bash
sudo bash packaging/deploy-host.sh \
  --release dist/wyrmwood-<version>.tar.gz \
  --verify-openssl packaging/wyrm-release-ed25519.pub
```
