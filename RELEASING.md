# Releasing Wyrmwood

Every release is signed three ways, all from keys that stay on the offline
signing drive:

- **minisign** — compatibility trust anchor (`*.minisig`), Ed25519.
- **OpenSSL Ed25519** — `SHA256SUMS.sig` over the checksum manifest.
- **ML-DSA-65 (post-quantum)** — optional `SHA256SUMS.mldsa.sig`, FIPS 204.

## One-time setup (offline signing drive)

```bash
# minisign (Ed25519)
minisign -G -s wyrm-release.key -c "Wyrmwood release signing key"
# public key ships at packaging/deploy-minisign.pub

# OpenSSL Ed25519 (same passphrase file as minisign)
openssl genpkey -algorithm ED25519 -aes-256-cbc \
  -pass file:/mnt/lexar-offline/wyrm-secrets/passphrase \
  -out wyrm-release-ed25519.pem
openssl pkey -in wyrm-release-ed25519.pem \
  -passin file:/mnt/lexar-offline/wyrm-secrets/passphrase \
  -pubout -out wyrm-release-ed25519.pub

# ML-DSA-65 (requires OpenSSL >= 3.5)
openssl genpkey -algorithm ML-DSA-65 -aes-256-cbc \
  -pass file:/mnt/lexar-offline/wyrm-secrets/passphrase \
  -out wyrm-release-mldsa.pem
openssl pkey -in wyrm-release-mldsa.pem \
  -passin file:/mnt/lexar-offline/wyrm-secrets/passphrase \
  -pubout -out wyrm-release-mldsa.pub
```

EdDSA note: Ed25519 and ML-DSA are signed with
`openssl pkeyutl -sign -rawin`; explicit digests (`dgst -sha256`) are rejected
for EdDSA. The release script handles this.

## Building and signing a release

```bash
# clean tree required; keys detected next to the minisign key
WYRM_SIGN_PASS_FILE=/mnt/lexar-offline/wyrm-secrets/passphrase \
  scripts/release.sh /mnt/lexar-offline/wyrm-secrets/wyrm-release.key

# outputs:
#   dist/wyrmwood-<version>.tar.gz + .minisig
#   dist/SHA256SUMS + .minisig
#   dist/SHA256SUMS.sig          (Ed25519, OpenSSL)
#   dist/SHA256SUMS.mldsa.sig    (ML-DSA-65, optional)
```

The signed manifest is the trust anchor for the convenience .deb/wheel/sdist
artifacts: build those before running the script to include them.

## Verifying

```bash
# compatibility trust anchor
minisign -Vm SHA256SUMS -p packaging/deploy-minisign.pub

# OpenSSL Ed25519
openssl pkeyutl -verify -rawin -pubin \
  -inkey wyrm-release-ed25519.pub \
  -in SHA256SUMS -sigfile SHA256SUMS.sig

# optional post-quantum manifest signature
openssl pkeyutl -verify -rawin -pubin \
  -inkey wyrm-release-mldsa.pub \
  -in SHA256SUMS -sigfile SHA256SUMS.mldsa.sig

sha256sum -c SHA256SUMS
```

## Publishing and deploying

```bash
gh release create v<version> \
  dist/wyrmwood_<version>_all.deb \
  dist/wyrm-<version>-py3-none-any.whl \
  dist/wyrm-<version>.tar.gz \
  dist/wyrmwood-<version>.tar.gz \
  dist/wyrmwood-<version>.tar.gz.minisig \
  dist/SHA256SUMS dist/SHA256SUMS.minisig \
  dist/SHA256SUMS.sig dist/SHA256SUMS.mldsa.sig \
  --title "Wyrmwood <version>"

sudo bash scripts/deploy-host.sh \
  --release dist/wyrmwood-<version>.tar.gz \
  --verify packaging/deploy-minisign.pub \
  --verify-openssl /mnt/lexar-offline/wyrm-secrets/wyrm-release-ed25519.pub
```
