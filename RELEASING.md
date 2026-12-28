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
  -pass file:$WYRM_KEY_DIR/passphrase \
  -out wyrm-release-ed25519.pem
openssl pkey -in wyrm-release-ed25519.pem \
  -passin file:$WYRM_KEY_DIR/passphrase \
  -pubout -out wyrm-release-ed25519.pub

# ML-DSA-65 (requires OpenSSL >= 3.5; optional)
openssl genpkey -algorithm ML-DSA-65 -aes-256-cbc \
  -pass file:$WYRM_KEY_DIR/passphrase \
  -out wyrm-release-mldsa.pem
openssl pkey -in wyrm-release-mldsa.pem \
  -passin file:$WYRM_KEY_DIR/passphrase \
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
# Set WYRM_KEY_DIR to the mounted offline signing directory. A legacy key file path is
# also accepted and its directory is used.
WYRM_SIGN_PASS_FILE=$WYRM_KEY_DIR/passphrase \
  scripts/release.sh $WYRM_KEY_DIR

# outputs:
#   dist/wyrm-<version>.tar.gz        (product bundle)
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
  --sign-key $WYRM_KEY_DIR/wyrm-release-ed25519.pem \
  --pass-file $WYRM_KEY_DIR/passphrase \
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

## Tagging

The tag is part of the release, not an afterthought: CI's platform job runs
only for `v*` tags, and the publish step references the tag. Create it after
the signed manifest is verified, and never move or re-point a published tag.

```bash
git tag -s v<version> -m "Wyrmwood <version>"
git push origin v<version>
```

Use a signed annotated tag (`-s`); a lightweight tag does not record who
released what.

### Backfilling tags for already-published releases

Product tags jumped from `v0.2.0` to `v0.5.0`; the intervening product
tarballs exist in `dist/`: `v0.3.0`, `v0.3.1`, `v0.4.0`, `v0.4.2`, `v0.4.3`,
`v0.4.4`. There is no `v0.4.1` product release - components patch independently
(for example `wyrm-common 0.4.1`) - so only tag versions that have a
`dist/wyrm-<version>.tar.gz`.

Tagging is a maintainer action: it needs commit rights to push tags and the
offline release signing key. CI never creates tags.

The tag must point at the commit the artifact was actually built from, not
blindly at the version-bump commit. Candidate commits (confirm against the
release's signed manifest/SBOM/attestation before pushing):

These commits were confirmed on 2026-12-22: each attestation signature
verifies against `packaging/wyrm-release-ed25519.pub` and every file in
`dist/wyrm-<version>.tar.gz` matches that commit's tree byte-for-byte. Earlier
guesses in this table pointed at the initial release commits, but the shipped
artifacts were rebuilt later, so the attested commit is the only correct
target.

| Release | Confirmed commit | Why |
|---|---|---|
| `v0.3.0` | `9b32afa` | attested in `dist/wyrmwood-0.3.0-image-attestation.json`; tarball matches |
| `v0.3.1` | `1e48429` | attested in `dist/wyrmwood-0.3.1-image-attestation.json`; tarball matches |
| `v0.4.0` | `6661c88` | attested in `dist/wyrmwood-0.4.0-image-attestation.json`; tarball matches |
| `v0.4.2` | `437dfc8` | attested in `dist/wyrmwood-0.4.2-image-attestation.json`; tarball matches |
| `v0.4.3` | `6ba0317` | attested in `dist/wyrmwood-0.4.3-image-attestation.json`; tarball matches |
| `v0.4.4` | `5590001` | attested in `dist/wyrmwood-0.4.4-image-attestation.json` (`b1e7579` is only the version bump); tarball matches |

```bash
# Verify the commit against the release artifact first, then:
git tag -s v0.3.0 9b32afa -m "Wyrmwood 0.3.0"
git tag -s v0.3.1 1e48429 -m "Wyrmwood 0.3.1"
git tag -s v0.4.0 6661c88 -m "Wyrmwood 0.4.0"
git tag -s v0.4.2 437dfc8 -m "Wyrmwood 0.4.2"
git tag -s v0.4.3 6ba0317 -m "Wyrmwood 0.4.3"
git tag -s v0.4.4 5590001 -m "Wyrmwood 0.4.4"

# Maintainer only (commit rights):
git push origin v0.3.0 v0.3.1 v0.4.0 v0.4.2 v0.4.3 v0.4.4
```

Verify with `git tag --list 'v0.*'` and `git describe --tags`.

## Publishing and deploying

```bash
gh release create v<version> \
  dist/wyrm-<version>.tar.gz \
  dist/wyrmwood_<version>_all.deb \
  dist/wyrmwood-<version>-py3-none-any.whl \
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
  --release dist/wyrm-<version>.tar.gz \
  --verify-openssl packaging/wyrm-release-ed25519.pub
```

## PyPI Trusted Publishing

PyPI upload is additive to the offline signing above. The offline
Ed25519/ML-DSA manifest anchors the tarball, `.deb` and `wyrm update` path;
Trusted Publishing (OIDC) plus a PEP 740 provenance attestation anchors each
PyPI wheel and sdist to this public repository and the exact commit that built
it. No PyPI API token is stored anywhere.

`.github/workflows/release-pypi.yml` builds and publishes on two tag shapes:

- `v<version>` — product release; publishes all six distributions
  (`wyrmwood` plus the six components).
- `<project>-v<version>` — component release; publishes one project (for
  example `wyrm-common-v0.6.1`). Use this when a component
  patches independently of the product version.

The workflow validates the tag against the relevant `pyproject.toml`
version(s) and fails on a mismatch; unchanged projects are skipped at publish
time with `skip-existing`.

### One-time setup (six trusted publishers + six environments)

1. In the PyPI settings for each distribution, add a GitHub "Trusted
   Publisher" scoped to:

   - repository `TheVoidThatConsumes/wyrmwood`
   - workflow name `release-pypi.yml`
   - environment `<project name>`

   The six projects: `wyrmwood`, `wyrm-canary`, `wyrm-common`, `wyrm-ids`,
   `wyrm-pot`, `wyrm-vpn`. (`wyrmtap` is published from its own repository,
   `TheVoidThatConsumes/wyrmtap`; `wyrm-uplink` was merged into `wyrm-vpn` in
   0.8.0.)

2. In GitHub repo Settings → Environments, create those six environments
   (exact names as above) with no protection rules. The environment is the
   OIDC `environment` claim that disambiguates the six publishers.

3. Only after both steps, push a tag. A `v*` or `*-v*` tag pushed before the
   setup is complete fails the publish job (missing publisher / environment).

## APT repository (GitHub Pages)

`.github/workflows/apt-repo.yml` builds the `.deb`, regenerates a signed APT
repository and pushes it to the `gh-pages` branch. It runs when a GitHub
release is published, or manually from Actions -> APT repository -> Run
workflow. `scripts/build-apt-repo.sh` keeps every `.deb` already in the pool,
so old versions stay installable.

One-time setup:

1. Create a dedicated OpenPGP signing key and keep it with the other release
   keys (never in the repository):

   ```bash
   gpg --quick-generate-key "Wyrmwood APT signing key" rsa4096 sign 2y
   fpr="$(gpg --list-secret-keys --with-colons | awk -F: '/^fpr:/ {print $10; exit}')"
   gpg --armor --export-secret-keys "$fpr" > /path/to/offline/keys/wyrm-apt-key.asc
   gpg --armor --export "$fpr" > /path/to/offline/keys/wyrmwood-archive-keyring.asc
   ```

2. Store the private key as a repository secret (add the passphrase secret
   only if the key has one):

   ```bash
   gh secret set APT_GPG_PRIVATE_KEY < /path/to/offline/keys/wyrm-apt-key.asc
   gh secret set APT_GPG_PASSPHRASE    # optional; paste the passphrase
   ```

3. Enable Pages: repository Settings -> Pages -> Source: "Deploy from a
   branch", branch `gh-pages`, folder `/ (root)`.

Users then install and upgrade with apt:

```bash
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://<owner>.github.io/wyrmwood/wyrmwood-archive-keyring.asc \
  | sudo tee /etc/apt/keyrings/wyrmwood.asc >/dev/null
echo "deb [signed-by=/etc/apt/keyrings/wyrmwood.asc] https://<owner>.github.io/wyrmwood stable main" \
  | sudo tee /etc/apt/sources.list.d/wyrmwood.list
sudo apt update
sudo apt install wyrmwood
# later
sudo apt update && sudo apt upgrade
```

Build a repository locally with a test key:

```bash
APT_GPG_KEY=<fingerprint> scripts/build-apt-repo.sh /tmp/apt-repo \
  dist/wyrmwood_<version>_all.deb
```

The offline/USB path is unchanged: the signed product bundle and `.deb` remain
the same-LAN install route when no apt repository is reachable.
