# Releasing Wyrmwood

Every release is a minisign-signed tarball. The secret key never leaves the
signing host (airtight builds: an offline machine).

## One-time setup (offline signing host)

```bash
minisign -G -s wyrm-release.key -c "Wyrmwood release signing key"
# -> wyrm-release.key (KEEP SECRET, offline) and the .pub file
```

Keep the secret key and its passphrase off every networked machine. The
public key ships in the repository at `packaging/deploy-minisign.pub`.

## Building and signing a release

```bash
# on the signing host (clean tree required):
MINISIGN_PASSWORD=<passphrase> scripts/release.sh ~/.config/wyrm-signing/wyrm-release.key
# -> dist/wyrmwood-<version>.tar.gz + .minisig
# -> dist/SHA256SUMS + .minisig (covers any .deb/wheel/sdist already built)
```

The manifest is the trust anchor for the convenience artifacts. Verify it
before installing anything:

```bash
minisign -V -x SHA256SUMS.minisig -m SHA256SUMS -p packaging/deploy-minisign.pub
sha256sum -c SHA256SUMS
```

## Publishing

```bash
gh release create v<version> \
  dist/wyrmwood-<version>.tar.gz dist/wyrmwood-<version>.tar.gz.minisig \
  --title "Wyrmwood v<version>" --notes "see README; verify with minisign -V -x <.minisig> -m <.tar.gz> -p packaging/deploy-minisign.pub"
```

## Deploying a signed release

```bash
sudo install -m 0644 packaging/deploy-minisign.pub /etc/wyrm/deploy-minisign.pub
sudo bash scripts/deploy-host.sh --release dist/wyrmwood-<version>.tar.gz --verify /etc/wyrm/deploy-minisign.pub
```

Unsigned deploys warn loudly whenever the trusted key exists at
`/etc/wyrm/deploy-minisign.pub`.
