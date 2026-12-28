# Wyrmwood 0.6.2 release notes

Status: content summary for the 0.6.2 train.

0.6.2 is a metadata re-cut of 0.6.1. Functional content is unchanged from
0.6.1 (`wyrm-ids` and `wyrm-vpn` remain at 0.6.1).

## Why 0.6.2

- `wyrmwood` 0.6.1 was yanked from PyPI after its meta-package files were
  uploaded via `twine` (no PEP 740 provenance) when the PyPI trusted-publisher
  binding rejected the workflow upload. 0.6.2 republishes the meta-package
  through CI trusted publishing with provenance attestations.
- The product and `wyrm-common` move to 0.6.2; the meta-package requires
  `wyrm-common>=0.6.2,<0.7`. `wyrm-ids` and `wyrm-vpn` stay at 0.6.1 and are
  skipped as already published.

## Upgrade

- Use the normal upgrade path for `wyrmwood` 0.6.2 (or `wyrm update` once the
  signed 0.6.2 bundle is attached); no config changes are required.
