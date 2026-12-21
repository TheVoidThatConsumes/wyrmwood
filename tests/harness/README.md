# Verification harnesses

Manual harnesses (not collected by pytest), kept here so they can be re-run
against each release.

- `wyrm_install_matrix.py` - for every available CPython (3.10-3.14): create a
  venv, `pip install wyrmwood`, import every component module with warnings
  enabled, and run `wyrm detect` on a scenario pcap. Shows which interpreters
  install cleanly and whether detection results agree.
- `wyrm_capture_format_matrix.py` - rewrites one pcap into container and
  link-layer variants (pcapng, nanosecond, big-endian, raw 802.11, snaplen 128,
  PPI, Linux cooked, gzip, empty, header-only, truncated mid-record, missing
  file) and compares `wyrm detect` output for each.

Both need a scenario capture and config. Defaults point at
`/home/claude/scenario/`; override them:

```bash
export WYRM_SCENARIO_PCAP=/path/to/scenario.pcap
export WYRM_SCENARIO_CONFIG=/path/to/cfg.json
```

Install matrix (needs an index with the release, or a local wheelhouse; only
interpreters found in `PATH` are used unless you name them):

```bash
WYRM_PYTHONS="3.11=/usr/bin/python3.11,3.12=/usr/bin/python3.12" \
  python3 tests/harness/wyrm_install_matrix.py
```

Capture formats (pass the `wyrm` binary to test; defaults to `wyrm` in PATH):

```bash
python3 tests/harness/wyrm_capture_format_matrix.py /opt/wyrm/venv/bin/wyrm
```
