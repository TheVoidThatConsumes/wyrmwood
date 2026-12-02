# Test fixtures

- `deauth-flood.pcap` — 12 deauth frames from one source/BSSID within ~1 second.
  It crosses the default threshold of 10, so `wyrm test --pcap tests/fixtures/deauth-flood.pcap`
  produces a `DEAUTH_FLOOD` alert.

Regenerate with Scapy:

```bash
python3 scripts/make-fixture.py
```
