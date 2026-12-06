# Corpus schema and detection priority

R0 uses the synthetic attack suite as the first baseline. R1 replaces/augments
it with a labeled pcap corpus.

## Case schema

```json
{
  "schema": 1,
  "cases": [
    {
      "id": "tier1-deauth-flood-001",
      "pcap": "pcaps/tier1/deauth-flood-001.pcap",
      "sha256": "…",
      "labels": ["DEAUTH_FLOOD"],
      "negative": false,
      "source": "synthetic",
      "config": {},
      "environment": {
        "channel": 6,
        "band": "2.4",
        "driver": "ath9k_htc",
        "dwell_s": 5,
        "notes": "controlled lab, one AP, one client"
      }
    }
  ]
}
```

Rules:

- `labels` is the expected alert set. `negative: true` requires `labels: []`
  and must produce zero alerts.
- `pcap` is relative to the corpus root; `sha256` pins the evidence.
- `config` overrides detector settings for that case only.
- `environment` records channel/band/driver/firmware/dwell/host load.
- `source` is `synthetic`, `lab`, or `field`.
- Keep a **held-out** split; do not tune on the same cases used for the final
  scorecard.
- Never mix the same pcaps across train/test.

## Detection priority

### Tier 1 — first corpus

1. Deauth flood
2. Disassoc flood
3. Auth flood
4. Association flood
5. Probe flood
6. Beacon flood
7. Rogue AP
8. Evil twin

Why: high impact, management-frame visibility, clear ground truth, and they
establish the pipeline.

### Tier 2 — after Tier 1 scorecards

- PMF downgrade
- Security downgrade
- WPS brute force
- KARMA
- CSA
- MAC rotation
- Client kick loop

### Tier 3 — context/enrichment

- Fingerprint change
- Signal deviation
- Malformed IE
- Vendor mismatch
- Multichannel BSSID
- Unprotected management frames
- Single-frame visibility
- Trilateration/location

## R1 metrics

Per detection:

```
TP = expected alert present
FP = unexpected alert
FN = expected alert missing
precision = TP / (TP + FP)
recall    = TP / (TP + FN)
F1        = 2 * precision * recall / (precision + recall)
```

Also record false positives per 24h, detection latency, and duplicate rate.
R0 records scenario-level pass/fail; R1 records per-case precision/recall.
