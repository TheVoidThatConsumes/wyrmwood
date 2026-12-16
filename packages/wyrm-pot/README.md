# wyrm-pot

An optional passive honeypot add-on for Wyrmwood, usable without the IDS.

It runs small TCP listeners that resemble vulnerable SSH ports and a generic service, bound to
loopback by default. Connections, per-source concurrency and thread count are
capped, idle connections have a deadline, and events are published through the
shared `wyrm.events` hook so any installed component can consume them. This is a deception and early-warning surface, not an exploit sandbox: it never executes attacker input.

```bash
wyrm honeypot enable
wyrm honeypot status
```

Depends only on `wyrm-common`. Requires Python 3.11 or newer. Apache-2.0.
