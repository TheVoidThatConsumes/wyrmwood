# wyrm-pot

Optional passive honeypot add-on for Wyrmwood, usable without the IDS.

It runs small TCP listeners that look like SSH and a generic service, bound to
loopback by default. Connections, per-source concurrency and thread count are
capped, idle connections have a deadline, and events are published through the
shared `wyrm.events` hook so any installed component can consume them.

```bash
wyrm honeypot enable
wyrm honeypot status
```

It is a deception and early-warning surface, not an exploit sandbox: it never
executes attacker input. Depends only on `wyrm-common`. Requires Python 3.11 or
newer. Apache-2.0.
