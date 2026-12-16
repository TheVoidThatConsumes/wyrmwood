# wyrm-pot

Passive honeypot listeners with connection and rate caps, for early warning on a LAN. It runs standalone; it is also the optional honeypot add-on for Wyrmwood.

It runs small TCP listeners that resemble vulnerable SSH ports and a generic service, bound to
loopback by default. Connections, per-source concurrency and thread count are
capped, idle connections have a deadline, and events are published through the
shared `wyrm.events` hook so any installed component can consume them.

```bash
wyrm honeypot enable
wyrm honeypot status
```

This is a deception and early-warning surface, not an exploit sandbox: it never executes attacker input. Depends only on `wyrm-common`. Requires Python 3.11 or newer. Apache-2.0.
