# wyrm-pot

Passive honeypot listeners for early warning on a LAN with rate & connection caps. It runs small TCP listeners that resemble vulnerable SSH ports and a generic service, bound to
loopback by default. Connections, per-source concurrency and thread count are
capped, idle connections have a deadline, and events are published through the
shared `wyrm.events` hook so any installed component can consume them.

Installable standalone or as an optional add-on to Wyrmwood.

```bash
wyrm honeypot enable
wyrm honeypot status
```

This is a deception and early-warning surface, not an exploit sandbox. **IT NEVER EXECUTES ATTACKER INPUT.** Depends only on `wyrm-common`. Requires Python 3.11 or newer. Apache-2.0.
