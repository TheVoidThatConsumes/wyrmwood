# wyrm-common

The shared foundation for the Wyrmwood packages: `wyrmtap`, `wyrm-ids`,
`wyrm-vpn` and `wyrm-pot`.

It provides:

- the versioned event envelope, entity fields and source registry
  (`wyrm.contracts`).
- configuration loading, validation and migration (`wyrm.config`).
- the alert model and shared utilities.
- platform path and capability helpers.
- the `wyrm` command dispatcher, which discovers subcommands from installed
  components through the `wyrm.commands` entry-point group.

It is deliberately not an end-user tool and contains no detection, capture,
VPN or honeypot logic. Installing it alone **ONLY** gives you `wyrm --help` and the
shared library; you will need to install `wyrmwood` for the product, or a component such as `wyrm-ids` for the sensor.

Requires Python 3.11 or newer. Apache-2.0.
