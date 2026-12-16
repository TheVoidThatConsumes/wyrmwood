# wyrm-canary

Tripwire artifacts with a local callback listener and metadata-only alerts.

A canary is a unique token you plant where it should not be touched: a URL, a
DNS name, or a file with a fake credential. If anything accesses it, the local
listener records the hit and emits a `wyrm-canary` alert through the shared
event hook. No payload, header, query string or credential is stored.

```bash
wyrm canary url                 # print a unique URL tripwire
wyrm canary dns                 # print a unique DNS tripwire
wyrm canary file --out bait.txt # write a bait file with the URL inside
wyrm canary run                 # serve HTTP 8099 and DNS 15353 on loopback
wyrm canary list
wyrm canary rm <id>
```

It runs standalone; it is also included in the Wyrmwood meta-package. The
listener binds `127.0.0.1` unless `canary.allow_lan=true` and an explicit bind
address are configured. Requires Python 3.11 or newer. Apache-2.0.
