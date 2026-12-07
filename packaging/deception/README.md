# Wyrm Internal Service Deception Templates

Packaging and validation templates for low-interaction service honeypots on a
dedicated **internal-only** deception segment. This directory ships Compose
definitions, decoy content and safety checks. It does not start, deploy or
operate a honeypot by itself.

## Hard boundaries

These templates are for an isolated VLAN or dedicated deception host only.

- **No public VPS.** Do not run these templates on a public VPS, cloud host
  with a public address, or any host with a public port forward.
- **No SSID and no bait Wi-Fi.** These services do not create a wireless
  interface, access point, SSID, beacon, captive portal or Wi-Fi bait. Do not
  run them on a Wi-Fi AP and disable unused radios on the deception host.
- **No route to the LAN or management plane.** The Compose network is
  Docker-internal, has no masquerading, and containers are attached only to
  that network. The host firewall must deny forwarding between the deception
  segment and every trusted network.
- **No host networking and no published ports.** The templates use no
  `network_mode`, no `privileged` containers and no `ports:` mappings. An
  operator-controlled ingress on the isolated VLAN is the only permitted path
  to the static container addresses.
- **Dedicated host.** Use a disposable physical host or VM with no shared
  Docker daemon, no production credentials, no management agents that phone
  home and no host keys worth stealing. The deception host is an intentionally
  hostile endpoint.

If any of those conditions cannot be met, do not deploy the templates.

## Layout

```text
packaging/deception/
├── compose.yaml
├── README.md
├── dionaea/
│   ├── dionaea.cfg
│   └── services-enabled/
│       ├── ftp.yaml
│       ├── mysql.yaml
│       └── smb.yaml
├── nginx/
│   ├── http.conf
│   ├── https.conf
│   ├── nginx.conf
│   └── html/
│       └── index.html
└── ...
```

## Services and profiles

| Profile | Service | Image | VLAN ingress | Container ports | Static address |
| --- | --- | --- | --- | --- | --- |
| `ssh-telnet` | `cowrie` | `cowrie/cowrie:3.1.11` | 2222/tcp, 2223/tcp | 2222/tcp SSH, 2223/tcp Telnet | `172.31.251.10` |
| `http` | `web-http` | `nginx:1.29.8-alpine` | 80/tcp | 8080/tcp HTTP | `172.31.251.20` |
| `https` | `web-https` | `nginx:1.29.8-alpine` | 443/tcp | 8443/tcp HTTPS | `172.31.251.21` |
| `files` | `dionaea` | `dinotools/dionaea:0.11.0` | 21/tcp, 445/tcp, 3306/tcp | 21/tcp FTP, 445/tcp SMB, 3306/tcp MySQL | `172.31.251.30` |

The operator ingress maps the VLAN ingress ports to the container ports. nginx
binds the unprivileged 8080/8443 ports so it can run as UID/GID 101 with no
capabilities; the VLAN side can use the conventional 80/443.

The custom `dionaea/dionaea.cfg` and the three service definitions under
`dionaea/services-enabled/` are mounted into the image's template directory.
The entrypoint copies that template into a writable `tmpfs` at startup, so the
image's other protocol handlers are not enabled by these templates.

All services run read-only with a writable `tmpfs` or named volume, drop all
capabilities, set `no-new-privileges`, and have memory, PID and CPU limits.
Dionaea runs as the image's UID/GID 1000 so it never needs `CAP_SETUID` or
`CAP_SETGID` after dropping all capabilities. It receives
`ip_unprivileged_port_start=0` only in its own network namespace so the
unprivileged process can bind FTP/21 and SMB/445 without adding
`CAP_NET_BIND_SERVICE`. `dionaea.cfg` sends application logs to
`/dev/stdout` and errors to `/dev/stderr`.

## Network design

`compose.yaml` declares one shared bridge network, `wyrm-deception`, with:

- `internal: true` so containers have no route to another Docker network or
  the internet;
- IP masquerade disabled;
- inter-container communication disabled;
- a fixed `172.31.251.0/24` subnet with deterministic service addresses;
- no `ports:` mappings.

The deception host has no public address. The only reachability path is an
operator-provided ingress from the isolated deception VLAN, for example a DNAT
rule that matches only the VLAN interface and the ports in the table above.
That ingress is intentionally **not** part of these templates. It must:

1. Bind only the isolated VLAN address, never `0.0.0.0`, `::` or a public
   interface.
2. DNAT only the documented service ports to the static container addresses.
3. Permit only established/related return traffic.
4. Drop all other forwarded traffic, especially traffic from the deception
   bridge to the LAN, management plane or internet.
5. Keep the host's management access on a separate out-of-band path that the
   deception containers cannot reach.

Do not add `network_mode: host`, attach a second non-internal network to a
honeypot container, or enable Docker's default bridge for these services.

## Deployment

These steps are for an already isolated host. Pull or import the images before
the host is placed on the isolated segment, or use an offline image mirror.

1. **Prepare the host.** Verify it has no public address, no default route to
   the internet, no enabled Wi-Fi radio and no route to the management network.
   Put the deception VLAN interface in a dedicated firewall zone with a
   default-drop forward policy.

2. **Create the HTTPS material outside the repository.** The templates contain
   no certificate or private key. Generate a short-lived self-signed
   certificate for the decoy name on the deception host and keep it outside
   this checkout:

   ```bash
   install -d -m 0700 /etc/wyrm-deception
   install -d -m 0700 /etc/wyrm-deception/tls
   openssl req -x509 -newkey rsa:2048 -nodes -days 90 \
     -subj "/CN=intranet.invalid" \
     -keyout /etc/wyrm-deception/tls/tls.key \
     -out /etc/wyrm-deception/tls/tls.crt
   chmod 0644 /etc/wyrm-deception/tls/tls.key
   chmod 0644 /etc/wyrm-deception/tls/tls.crt
   export DECEPTION_TLS_DIR=/etc/wyrm-deception/tls
   ```

   Compose delivers both files as read-only file secrets. Docker Compose
   preserves the source mode for local file secrets, and nginx runs as UID/GID
   101, so the key must be readable inside the `0700` directory; the directory
   protects it from other host users. This is a short-lived self-signed decoy
   key, not a production CA key. The default `./nginx/tls` path is only a
   placeholder; if you use it, create the directory outside version control
   and never commit the key.

3. **Validate the templates.** PyYAML is in the `test` extra:

   ```bash
   pip install -e ".[test]"
   python scripts/deception-check.py packaging/deception
   PYTHONPATH=src pytest -q tests/test_deception_templates.py
   ```

   Optionally render the Compose model before starting anything:

   ```bash
   docker compose --profile ssh-telnet --profile http \
     --profile https --profile files config --quiet
   ```

4. **Start only the profiles you need.** No profile starts by default:

   ```bash
   # SSH and Telnet honeypot
   docker compose --profile ssh-telnet up -d

   # Fake web portal (HTTP only)
   docker compose --profile http up -d

   # Fake web portal (HTTPS; requires DECEPTION_TLS_DIR)
   docker compose --profile https up -d

   # SMB, FTP and MySQL honeypot
   docker compose --profile files up -d
   ```

   Multiple profiles can be selected by repeating `--profile`. The shared
   network is created by the first profile and reused by the others.

5. **Install the isolated-VLAN ingress.** Add the operator DNAT/firewall policy
   described above. Verify from the deception VLAN that only the intended
   ports answer, and from the LAN/management side that the deception addresses
   are unroutable.

6. **Check the running boundary.** On the deception host:

   ```bash
   docker compose ps
   docker port wyrm-deception-cowrie-1 || true
   docker inspect --format '{{.HostConfig.NetworkMode}}' \
     wyrm-deception-cowrie-1
   ```

   `docker port` must be empty, `NetworkMode` must name the isolated bridge
   network (not `host`), and `docker compose ps` must show no `0.0.0.0`
   mappings.

7. **Forward metadata only.** Do not give the honeypot containers a route to
   Ocelli. A host-side shipper reads container stdout locally and forwards
   normalized events over the operator's one-way management/OOB path. See
   [Ocelli forwarding](#ocelli-forwarding-metadata-only).

## Teardown

```bash
docker compose \
  --profile ssh-telnet --profile http --profile https --profile files \
  down -v --remove-orphans
```

Then:

1. Remove the operator ingress and its firewall rules before removing the
   network.
2. Remove `/etc/wyrm-deception` and any exported copy of the TLS key.
3. Remove locally built or pulled honeypot images if the host will be reused.
4. Treat Cowrie downloads, TTY records, Dionaea captures and any exported logs
   as hostile/sensitive evidence. Do not copy them to the management network
   or a general-purpose workstation. Destroy the host or wipe its disks
   according to incident-handling policy.
5. Confirm the VLAN, DNS records, firewall objects and any monitoring hooks
   for the deception address are gone.

## Secrets handling

The templates contain no passwords, tokens, API keys, private keys or
certificates. That is deliberate:

- The fake SSH, Telnet, FTP, SMB, MySQL and web services have no real accounts.
  Do not add real credentials to `environment:`, labels, decoy pages or
  service configs.
- The HTTPS key is generated outside the repository in a mode-0700 directory
  and delivered as a read-only Compose file secret via `DECEPTION_TLS_DIR`.
  Never commit `tls.key`, `*.pem`, `*.key` or credentials under
  `packaging/deception`.
- The Ocelli bearer token belongs to the host-side shipper, not these
  containers. Supply it with a systemd credential or a mode-0600 file at
  runtime; do not put it in Compose `environment:` where `docker inspect` can
  read it.
- No `env_file` or inline secret is used. The safety checker rejects secret-like
  environment keys with literal values, inline secret defaults, private key
  material, Docker socket mounts and `env_file` references.
- An operator ingress may reveal source addresses to the deception host; it
  must never expose a real management credential, host key or shared service.

## Ocelli forwarding (metadata only)

Each container is labelled `wyrm.deception=true` and
`wyrm.deception.metadata-only=true` so a host-side collector can discover the
right profile. `wyrm.deception.protocols` names the emulated protocols.

**Allowed fields** for an Ocelli event:

- event timestamp and sensor ID;
- profile/service name and emulated protocol;
- source and destination IP/port;
- connection outcome (connected, auth attempt, timeout, closed, rejected);
- duration, byte counts and a per-connection identifier;
- HTTP status class or TLS handshake result as a coarse metadata field.

**Forbidden fields**, consistent with the `wyrm-honeypot` envelope contract:

- passwords, passphrases, tokens, cookies, authorization headers or any
  credential material;
- SSH/Telnet session contents, TTY logs, commands or terminal output;
- HTTP request bodies, full URLs with query strings, uploaded files or
  response bodies;
- SMB/FTP/MySQL payloads, uploaded binaries, malware samples or filesystem
  content;
- packet captures, raw container logs and TLS private keys.

Normalize locally into the existing `source: wyrm-honeypot` event envelope and
POST metadata to Ocelli `/ingest` over mTLS or a pinned CA. The
`packaging/sigma/rules/wyrm_honeypot.yml` rules can then alert on rates and
outcomes without seeing payloads. If Ocelli is unavailable, spool normalized
metadata locally with bounded retention; never spool raw payloads.

The deception containers themselves must not have an Ocelli route. The host
collector is the only egress point, and it sends normalized metadata only.

## Validation

`scripts/deception-check.py` scans every Compose file under
`packaging/deception` and fails, with file and service paths, on:

- `network_mode` or host namespace sharing;
- `privileged: true`, added capabilities or missing `cap_drop: [ALL]`;
- missing `no-new-privileges` or writable root filesystems;
- a published port without an explicit non-wildcard host IP, including the
  short `HOST:CONTAINER` form that defaults to `0.0.0.0`;
- a network that is not `internal: true`, an external network, or bridge IP
  masquerading;
- missing memory/PID limits, restart policy, or bounded stdout logging;
- inline secret-like environment values, labels, build args, `env_file`,
  inline Compose secrets, private key material or a Docker socket mount.

Run it before every change and in CI together with
`tests/test_deception_templates.py`.
