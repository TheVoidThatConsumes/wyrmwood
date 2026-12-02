#!/usr/bin/env python3
"""Copy an Ocelli agent token into Wyrm's config (no token on argv/stdout)."""
from __future__ import annotations

import argparse
import grp
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

from wyrm.config import Config


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="/etc/wyrm/config.json")
    parser.add_argument("--agent-config", required=True)
    parser.add_argument("--url", default="https://127.0.0.1:8443")
    parser.add_argument("--host", default=None)
    parser.add_argument("--pcap-days", type=int, default=2)
    parser.add_argument("--alert-days", type=int, default=30)
    parser.add_argument("--insecure", action="store_true")
    args = parser.parse_args()

    agent = json.loads(Path(args.agent_config).read_text(encoding="utf-8"))
    token = agent.get("auth_token")
    if not token:
        print("agent config has no auth_token", file=sys.stderr)
        return 2

    ca = (agent.get("tls") or {}).get("ca")
    verify = not args.insecure and bool(ca)
    if verify and not Path(ca).exists():
        print(f"CA file not found: {ca}", file=sys.stderr)
        return 2

    # The service user cannot traverse /home/<user>. Keep a copy inside
    # /etc/wyrm so wyrm-outbox can verify Ocelli's certificate.
    if verify and ca:
        target = Path("/etc/wyrm/ocelli-ca.crt")
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ca, target)
            os.chmod(target, 0o640)
            if os.geteuid() == 0:
                try:
                    os.chown(target, 0, grp.getgrnam("wyrm").gr_gid)
                except KeyError:
                    pass
            ca = str(target)
        except OSError as exc:
            print(f"could not install CA copy: {exc}", file=sys.stderr)
            return 2

    config = Config.load(args.config)
    config.outputs.ocelli_url = args.url
    config.outputs.ocelli_token = token
    config.outputs.ocelli_source = "wyrm-ids"
    config.outputs.ocelli_verify_tls = verify
    config.outputs.ocelli_ca = ca if verify else None
    if verify and ca:
        config.outputs.ocelli_ca_sha256 = hashlib.sha256(Path(ca).read_bytes()).hexdigest()
    else:
        config.outputs.ocelli_ca_sha256 = None
    config.outputs.ocelli_host = args.host
    config.retention.pcap_days = args.pcap_days
    config.retention.alert_days = args.alert_days
    config.save(args.config)

    print(f"updated {args.config}")
    print(f"  ocelli_url={config.outputs.ocelli_url}")
    print(f"  ocelli_verify_tls={config.outputs.ocelli_verify_tls}")
    print(f"  ocelli_ca_sha256={config.outputs.ocelli_ca_sha256}")
    print(f"  retention.pcap_days={config.retention.pcap_days}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
