from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from wyrm.config import Config, HoneypotListenerConfig

ROOT = Path(__file__).resolve().parents[1]
SRC = os.pathsep.join(
    str(ROOT / "packages" / name / "src")
    for name in ("wyrmtap", "wyrm-common", "wyrm-ids", "wyrm-vpn", "wyrm-pot")
)


def _free_host_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])
    finally:
        sock.close()


@pytest.mark.skipif(
    os.geteuid() != 0 or shutil.which("ip") is None,
    reason="honeypot netns test requires root and ip",
)
def test_netns_listener_is_absent_from_host(tmp_path):
    ns = f"wyrm-hp-test-{os.getpid()}"
    port = _free_host_port()
    config_path = tmp_path / "config.json"
    ready = tmp_path / "ready"
    state_dir = tmp_path / "state"

    cfg = Config(
        state_dir=str(state_dir),
        spool_dir=str(tmp_path / "spool"),
    )
    cfg.honeypot.enabled = True
    cfg.honeypot.deployment_profile = "netns"
    cfg.honeypot.host_deployment_confirmed = False
    cfg.honeypot.allowed_bind_addresses = ["127.0.0.1"]
    cfg.honeypot.allowed_ports = [port]
    cfg.honeypot.listeners = [
        HoneypotListenerConfig(
            name="netns-ssh",
            service="ssh",
            bind="127.0.0.1",
            port=port,
            protocol="tcp",
            read_timeout_s=1,
        )
    ]
    cfg.save(config_path)

    runner = tmp_path / "runner.py"
    runner.write_text(
        "import signal, sys\n"
        "from pathlib import Path\n"
        "from wyrm.config import Config\n"
        "from wyrm_pot.honeypot import HoneypotServer\n"
        "cfg = Config.load(sys.argv[1])\n"
        "ready = Path(sys.argv[2])\n"
        "server = HoneypotServer(cfg, event_sink=lambda event: None, "
        "state_path=Path(cfg.state_dir) / 'honeypot-state.json')\n"
        "signal.signal(signal.SIGTERM, lambda *_: server.stop())\n"
        "server.start()\n"
        "ready.write_text('ready')\n"
        "server.serve_forever()\n",
        encoding="utf-8",
    )

    subprocess.run(["ip", "netns", "add", ns], check=True)
    proc = None
    try:
        subprocess.run(
            ["ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up"],
            check=True,
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = str(SRC)
        proc = subprocess.Popen(
            [
                "ip",
                "netns",
                "exec",
                ns,
                sys.executable,
                str(runner),
                str(config_path),
                str(ready),
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline = time.time() + 20
        while time.time() < deadline and not ready.exists():
            if proc.poll() is not None:
                break
            time.sleep(0.05)
        assert ready.exists(), "netns honeypot did not become ready"

        probe = (
            "import socket\n"
            f"s = socket.create_connection(('127.0.0.1', {port}), 2)\n"
            "s.sendall(b'probe')\n"
            "s.close()\n"
            "print('connected')\n"
        )
        inside = subprocess.run(
            ["ip", "netns", "exec", ns, sys.executable, "-c", probe],
            capture_output=True,
            text=True,
            timeout=5,
        )
        assert inside.returncode == 0, inside.stderr
        assert "connected" in inside.stdout

        host = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        host.settimeout(0.5)
        try:
            with pytest.raises(OSError):
                host.connect(("127.0.0.1", port))
        finally:
            host.close()
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        subprocess.run(["ip", "netns", "del", ns], check=False)

    host = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    host.settimeout(0.5)
    try:
        with pytest.raises(OSError):
            host.connect(("127.0.0.1", port))
    finally:
        host.close()
