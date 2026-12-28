from __future__ import annotations

import json
import os
import signal
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from wyrm.config import Config
from wyrm_ids.outbox import Outbox
from wyrm_ids.wyrmd import Component, Supervisor, component_states, default_components, health_argv


class FakeClock:
    def __init__(self) -> None:
        self.value = 0.0

    def __call__(self) -> float:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += seconds


class FakeProcess:
    next_pid = 2000

    def __init__(self, argv) -> None:
        self.argv = tuple(argv)
        self.pid = FakeProcess.next_pid
        FakeProcess.next_pid += 1
        self.returncode: int | None = None
        self.signals: list[int] = []

    def poll(self):
        return self.returncode

    def send_signal(self, signum):
        self.signals.append(signum)

    def wait(self, timeout=None):
        if self.returncode is None:
            self.returncode = 0
        return self.returncode

    def terminate(self):
        self.returncode = -signal.SIGTERM

    def kill(self):
        self.returncode = -signal.SIGKILL

    def exit(self, code: int) -> None:
        self.returncode = code


class FakeSpawner:
    def __init__(self) -> None:
        self.calls: list[tuple[str, ...]] = []
        self.processes: list[FakeProcess] = []

    def __call__(self, argv, **kwargs):
        proc = FakeProcess(argv)
        self.calls.append(tuple(argv))
        self.processes.append(proc)
        return proc


class FakeOculi:
    def __init__(self) -> None:
        self.events: list[dict] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length))
                items = payload if isinstance(payload, list) else [payload]
                outer.events.extend(items)
                body = json.dumps(
                    {"accepted": len(items), "duplicates": 0, "rejected": []}
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_port}"

    def stop(self) -> None:
        self.server.shutdown()
        self.thread.join(timeout=2)


def test_default_components_are_approved_and_ordered():
    components = default_components("/etc/wyrm/config.json")
    assert [component.name for component in components] == [
        "outbox",
        "detector",
        "capture",
    ]
    by_name = {component.name: component for component in components}
    assert "outbox" in by_name["outbox"].argv
    assert "watchdog" in by_name["detector"].argv
    assert "capture" in by_name["capture"].argv
    for component in components:
        assert component.argv[1:3] == ("-m", "wyrm")
        assert "--config" in component.argv
        assert "/etc/wyrm/config.json" in component.argv
    tokens = {token for component in components for token in component.argv}
    for forbidden in {
        "vpn",
        "honeypot",
        "swanctl",
        "charon",
        "iptables",
        "nft",
        "sysctl",
        "wg",
        "apply",
    }:
        assert forbidden not in tokens
    assert health_argv("/etc/wyrm/config.json")[-2:] == ("health", "emit")


def test_start_stop_and_status_file(tmp_path):
    cfg = Config(state_dir=str(tmp_path / "state"))
    clock = FakeClock()
    spawner = FakeSpawner()
    supervisor = Supervisor(
        cfg,
        "/etc/wyrm/config.json",
        components=(Component("capture", ("sleep", "30")),),
        health_command=(),
        spawn=spawner,
        clock=clock,
    )
    supervisor.start()
    assert len(spawner.calls) == 1
    status = json.loads((tmp_path / "state" / "wyrmd.json").read_text())
    assert status["pid"] == os.getpid()
    assert status["components"]["capture"]["state"] == "running"
    assert component_states(cfg)["capture"] == "active"

    supervisor.stop()
    assert spawner.processes[0].signals == [signal.SIGINT]
    status = json.loads((tmp_path / "state" / "wyrmd.json").read_text())
    assert status["components"]["capture"]["state"] == "stopped"
    assert component_states(cfg)["capture"] == "inactive"


def test_crash_recovery_uses_exponential_backoff(tmp_path):
    cfg = Config(state_dir=str(tmp_path / "state"))
    clock = FakeClock()
    spawner = FakeSpawner()
    supervisor = Supervisor(
        cfg,
        "/etc/wyrm/config.json",
        components=(Component("detector", ("worker",)),),
        health_command=(),
        spawn=spawner,
        clock=clock,
        backoff_initial=1.0,
        backoff_max=8.0,
        stable_seconds=60.0,
    )
    supervisor.start()
    first = spawner.processes[0]
    first.exit(1)
    clock.advance(0.1)
    supervisor.tick()
    runtime = supervisor._runtimes[0]
    assert runtime.state == "restarting"
    assert runtime.failures == 1
    assert runtime.next_restart_mono == 1.1

    clock.advance(0.9)
    supervisor.tick()
    assert len(spawner.calls) == 1
    clock.advance(0.2)
    supervisor.tick()
    assert len(spawner.calls) == 2

    second = spawner.processes[1]
    second.exit(1)
    clock.advance(0.1)
    supervisor.tick()
    assert runtime.failures == 2
    assert runtime.next_restart_mono == 3.3
    supervisor.stop()


def test_health_scheduler_runs_periodically(tmp_path):
    cfg = Config(state_dir=str(tmp_path / "state"))
    clock = FakeClock()
    spawner = FakeSpawner()
    supervisor = Supervisor(
        cfg,
        "/etc/wyrm/config.json",
        components=(),
        health_command=("health", "emit"),
        health_interval=10.0,
        spawn=spawner,
        clock=clock,
    )
    supervisor.start()
    clock.advance(9)
    supervisor.tick()
    assert len(spawner.calls) == 0
    clock.advance(2)
    supervisor.tick()
    assert spawner.calls == [("health", "emit")]

    spawner.processes[0].exit(0)
    clock.advance(10)
    supervisor.tick()
    assert len([call for call in spawner.calls if call == ("health", "emit")]) == 2
    supervisor.stop()


def test_real_child_stops_gracefully(tmp_path):
    cfg = Config(state_dir=str(tmp_path / "state"))
    script = (
        "import signal, sys, time\n"
        "signal.signal(signal.SIGINT, lambda *_: sys.exit(0))\n"
        "time.sleep(30)\n"
    )
    supervisor = Supervisor(
        cfg,
        "/etc/wyrm/config.json",
        components=(Component("sleeper", (sys.executable, "-c", script)),),
        health_command=(),
        stop_timeout=5.0,
    )
    supervisor.start()
    time.sleep(0.3)
    assert supervisor._runtimes[0].proc.poll() is None
    supervisor.stop()
    assert supervisor._runtimes[0].proc is None
    status = json.loads((tmp_path / "state" / "wyrmd.json").read_text())
    assert status["components"]["sleeper"]["state"] == "stopped"


def test_real_outbox_worker_delivers_under_supervisor(tmp_path):
    fake = FakeOculi()
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.outputs.oculi_url = fake.url
    cfg.outputs.oculi_host = "test-host"
    config_path = tmp_path / "config.json"
    cfg.save(config_path)
    outbox = Outbox.from_config(cfg)
    try:
        assert (
            outbox.enqueue_events(
                [
                    {
                        "id": "test:handoff",
                        "schema_version": 1,
                        "source": "wyrm-ids",
                        "event_type": "alert",
                        "data": {},
                    }
                ],
                cfg,
            )
            == 1
        )
    finally:
        outbox.close()

    env = dict(os.environ)
    root = Path(__file__).resolve().parents[1]
    env["PYTHONPATH"] = os.pathsep.join(
        str(root / "packages" / name / "src")
        for name in ("wyrm-common", "wyrm-ids", "wyrm-vpn", "wyrm-pot")
    )
    supervisor = Supervisor(
        cfg,
        config_path,
        components=(
            Component(
                "outbox",
                (
                    sys.executable,
                    "-m",
                    "wyrm",
                    "--config",
                    str(config_path),
                    "outbox",
                    "run",
                    "--interval",
                    "0.05",
                ),
            ),
        ),
        health_command=(),
        stop_timeout=5.0,
        environ=env,
    )
    try:
        supervisor.start()
        deadline = time.monotonic() + 60
        accepted = 0
        while time.monotonic() < deadline:
            check = Outbox.from_config(cfg)
            try:
                accepted = check.stats()["accepted"]
            finally:
                check.close()
            if accepted:
                break
            time.sleep(0.05)
        assert accepted == 1
        assert fake.events and fake.events[0]["id"] == "test:handoff"
    finally:
        supervisor.stop()
        fake.stop()


def test_wyrmd_scope_has_no_host_network_mutation():
    argv_text = " ".join(
        token for component in default_components("/etc/wyrm/config.json") for token in component.argv
    )
    for forbidden in (
        "iptables",
        "nft",
        "sysctl",
        "swanctl",
        "charon",
        "honeypot",
        "vpn",
    ):
        assert forbidden not in argv_text

    unit = (
        Path(__file__).resolve().parents[1] / "packaging" / "wyrmd.service"
    ).read_text(encoding="utf-8")
    for forbidden in (
        "CAP_SYS_ADMIN",
        "CAP_SYS_MODULE",
        "/etc/swanctl",
        "iptables",
        "nft ",
        "sysctl",
    ):
        assert forbidden not in unit


def test_status_command_reports_not_running(tmp_path, capsys):
    from wyrm_ids.wyrmd import main as wyrmd_main

    cfg = Config(state_dir=str(tmp_path / "state"))
    config_path = tmp_path / "config.json"
    cfg.save(config_path)
    assert wyrmd_main(["--config", str(config_path), "status", "--json"]) == 1
    assert json.loads(capsys.readouterr().out) == {"status": "not-running"}


def test_default_components_include_mirror_when_enabled(tmp_path):
    from wyrm.config import Config
    from wyrm_ids.wyrmd import default_components

    cfg = Config()
    names = [c.name for c in default_components(str(tmp_path / "c.json"), config=cfg)]
    assert names == ["outbox", "detector", "capture"]

    cfg.mirror.enabled = True
    cfg.mirror.interface = "eth1"
    names = [c.name for c in default_components(str(tmp_path / "c.json"), config=cfg)]
    assert names == ["outbox", "detector", "capture", "mirror"]


def test_non_capture_spawn_drops_ambient_capabilities(monkeypatch):
    from wyrm_ids import wyrmd as wyrmd_module

    monkeypatch.setattr(
        wyrmd_module.shutil, "which", lambda name: "/usr/bin/setpriv"
    )
    argv = Supervisor._drop_caps_argv(("wyrm", "watchdog"))
    assert argv[:3] == [
        "/usr/bin/setpriv", "--ambient-caps=-all", "--inh-caps=-all"
    ]
    assert argv[-2:] == ["wyrm", "watchdog"]


def test_default_components_include_nids_when_enabled(tmp_path):
    from wyrm.config import Config
    from wyrm_ids.wyrmd import default_components

    cfg = Config()
    cfg.nids.enabled = True
    names = [c.name for c in default_components(str(tmp_path / "c.json"), config=cfg)]
    assert names == ["outbox", "nids", "detector", "capture"]
    by_name = {c.name: c for c in default_components(str(tmp_path / "c.json"), config=cfg)}
    assert by_name["nids"].argv[-2:] == ("nids", "run")
