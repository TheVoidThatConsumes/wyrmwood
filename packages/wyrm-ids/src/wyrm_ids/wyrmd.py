"""wyrmd: one supervised service for capture, detection, outbox, and health.

The first M7.0 scope deliberately supervises the existing CLI workers as child
processes. It does not reimplement capture, detection, delivery, or VPN logic.
This keeps the daemon small and lets the established commands keep their
existing privilege and data-path behavior.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Mapping, Sequence

from wyrm import __version__
from wyrm.config import DEFAULT_CONFIG_PATH, Config

LOG = logging.getLogger("wyrm_ids.wyrmd")

STATUS_SCHEMA_VERSION = 1
STATUS_MAX_AGE_SECONDS = 30.0
DEFAULT_HEALTH_INTERVAL = 60.0
DEFAULT_BACKOFF_INITIAL = 1.0
DEFAULT_BACKOFF_MAX = 60.0
DEFAULT_STABLE_SECONDS = 60.0
DEFAULT_STOP_TIMEOUT = 20.0

Spawn = Callable[[Sequence[str]], object]
Clock = Callable[[], float]
Sleeper = Callable[[float], None]


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _future_iso(delay: float) -> str:
    return (
        (datetime.now(timezone.utc) + timedelta(seconds=delay))
        .isoformat()
        .replace("+00:00", "Z")
    )


@dataclass(frozen=True)
class Component:
    """One long-running child owned by the supervisor."""

    name: str
    argv: tuple[str, ...]
    restart: bool = True


def _base_argv(config_path: str | os.PathLike[str], *, python: str | None = None) -> tuple[str, ...]:
    return (
        python or sys.executable,
        "-m",
        "wyrm",
        "--config",
        str(config_path),
    )


def default_components(
    config_path: str | os.PathLike[str],
    *,
    python: str | None = None,
    config=None,
) -> tuple[Component, ...]:
    """Return the approved M7.0 workers, in start order.

    Outbox is first so delivery is available before the detector produces
    work. Capture is last so a monitor-mode failure cannot delay the local
    pipeline. VPN, honeypot, and retention are intentionally absent. When
    mirror.enabled is set, the AP mirror-port / SPAN capture runs as an
    additional supervised child.
    """
    base = _base_argv(config_path, python=python)
    components: list[Component] = [
        Component("outbox", base + ("outbox", "run", "--interval", "2")),
        Component("detector", base + ("watchdog", "--interval", "2")),
        Component("capture", base + ("capture",)),
    ]
    if config is not None and config.mirror.enabled:
        components.append(
            Component("mirror", base + ("mirror", "capture"), restart=True)
        )
    return tuple(components)


def health_argv(
    config_path: str | os.PathLike[str], *, python: str | None = None
) -> tuple[str, ...]:
    return _base_argv(config_path, python=python) + ("health", "emit")


def status_path(config: Config) -> Path:
    return Path(config.state_dir) / "wyrmd.json"


@dataclass
class _Runtime:
    component: Component
    proc: object | None = None
    state: str = "pending"
    restarts: int = 0
    failures: int = 0
    last_exit_code: int | None = None
    last_started_at: str | None = None
    last_exit_at: str | None = None
    next_restart_at: str | None = None
    next_restart_mono: float | None = None
    started_mono: float | None = None
    last_error: str | None = None


class Supervisor:
    """Supervise approved Wyrm workers with restart backoff and clean stops."""

    def __init__(
        self,
        config: Config,
        config_path: str | os.PathLike[str],
        *,
        components: Sequence[Component] | None = None,
        health_command: Sequence[str] | None = None,
        health_interval: float = DEFAULT_HEALTH_INTERVAL,
        backoff_initial: float = DEFAULT_BACKOFF_INITIAL,
        backoff_max: float = DEFAULT_BACKOFF_MAX,
        stable_seconds: float = DEFAULT_STABLE_SECONDS,
        stop_timeout: float = DEFAULT_STOP_TIMEOUT,
        network_interval: float = 15.0,
        status_file: str | os.PathLike[str] | None = None,
        spawn: Spawn | None = None,
        clock: Clock = time.monotonic,
        sleep: Sleeper = time.sleep,
        environ: Mapping[str, str] | None = None,
    ) -> None:
        self.config = config
        self.config_path = str(config_path)
        self.components = tuple(
            components
            if components is not None
            else default_components(config_path, config=self.config)
        )
        self.health_command = (
            tuple(health_command)
            if health_command is not None
            else health_argv(config_path)
        )
        self.health_interval = max(0.1, float(health_interval))
        self.backoff_initial = max(0.1, float(backoff_initial))
        self.backoff_max = max(self.backoff_initial, float(backoff_max))
        self.stable_seconds = max(0.0, float(stable_seconds))
        self.stop_timeout = max(0.1, float(stop_timeout))
        self.network_interval = max(0.0, float(network_interval))
        self.status_file = (
            Path(status_file) if status_file is not None else status_path(config)
        )
        self._spawn = spawn or self._default_spawn
        self._clock = clock
        self._sleep = sleep
        self._env = dict(environ or os.environ)
        self._env.setdefault("PYTHONDONTWRITEBYTECODE", "1")
        self._stop_event = threading.Event()
        self._runtimes = [_Runtime(component) for component in self.components]
        self._health_proc: object | None = None
        self._health_last_started_at: str | None = None
        self._health_last_exit_at: str | None = None
        self._health_last_exit_code: int | None = None
        self._health_last_error: str | None = None
        self._next_health_mono = 0.0
        self._started_at: str | None = None
        self._running = False
        self._stopping = False
        self._last_status_write = -1.0
        self._last_status_payload: str | None = None
        self._next_network_mono = 0.0
        self._network_first = True
        self._network_reconciler = None
        self._control_server = None
        self._fleet_agent = None

    @staticmethod
    def _drop_caps_argv(argv: Sequence[str]) -> list[str]:
        """Run a non-capture child without ambient/inheritable capabilities."""
        setpriv = shutil.which("setpriv")
        if not setpriv:
            LOG.warning(
                "setpriv not found; detector/outbox children may inherit "
                "ambient capabilities"
            )
            return list(argv)
        return [
            setpriv,
            "--ambient-caps=-all",
            "--inh-caps=-all",
            "--",
            *argv,
        ]

    def _default_spawn(
        self, argv: Sequence[str], *, drop_caps: bool = False
    ) -> object:
        command = self._drop_caps_argv(argv) if drop_caps else list(argv)
        return subprocess.Popen(
            command,
            env=self._env,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )

    def _backoff(self, failures: int) -> float:
        exponent = min(max(failures - 1, 0), 16)
        return min(self.backoff_max, self.backoff_initial * (2**exponent))

    def _start_runtime(self, runtime: _Runtime) -> None:
        now = self._clock()
        try:
            proc = self._spawn(
                runtime.component.argv,
                drop_caps=runtime.component.name not in {"capture", "mirror"},
            )
        except Exception as exc:  # a missing executable must not kill the daemon
            runtime.state = "restarting"
            runtime.restarts += 1
            runtime.failures += 1
            runtime.last_error = str(exc)
            delay = self._backoff(runtime.failures)
            runtime.next_restart_mono = now + delay
            runtime.next_restart_at = _future_iso(delay)
            LOG.error("could not start %s: %s", runtime.component.name, exc)
            return
        runtime.proc = proc
        runtime.state = "running"
        runtime.started_mono = now
        runtime.last_started_at = now_iso()
        runtime.last_error = None
        runtime.next_restart_mono = None
        runtime.next_restart_at = None
        LOG.info(
            "started %s pid=%s",
            runtime.component.name,
            getattr(proc, "pid", "?"),
        )

    def _handle_exit(self, runtime: _Runtime, code: int | None) -> None:
        now = self._clock()
        runtime.proc = None
        runtime.last_exit_code = code
        runtime.last_exit_at = now_iso()
        if runtime.started_mono is not None:
            uptime = now - runtime.started_mono
            if uptime >= self.stable_seconds:
                runtime.failures = 0
        runtime.started_mono = None
        if not runtime.component.restart or self._stopping:
            runtime.state = "stopped"
            runtime.next_restart_mono = None
            runtime.next_restart_at = None
            return
        runtime.failures += 1
        runtime.restarts += 1
        delay = self._backoff(runtime.failures)
        runtime.state = "restarting"
        runtime.next_restart_mono = now + delay
        runtime.next_restart_at = _future_iso(delay)
        LOG.warning(
            "%s exited rc=%s; restart in %.1fs",
            runtime.component.name,
            code,
            delay,
        )

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._stopping = False
        self._stop_event.clear()
        self._started_at = now_iso()
        for runtime in self._runtimes:
            self._start_runtime(runtime)
        self._next_health_mono = self._clock() + self.health_interval
        if self.config.control.enabled:
            try:
                from .control import ControlServer

                self._control_server = ControlServer(self.config)
                self._control_server.start()
            except Exception:
                LOG.exception("control API failed to start; continuing")
                self._control_server = None
        if self.config.fleet.enabled:
            try:
                from .fleet import FleetAgent

                self._fleet_agent = FleetAgent(self.config)
                self._fleet_agent.start()
            except Exception:
                LOG.exception("fleet config-agent failed to start; continuing")
                self._fleet_agent = None
        self._write_status(force=True)
        LOG.info("wyrmd started pid=%s", os.getpid())

    def tick(self) -> bool:
        now = self._clock()
        for runtime in self._runtimes:
            if runtime.proc is not None:
                code = getattr(runtime.proc, "poll", lambda: None)()
                if code is not None:
                    self._handle_exit(runtime, code)
            elif (
                runtime.state == "restarting"
                and runtime.next_restart_mono is not None
                and now >= runtime.next_restart_mono
            ):
                self._start_runtime(runtime)
        self._tick_health(now)
        self._tick_network(now)
        self._write_status()
        return any(
            runtime.state in {"running", "restarting"} for runtime in self._runtimes
        )

    def _tick_network(self, now: float) -> None:
        """Reconcile the VPN firewall when the uplink network changes."""
        if self.network_interval <= 0:
            return
        if now < self._next_network_mono:
            return
        self._next_network_mono = now + self.network_interval
        try:
            if self._network_reconciler is None:
                from wyrm_vpn.netwatch import NetworkReconciler

                self._network_reconciler = NetworkReconciler(self.config)
            force = self._network_first
            self._network_first = False
            self._network_reconciler.reconcile(force=force)
        except Exception:
            # A firewall/tool failure must never take the sensor down.
            LOG.exception("network reconciliation failed; continuing")

    def _tick_health(self, now: float) -> None:
        if not self.health_command:
            return
        if self._health_proc is not None:
            code = getattr(self._health_proc, "poll", lambda: None)()
            if code is not None:
                self._health_last_exit_code = code
                self._health_last_exit_at = now_iso()
                self._health_proc = None
                if code == 0:
                    self._health_last_error = None
                else:
                    self._health_last_error = f"health emit exited rc={code}"
                    LOG.warning(self._health_last_error)
        if now < self._next_health_mono:
            return
        if self._health_proc is not None:
            LOG.warning("health emit still running; skipping this interval")
        else:
            try:
                self._health_proc = self._spawn(
                    self.health_command, drop_caps=True
                )
                self._health_last_started_at = now_iso()
                self._health_last_error = None
            except Exception as exc:
                self._health_last_error = str(exc)
                LOG.error("could not start health emit: %s", exc)
        self._next_health_mono = now + self.health_interval

    def _stop_process(
        self, proc: object, name: str, *, timeout: float | None = None
    ) -> int | None:
        if getattr(proc, "poll", lambda: None)() is not None:
            return getattr(proc, "returncode", None)
        deadline = time.monotonic() + (
            self.stop_timeout if timeout is None else max(0.1, timeout)
        )

        def remaining() -> float:
            return max(0.1, deadline - time.monotonic())

        try:
            proc.send_signal(signal.SIGINT)  # existing workers catch KeyboardInterrupt
        except (ProcessLookupError, OSError):
            return getattr(proc, "returncode", None)
        try:
            return proc.wait(timeout=remaining())
        except subprocess.TimeoutExpired:
            pass
        try:
            proc.terminate()
        except (ProcessLookupError, OSError):
            return getattr(proc, "returncode", None)
        try:
            return proc.wait(timeout=remaining())
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except (ProcessLookupError, OSError):
                return getattr(proc, "returncode", None)
            try:
                return proc.wait(timeout=remaining())
            except subprocess.TimeoutExpired:
                LOG.error("%s did not exit after SIGKILL", name)
                return getattr(proc, "returncode", None)

    def stop(self) -> None:
        if not self._running:
            return
        self._stopping = True
        self._write_status(force=True)
        if self._fleet_agent is not None:
            try:
                self._fleet_agent.stop()
            except Exception:
                LOG.exception("fleet config-agent failed to stop cleanly")
            self._fleet_agent = None
        try:
            from wyrm_vpn.mdns import stop as mdns_stop

            mdns_stop(self.config)
        except Exception:
            LOG.exception("mDNS responder failed to stop cleanly")
        if self._control_server is not None:
            try:
                self._control_server.stop()
            except Exception:
                LOG.exception("control API failed to stop cleanly")
            self._control_server = None
        deadline = time.monotonic() + self.stop_timeout
        if self._health_proc is not None:
            self._stop_process(
                self._health_proc,
                "health",
                timeout=min(2.0, max(0.1, deadline - time.monotonic())),
            )
            self._health_proc = None
        for runtime in reversed(self._runtimes):
            if runtime.proc is not None:
                code = self._stop_process(
                    runtime.proc,
                    runtime.component.name,
                    timeout=max(0.1, deadline - time.monotonic()),
                )
                runtime.proc = None
                runtime.last_exit_code = code
                runtime.last_exit_at = now_iso()
            runtime.state = "stopped"
            runtime.next_restart_mono = None
            runtime.next_restart_at = None
        self._running = False
        self._stopping = False
        self._write_status(force=True)
        LOG.info("wyrmd stopped")

    def run_forever(self) -> int:
        previous: dict[int, object] = {}
        if threading.current_thread() is threading.main_thread():
            for signum in (signal.SIGINT, signal.SIGTERM):
                previous[signum] = signal.getsignal(signum)
                signal.signal(signum, self._signal_stop)
        try:
            self.start()
            while not self._stop_event.is_set():
                try:
                    self.tick()
                except Exception:
                    LOG.exception("supervisor tick failed; continuing")
                self._sleep(0.5)
        finally:
            self.stop()
            for signum, handler in previous.items():
                signal.signal(signum, handler)
        return 0

    def _signal_stop(self, _signum, _frame) -> None:
        LOG.info("shutdown requested")
        self._stop_event.set()

    def status(self) -> dict:
        components = {}
        for runtime in self._runtimes:
            components[runtime.component.name] = {
                "state": runtime.state,
                "pid": getattr(runtime.proc, "pid", None)
                if runtime.proc is not None
                else None,
                "restarts": runtime.restarts,
                "last_exit_code": runtime.last_exit_code,
                "last_started_at": runtime.last_started_at,
                "last_exit_at": runtime.last_exit_at,
                "next_restart_at": runtime.next_restart_at,
                "last_error": runtime.last_error,
            }
        return {
            "schema_version": STATUS_SCHEMA_VERSION,
            "pid": os.getpid(),
            "started_at": self._started_at,
            "updated_at": now_iso(),
            "running": self._running,
            "stopping": self._stopping,
            "config_path": self.config_path,
            "components": components,
            "health": {
                "interval_s": self.health_interval,
                "last_started_at": self._health_last_started_at,
                "last_exit_at": self._health_last_exit_at,
                "last_exit_code": self._health_last_exit_code,
                "last_error": self._health_last_error,
            },
        }

    def _write_status(self, *, force: bool = False) -> None:
        now = self._clock()
        if not force and now - self._last_status_write < 1.0:
            return
        payload = json.dumps(self.status(), indent=2, sort_keys=True) + "\n"
        if not force and payload == self._last_status_payload:
            self._last_status_write = now
            return
        try:
            self.status_file.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.status_file.with_name(self.status_file.name + ".tmp")
            tmp.write_text(payload, encoding="utf-8")
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.status_file)
        except OSError as exc:
            LOG.warning("could not write status %s: %s", self.status_file, exc)
            return
        self._last_status_write = now
        self._last_status_payload = payload


def read_status(
    config: Config,
    *,
    max_age: float = STATUS_MAX_AGE_SECONDS,
    now: datetime | None = None,
) -> dict | None:
    path = status_path(config)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("schema_version") != STATUS_SCHEMA_VERSION:
        return None
    pid = data.get("pid")
    if not isinstance(pid, int) or pid <= 1:
        # pid 1 is never the supervised worker; a forged file must not be
        # able to claim the init process as a healthy sensor.
        return None
    try:
        os.kill(pid, 0)
    except OSError:
        return None
    updated = _parse_iso(data.get("updated_at"))
    if updated is None:
        return None
    current = now or datetime.now(timezone.utc)
    if (current - updated).total_seconds() > max_age:
        return None
    return data


_STATE_MAP = {
    "running": "active",
    "restarting": "activating",
    "pending": "activating",
    "stopped": "inactive",
}


def component_states(
    config: Config,
    *,
    max_age: float = STATUS_MAX_AGE_SECONDS,
    now: datetime | None = None,
) -> dict[str, str]:
    data = read_status(config, max_age=max_age, now=now)
    if not data:
        return {}
    components = data.get("components")
    if not isinstance(components, dict):
        return {}
    result: dict[str, str] = {}
    for name, component in components.items():
        if not isinstance(component, dict):
            continue
        result[str(name)] = _STATE_MAP.get(str(component.get("state")), "unknown")
    return result


def _status_command(args) -> int:
    try:
        config = Config.load(args.config)
    except (FileNotFoundError, ValueError) as exc:
        print(f"wyrmd: {exc}", file=sys.stderr)
        return 2
    data = read_status(config, max_age=args.max_age)
    if data is None:
        if args.json:
            print(json.dumps({"status": "not-running"}, sort_keys=True))
        else:
            print("wyrmd: not running")
        return 1
    if args.json:
        print(json.dumps(data, indent=2, sort_keys=True))
        return 0
    print(f"wyrmd: running pid={data.get('pid')} updated={data.get('updated_at')}")
    for name, component in sorted((data.get("components") or {}).items()):
        print(
            f"  {name}: {component.get('state')} "
            f"pid={component.get('pid')} restarts={component.get('restarts')}"
        )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="wyrmd",
        description="wyrm supervised service (capture, detector, outbox, health)",
    )
    parser.add_argument("--config", default=DEFAULT_CONFIG_PATH)
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run", help="run the supervised service")
    run.add_argument("--health-interval", type=float, default=DEFAULT_HEALTH_INTERVAL)
    run.add_argument("--backoff-initial", type=float, default=DEFAULT_BACKOFF_INITIAL)
    run.add_argument("--backoff-max", type=float, default=DEFAULT_BACKOFF_MAX)
    run.add_argument("--stable-seconds", type=float, default=DEFAULT_STABLE_SECONDS)
    run.add_argument("--stop-timeout", type=float, default=DEFAULT_STOP_TIMEOUT)
    run.add_argument(
        "--network-interval",
        type=float,
        default=15.0,
        help="seconds between VPN uplink reconciliation checks (0 disables)",
    )
    status = sub.add_parser("status", help="show daemon status")
    status.add_argument("--json", action="store_true")
    status.add_argument("--max-age", type=float, default=STATUS_MAX_AGE_SECONDS)
    args = parser.parse_args(argv)
    if args.command == "status":
        return _status_command(args)
    try:
        config = Config.load(args.config)
    except (FileNotFoundError, ValueError) as exc:
        print(f"wyrmd: {exc}", file=sys.stderr)
        return 2
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    supervisor = Supervisor(
        config,
        args.config,
        health_interval=args.health_interval,
        backoff_initial=args.backoff_initial,
        backoff_max=args.backoff_max,
        stable_seconds=args.stable_seconds,
        stop_timeout=args.stop_timeout,
        network_interval=args.network_interval,
    )
    return supervisor.run_forever()


if __name__ == "__main__":
    raise SystemExit(main())
