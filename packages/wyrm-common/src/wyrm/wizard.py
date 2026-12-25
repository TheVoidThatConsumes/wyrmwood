"""One-command install and first-run wizard for the Wyrmwood appliance.

The appliance is same-LAN and offline-first: this wizard never configures a
public relay, a cloud tenant, or a cross-network tunnel. It writes a validated
config, optionally wires the remote Oculi SIEM sink, and on a root host runs
the packaged ``packaging/install.sh`` (or enables the already-installed
``wyrmd`` unit). Secrets are only ever read from files and are never printed
or placed on a command line.

Typical use::

    sudo wyrm install --interface wlan1 --channel 6
    sudo wyrm install --siem remote \
        --oculi-url https://oculi.example:8443 \
        --token-file /root/oculi.token
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
import time
from dataclasses import asdict
from pathlib import Path
from typing import Callable, Sequence

from .config import DEFAULT_CONFIG_PATH, Config

VPN_CHOICES = ("none", "wireguard", "strongswan")
SIEM_CHOICES = ("none", "local", "remote")
LAN_ONLY_NOTE = (
    "same-LAN / offline-first: no public relay, cloud tenant, or "
    "cross-network tunnel is configured"
)

CommandRunner = Callable[[Sequence[str]], int]


class WizardError(ValueError):
    """An operator-fixable first-run problem."""


def _get(args, name, default=None):
    return getattr(args, name, default)


def _run_command(command: Sequence[str]) -> int:
    return int(subprocess.run(list(command), check=False).returncode)


def _serialized(config: Config) -> str:
    return json.dumps(asdict(config), indent=2, sort_keys=True) + "\n"


def _default_install_script() -> Path | None:
    """Locate packaging/install.sh without assuming the current directory.

    ``WYRM_INSTALL_SCRIPT`` exists for packaged wrappers and for tests that
    substitute a recording stub. The normal source-checkout layout is
    ``<repo>/src/wyrm/wizard.py`` -> ``<repo>/packaging/install.sh``.
    """
    override = os.environ.get("WYRM_INSTALL_SCRIPT")
    if override:
        return Path(override)
    candidate = Path(__file__).resolve().parents[2] / "packaging" / "install.sh"
    return candidate if candidate.is_file() else None


def _prompt(input_fn, text: str, default: str | None) -> str:
    hint = f" [{default}]" if default not in (None, "") else ""
    try:
        answer = input_fn(f"{text}{hint}: ")
    except EOFError:
        answer = ""
    answer = str(answer).strip()
    if answer:
        return answer
    return "" if default is None else str(default)


def _prompt_choice(
    input_fn, text: str, default: str, choices: Sequence[str]
) -> str:
    for _ in range(5):
        answer = _prompt(input_fn, f"{text} ({'/'.join(choices)})", default).lower()
        if answer in choices:
            return answer
        print(
            f"wyrm: choose one of: {', '.join(choices)}",
            file=sys.stderr,
        )
    raise WizardError(f"{text} must be one of: {', '.join(choices)}")


def _prompt_channel(input_fn, default: int | None) -> int:
    for _ in range(5):
        raw = _prompt(
            input_fn, "Monitor channel", "" if default is None else str(default)
        )
        try:
            channel = int(raw)
        except ValueError:
            print("wyrm: channel must be an integer 1..233", file=sys.stderr)
            continue
        if 1 <= channel <= 233:
            return channel
        print("wyrm: channel must be 1..233", file=sys.stderr)
    raise WizardError("channel must be an integer 1..233")


def _is_interactive(args, input_fn, interactive: bool | None) -> bool:
    if interactive is not None:
        return bool(interactive)
    if bool(_get(args, "non_interactive", False)):
        return False
    # A caller that supplies input_fn is driving prompts explicitly. Outside
    # that, only a real terminal gets the question-and-answer flow; a pipe or
    # cron job stays fully scriptable.
    if input_fn is not input:
        return True
    try:
        return bool(sys.stdin.isatty())
    except (AttributeError, ValueError):
        return False


def _normalise(args) -> tuple[str, int | None, str, str]:
    interface = str(_get(args, "interface", "wlan1") or "wlan1")
    channel = _get(args, "channel", 6)
    if isinstance(channel, str) and channel.strip():
        try:
            channel = int(channel.strip())
        except ValueError as exc:
            raise WizardError("channel must be an integer 1..233") from exc
    vpn = str(_get(args, "vpn", "none") or "none").lower()
    siem = str(_get(args, "siem", "none") or "none").lower()
    if vpn not in VPN_CHOICES:
        raise WizardError(f"vpn must be one of: {', '.join(VPN_CHOICES)}")
    if siem not in SIEM_CHOICES:
        raise WizardError(f"siem must be one of: {', '.join(SIEM_CHOICES)}")
    return interface, channel, vpn, siem


def _read_token(path: str) -> str:
    """Read a bearer token without ever printing its contents."""
    p = Path(path)
    try:
        st = os.stat(p)
    except OSError as exc:
        raise WizardError(f"cannot read token file: {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise WizardError("token file must be a regular file")
    if stat.S_IMODE(st.st_mode) & 0o077:
        print(
            f"wyrm: warning: token file {p} is group/other readable; chmod 0600 it",
            file=sys.stderr,
        )
    try:
        token = p.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError) as exc:
        # Do not include file contents in the error.
        raise WizardError(f"cannot read token file: {exc}") from exc
    if not token:
        raise WizardError("token file is empty")
    return token


def _clear_remote_siem(config: Config) -> None:
    outputs = config.outputs
    outputs.oculi_url = None
    outputs.oculi_token = None
    outputs.oculi_ca = None
    outputs.oculi_ca_sha256 = None
    outputs.oculi_cert = None
    outputs.oculi_key = None
    outputs.oculi_host = None


def _build_config(
    args,
    *,
    existing: Config | None,
    interactive: bool,
    input_fn,
) -> tuple[Config, str, str]:
    interface, channel, vpn, siem = _normalise(args)
    oculi_url = _get(args, "oculi_url")
    token_file = _get(args, "token_file")

    if interactive:
        interface = _prompt(input_fn, "Monitor interface", interface)
        channel = _prompt_channel(input_fn, channel)
        vpn = _prompt_choice(input_fn, "VPN", vpn, VPN_CHOICES)
        siem = _prompt_choice(input_fn, "SIEM", siem, SIEM_CHOICES)
        if siem == "remote":
            oculi_url = _prompt(input_fn, "Oculi URL", oculi_url or "")
            token_file = _prompt(
                input_fn,
                "Oculi token file (contents are never echoed)",
                token_file or "",
            )

    config = existing if existing is not None else Config()
    if existing is None:
        # Match packaging/install.sh's fresh-sensor default: follow the active
        # uplink instead of sitting on an installer placeholder channel.
        config.capture.follow_uplink = True
    config.interface = interface
    config.channel = channel

    if siem == "remote":
        if not oculi_url:
            raise WizardError("remote SIEM requires --oculi-url")
        if not token_file:
            raise WizardError("remote SIEM requires --token-file")
        token = _read_token(str(token_file))
        config.outputs.oculi_url = str(oculi_url).strip()
        config.outputs.oculi_token = token
        config.outputs.oculi_source = "wyrm-ids"
    else:
        if oculi_url or token_file:
            print(
                "wyrm: note: --oculi-url/--token-file apply only to "
                "--siem remote; ignoring them",
                file=sys.stderr,
            )
        _clear_remote_siem(config)

    if vpn == "none":
        config.vpn.enabled = False
    elif vpn == "wireguard":
        config.vpn.provider = "wireguard"
        config.vpn.enabled = True
        config.vpn.endpoint_mode = "lan"
    else:
        # strongSwan needs a PSK/certificate before it can be enabled. Keep an
        # already-working setup enabled; otherwise select the provider and
        # let the operator finish with `wyrm vpn enable-ikev2`.
        already_enabled = bool(
            existing is not None
            and existing.vpn.provider == "strongswan"
            and existing.vpn.enabled
        )
        config.vpn.provider = "strongswan"
        config.vpn.endpoint_mode = "lan"
        config.vpn.enabled = already_enabled

    config.validate()
    return config, vpn, siem


def _service_commands(
    config: Config,
    *,
    config_path: Path,
    vpn: str,
    install_script: Path | None,
    explicit_script: bool,
) -> tuple[list[list[str]], str, bool, bool]:
    """Return (commands, note, service_install_expected, native_host_setup).

    A custom ``--config`` path cannot be handed to the packaged units (they
    are hard-wired to /etc/wyrm/config.json), so this is a config-only run in
    that case. Injected scripts are an explicit caller decision and always run.
    """
    custom_config = config_path != Path(DEFAULT_CONFIG_PATH)
    script = install_script if install_script is not None else _default_install_script()

    if custom_config and not explicit_script:
        return (
            [],
            "custom --config path: packaged systemd units use "
            "/etc/wyrm/config.json; service install skipped",
            False,
            False,
        )
    if script is not None:
        if not script.is_file():
            return [], f"installer not found: {script}", True, False
        command = [
            "bash",
            str(script),
            "--interface",
            str(config.interface),
            "--channel",
            str(config.channel if config.channel is not None else 6),
        ]
        if vpn == "strongswan":
            command.append("--with-ikev2")
        # Never pass an Oculi token: install.sh accepts one inline, but the
        # token is already in the 0600 config and must not enter argv.
        return [command], "", True, False
    if not shutil.which("systemctl"):
        return (
            [],
            "systemctl not found; config written but services not installed",
            True,
            False,
        )
    # Wheel install: no packaging/ checkout, but the units are bundled and
    # the host layout can be created directly (see wyrm.sysinstall).
    return [], "", True, True


def _vpn_summary(choice: str, config: Config) -> str:
    if choice == "none":
        return "none (disabled; LAN-only)"
    if choice == "wireguard":
        return (
            "wireguard selected and enabled in config, LAN endpoint only "
            "(apply + add peers after install; no public relay)"
        )
    if config.vpn.enabled:
        return "strongswan enabled (LAN clients only)"
    return (
        "strongswan provider selected but not enabled; finish with "
        "`wyrm vpn enable-ikev2 --psk`"
    )


def _siem_summary(choice: str) -> str:
    if choice == "remote":
        return (
            "remote Oculi sink at the operator-provided URL "
            "(token stored in config; no relay or cloud service is added)"
        )
    if choice == "local":
        return "local only (alerts stay in the local JSONL store)"
    return "none (local JSONL alerts only; offline-first)"


def _print_plan(
    *,
    config_path: Path,
    config: Config,
    vpn: str,
    siem: str,
    commands: Sequence[Sequence[str]],
    note: str,
    exists: bool,
    yes: bool,
    native_setup: bool = False,
) -> None:
    print("wyrm install (dry run): no files written, no services changed")
    print(f"  config:    {config_path}")
    print(f"  interface: {config.interface}")
    print(
        f"  channel:   {config.channel}"
        + (" (follows uplink)" if config.capture.follow_uplink else "")
    )
    print(f"  vpn:       {_vpn_summary(vpn, config)}")
    print(f"  siem:      {_siem_summary(siem)}")
    if siem == "remote":
        print("  oculi:    token would be read from the token file; value never printed")
    print("planned actions:")
    if exists and not yes:
        print(
            f"  - keep existing {config_path}; pass --yes (or confirm "
            "interactively) to allow replacement"
        )
        print("  - without that confirmation, the command exits without changing services")
        for command in commands:
            print(
                "  - after confirmation, run "
                + " ".join(shlex.quote(part) for part in command)
            )
        if note:
            print(f"  - {note}")
    else:
        print(f"  - write {config_path} via Config.save (0600 for new files)")
        if native_setup:
            print(
                "  - create the wyrm service user, install the bundled "
                "systemd units and start wyrmd"
            )
        if commands:
            for command in commands:
                print("  - run " + " ".join(shlex.quote(part) for part in command))
        elif note:
            print(f"  - {note}")
        else:
            print("  - no service commands")
    print(f"  - {LAN_ONLY_NOTE}")


def _backup(path: Path) -> Path:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    backup = path.with_name(f"{path.name}.bak-{stamp}")
    counter = 1
    while backup.exists():
        backup = path.with_name(f"{path.name}.bak-{stamp}-{counter}")
        counter += 1
    shutil.copy2(path, backup)
    # The config can carry a bearer token; a backup must not be more readable
    # than the original secret file.
    os.chmod(backup, 0o600)
    return backup


def _print_next_steps(config: Config, vpn: str, siem: str) -> None:
    print("next:")
    print("  sudo wyrm doctor")
    print("  sudo wyrm status")
    if vpn == "wireguard":
        print("  sudo wyrm vpn apply")
        print("  sudo systemctl enable --now wyrm-vpn.service")
        print("  sudo wyrm vpn add-peer --name <device>")
    elif vpn == "strongswan":
        if config.vpn.enabled:
            print("  sudo wyrm doctor   # verify the existing strongSwan setup")
        else:
            print("  sudo wyrm vpn enable-ikev2 --psk   # LAN clients only")
    if siem == "remote":
        print("  sudo wyrm outbox status   # confirm the Oculi sink is draining")
    print(f"  {LAN_ONLY_NOTE}")


def run_install(
    args,
    *,
    input_fn=input,
    dry_run: bool = False,
    interactive: bool | None = None,
    install_script: Path | None = None,
    command_runner: CommandRunner | None = None,
) -> int:
    """Run the install/first-run wizard.

    ``input_fn``, ``install_script`` and ``command_runner`` are injection
    points for tests and packaging wrappers; the CLI uses the defaults.
    ``install_script`` is explicit, so it runs even for a custom ``--config``
    path and is the supported way to test the one-command path without
    touching systemd.
    """
    if bool(_get(args, "dry_run", False)):
        dry_run = True
    if install_script is not None:
        install_script = Path(install_script)
    is_interactive = _is_interactive(args, input_fn, interactive)
    config_path = Path(str(_get(args, "config", DEFAULT_CONFIG_PATH) or DEFAULT_CONFIG_PATH))
    yes = bool(_get(args, "yes", False))
    if config_path.is_symlink():
        print(
            f"wyrm: refusing to use a symlinked config path: {config_path}",
            file=sys.stderr,
        )
        return 2
    exists = config_path.exists()

    # Existing configs are preserved unless the operator asked for --yes or
    # explicitly confirmed. Dry-run never prompts and never writes.
    if exists and not dry_run and not yes:
        if not is_interactive:
            print(
                f"wyrm: {config_path} exists; pass --yes to replace it "
                "(or run interactively to confirm)",
                file=sys.stderr,
            )
            return 1
        answer = _prompt(
            input_fn,
            f"Config {config_path} exists. Replace it?",
            "no",
        ).lower()
        if answer not in {"y", "yes"}:
            print("wyrm: existing config preserved")
            return 1

    existing: Config | None = None
    if exists:
        try:
            existing = Config.load(config_path)
        except (OSError, TypeError, ValueError) as exc:
            print(
                f"wyrm: existing config {config_path} is not usable ({exc}); "
                "rebuilding it from defaults",
                file=sys.stderr,
            )
            existing = None

    try:
        config, vpn, siem = _build_config(
            args,
            existing=existing,
            interactive=is_interactive and not dry_run,
            input_fn=input_fn,
        )
    except WizardError as exc:
        print(f"wyrm: {exc}", file=sys.stderr)
        return 2
    except (ValueError, TypeError) as exc:
        # Config.validate(): report the field error, never a secret value.
        print(f"wyrm: {exc}", file=sys.stderr)
        return 2

    explicit_script = install_script is not None or bool(
        os.environ.get("WYRM_INSTALL_SCRIPT")
    )
    commands, note, service_required, native_setup = _service_commands(
        config,
        config_path=config_path,
        vpn=vpn,
        install_script=install_script,
        explicit_script=explicit_script,
    )

    if dry_run:
        _print_plan(
            config_path=config_path,
            config=config,
            vpn=vpn,
            siem=siem,
            commands=commands,
            note=note,
            exists=exists,
            yes=yes,
            native_setup=native_setup,
        )
        return 0

    if exists:
        try:
            unchanged = config_path.read_text(encoding="utf-8") == _serialized(config)
        except (OSError, TypeError):
            unchanged = False
        if not unchanged:
            try:
                backup = _backup(config_path)
            except OSError as exc:
                print(f"wyrm: cannot back up existing config: {exc}", file=sys.stderr)
                return 2
            print(f"wyrm: backed up existing config to {backup}")

    try:
        saved = config.save(config_path)
    except (OSError, TypeError, ValueError) as exc:
        print(f"wyrm: cannot write config: {exc}", file=sys.stderr)
        return 2

    print(f"wyrm: wrote {saved} via Config.save (new files are 0600)")
    print(f"  interface: {config.interface}")
    print(
        f"  channel:   {config.channel}"
        + (" (follows uplink)" if config.capture.follow_uplink else "")
    )
    print(f"  vpn:       {_vpn_summary(vpn, config)}")
    print(f"  siem:      {_siem_summary(siem)}")
    if siem == "remote":
        print("  oculi:    configured; bearer token is in the config and was never printed")

    if note:
        print(f"wyrm: {note}")
    if native_setup:
        from .sysinstall import HostInstallError, install_host

        try:
            actions = install_host(config_path)
        except HostInstallError as exc:
            print(f"wyrm: {exc}", file=sys.stderr)
            return 1
        for action in actions:
            print(f"  {action}")
        _print_next_steps(config, vpn, siem)
        return 0
    if service_required and not commands:
        print(
            "wyrm: config was written, but the service install step is "
            "unavailable on this host",
            file=sys.stderr,
        )
        return 1

    runner = command_runner or _run_command
    for command in commands:
        print("wyrm: running " + " ".join(shlex.quote(part) for part in command))
        try:
            result = int(runner(command))
        except OSError as exc:
            print(f"wyrm: command failed: {exc}", file=sys.stderr)
            return 1
        if result != 0:
            print(
                f"wyrm: command failed (exit {result}); config was written",
                file=sys.stderr,
            )
            return 1

    _print_next_steps(config, vpn, siem)
    return 0
