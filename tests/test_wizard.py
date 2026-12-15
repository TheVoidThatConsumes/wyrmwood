from __future__ import annotations

import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from wyrm import wizard
from wyrm.config import Config
from wyrm.wizard import run_install


@pytest.fixture(autouse=True)
def _forbid_systemctl(monkeypatch):
    """Tests must never touch the host's systemd or docker."""
    real_run = wizard.subprocess.run

    def guarded(command, *args, **kwargs):
        first = str(command[0]) if command else ""
        assert "systemctl" not in first, f"test invoked systemd: {command}"
        assert "docker" not in first, f"test invoked docker: {command}"
        return real_run(command, *args, **kwargs)

    monkeypatch.setattr(wizard.subprocess, "run", guarded)


def make_args(tmp_path: Path, **overrides) -> SimpleNamespace:
    values = {
        "config": str(tmp_path / "config.json"),
        "interface": "wlan2",
        "channel": 11,
        "vpn": "none",
        "siem": "none",
        "ocelli_url": None,
        "token_file": None,
        "non_interactive": True,
        "dry_run": False,
        "yes": True,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def write_token(tmp_path: Path, value: str = "sup3r-secret-token-123456") -> Path:
    path = tmp_path / "ocelli.token"
    path.write_text(value + "\n", encoding="utf-8")
    path.chmod(0o600)
    return path


def test_non_interactive_config_generation(tmp_path):
    path = tmp_path / "config.json"
    rc = run_install(make_args(tmp_path), interactive=False)

    assert rc == 0
    assert path.exists()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    config = Config.load(path)
    assert config.interface == "wlan2"
    assert config.channel == 11
    assert config.vpn.enabled is False
    assert config.outputs.ocelli_url is None
    assert config.outputs.ocelli_token is None


def test_dry_run_changes_nothing(tmp_path, capsys):
    path = tmp_path / "config.json"
    token_file = write_token(tmp_path)
    marker = tmp_path / "installer-ran"
    script = tmp_path / "install.sh"
    script.write_text(
        "#!/usr/bin/env bash\n"
        f"touch {marker}\n",
        encoding="utf-8",
    )
    args = make_args(
        tmp_path,
        siem="remote",
        ocelli_url="https://ocelli.lan:8443",
        token_file=str(token_file),
        yes=False,
    )

    def must_not_run(_command):
        raise AssertionError("dry-run executed a command")

    rc = run_install(
        args,
        dry_run=True,
        interactive=False,
        install_script=script,
        command_runner=must_not_run,
    )

    assert rc == 0
    assert not path.exists()
    assert not marker.exists()
    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert "dry run" in output
    assert token_file.read_text(encoding="utf-8").strip() not in output


def test_dry_run_preserves_existing_without_yes(tmp_path):
    path = tmp_path / "config.json"
    Config(interface="wlan9").save(path)
    original = path.read_bytes()

    rc = run_install(
        make_args(tmp_path, yes=False),
        dry_run=True,
        interactive=False,
        install_script=tmp_path / "missing-install.sh",
    )

    assert rc == 0
    assert path.read_bytes() == original


@pytest.mark.parametrize("siem", ["none", "local"])
def test_local_siem_modes_need_no_credentials(tmp_path, siem):
    path = tmp_path / "config.json"
    rc = run_install(make_args(tmp_path, siem=siem), interactive=False)

    assert rc == 0
    config = Config.load(path)
    assert config.outputs.ocelli_url is None
    assert config.outputs.ocelli_token is None


@pytest.mark.parametrize(
    "overrides",
    [
        {"siem": "remote", "ocelli_url": None},
        {"siem": "remote", "ocelli_url": "https://ocelli.lan"},
        {"siem": "remote", "ocelli_url": "https://ocelli.lan", "token_file": "/no/such/token"},
    ],
)
def test_remote_siem_requires_url_and_token(tmp_path, overrides):
    path = tmp_path / "config.json"
    args = make_args(tmp_path, **overrides)

    rc = run_install(args, interactive=False)

    assert rc == 2
    assert not path.exists()


def test_remote_siem_token_is_stored_but_never_printed(tmp_path, capsys):
    token = "s3cr3t-token-value-1234567890"
    token_file = write_token(tmp_path, token)
    path = tmp_path / "config.json"
    args = make_args(
        tmp_path,
        siem="remote",
        ocelli_url="https://ocelli.lan:8443",
        token_file=str(token_file),
    )

    rc = run_install(args, interactive=False)

    assert rc == 0
    config = Config.load(path)
    assert config.outputs.ocelli_url == "https://ocelli.lan:8443"
    assert config.outputs.ocelli_token == token
    captured = capsys.readouterr()
    assert token not in captured.out
    assert token not in captured.err


@pytest.mark.parametrize(
    "field,value",
    [
        ("interface", "bad interface!"),
        ("interface", "x" * 33),
        ("channel", 0),
        ("channel", 234),
        ("channel", -1),
    ],
)
def test_invalid_interface_or_channel_writes_nothing(tmp_path, field, value):
    path = tmp_path / "config.json"
    rc = run_install(make_args(tmp_path, **{field: value}), interactive=False)

    assert rc == 2
    assert not path.exists()


def test_existing_config_requires_yes_in_non_interactive_mode(tmp_path):
    path = tmp_path / "config.json"
    Config(interface="wlan9").save(path)
    original = path.read_bytes()

    rc = run_install(make_args(tmp_path, yes=False), interactive=False)

    assert rc == 1
    assert path.read_bytes() == original


def test_yes_replaces_existing_and_backs_it_up(tmp_path):
    path = tmp_path / "config.json"
    Config(interface="wlan9").save(path)

    rc = run_install(make_args(tmp_path, yes=True), interactive=False)

    assert rc == 0
    assert Config.load(path).interface == "wlan2"
    backups = list(tmp_path.glob("config.json.bak-*"))
    assert len(backups) == 1
    assert stat.S_IMODE(backups[0].stat().st_mode) == 0o600


def test_interactive_decline_preserves_existing_config(tmp_path):
    path = tmp_path / "config.json"
    Config(interface="wlan9").save(path)
    original = path.read_bytes()
    answers = iter(["no"])

    rc = run_install(
        make_args(tmp_path, yes=False),
        input_fn=lambda _prompt: next(answers),
        interactive=True,
    )

    assert rc == 1
    assert path.read_bytes() == original


def test_interactive_confirmation_uses_prompt_defaults(tmp_path):
    path = tmp_path / "config.json"
    Config(interface="wlan9").save(path)
    answers = iter(["yes", "wlan3", "1", "none", "none"])

    rc = run_install(
        make_args(tmp_path, yes=False),
        input_fn=lambda _prompt: next(answers),
        interactive=True,
    )

    assert rc == 0
    config = Config.load(path)
    assert config.interface == "wlan3"
    assert config.channel == 1


def test_idempotent_config_generation(tmp_path):
    path = tmp_path / "config.json"
    args = make_args(tmp_path)

    assert run_install(args, interactive=False) == 0
    first = path.read_bytes()
    assert run_install(args, interactive=False) == 0

    assert path.read_bytes() == first
    assert not list(tmp_path.glob("config.json.bak-*"))


def test_vpn_wireguard_is_lan_only_and_enabled(tmp_path):
    path = tmp_path / "config.json"
    rc = run_install(make_args(tmp_path, vpn="wireguard"), interactive=False)

    assert rc == 0
    config = Config.load(path)
    assert config.vpn.provider == "wireguard"
    assert config.vpn.enabled is True
    assert config.vpn.endpoint_mode == "lan"


def test_vpn_strongswan_selects_provider_without_fake_activation(tmp_path):
    path = tmp_path / "config.json"
    rc = run_install(make_args(tmp_path, vpn="strongswan"), interactive=False)

    assert rc == 0
    config = Config.load(path)
    assert config.vpn.provider == "strongswan"
    assert config.vpn.enabled is False


def test_one_command_runs_fake_installer_without_token_in_argv(tmp_path, capsys):
    token = "argv-must-never-see-this-token"
    token_file = write_token(tmp_path, token)
    log = tmp_path / "argv.log"
    script = tmp_path / "install.sh"
    script.write_text(
        "#!/usr/bin/env bash\n"
        f"printf '%s\\n' \"$@\" > {log}\n",
        encoding="utf-8",
    )
    path = tmp_path / "config.json"
    args = make_args(
        tmp_path,
        siem="remote",
        ocelli_url="https://ocelli.lan:8443",
        token_file=str(token_file),
    )

    rc = run_install(args, interactive=False, install_script=script)

    assert rc == 0
    assert path.exists()
    argv = log.read_text(encoding="utf-8").splitlines()
    assert argv == ["--interface", "wlan2", "--channel", "11"]
    assert token not in " ".join(argv)
    assert token not in capsys.readouterr().out
    assert Config.load(path).outputs.ocelli_token == token


def test_one_command_supports_ikev2_installer_flag(tmp_path):
    log = tmp_path / "argv.log"
    script = tmp_path / "install.sh"
    script.write_text(
        "#!/usr/bin/env bash\n"
        f"printf '%s\\n' \"$@\" > {log}\n",
        encoding="utf-8",
    )

    rc = run_install(
        make_args(tmp_path, vpn="strongswan"),
        interactive=False,
        install_script=script,
    )

    assert rc == 0
    assert log.read_text(encoding="utf-8").splitlines()[-1] == "--with-ikev2"


def test_local_siem_mode_clears_an_existing_remote_sink(tmp_path):
    path = tmp_path / "config.json"
    config = Config()
    config.outputs.ocelli_url = "https://ocelli.lan:8443"
    config.outputs.ocelli_token = "old-token-1234567890"
    config.save(path)

    rc = run_install(make_args(tmp_path, siem="local"), interactive=False)

    assert rc == 0
    config = Config.load(path)
    assert config.outputs.ocelli_url is None
    assert config.outputs.ocelli_token is None


def test_env_installer_override_is_treated_as_explicit(tmp_path, monkeypatch):
    marker = tmp_path / "ran"
    script = tmp_path / "install.sh"
    script.write_text("#!/usr/bin/env bash\ntouch " + str(marker) + "\n")
    monkeypatch.setenv("WYRM_INSTALL_SCRIPT", str(script))
    path = tmp_path / "config.json"

    rc = run_install(make_args(tmp_path), interactive=False)

    assert rc == 0
    assert marker.exists()
    assert path.exists()


def test_installed_host_fallback_enables_wyrmd(tmp_path, monkeypatch):
    path = tmp_path / "config.json"
    monkeypatch.setattr(wizard, "DEFAULT_CONFIG_PATH", str(path))
    monkeypatch.setattr(wizard, "_default_install_script", lambda: None)
    monkeypatch.setattr(wizard.shutil, "which", lambda _name: "/bin/systemctl")
    commands: list[list[str]] = []

    rc = run_install(
        make_args(tmp_path),
        interactive=False,
        command_runner=lambda command: commands.append(list(command)) or 0,
    )

    assert rc == 0
    assert path.exists()
    assert ["systemctl", "enable", "wyrmd.service"] in commands
    assert ["systemctl", "restart", "wyrmd.service"] in commands


def test_cli_install_dry_run_dispatches(tmp_path, capsys):
    from wyrm_ids.cli import main

    path = tmp_path / "config.json"
    rc = main(
        [
            "install",
            "--config",
            str(path),
            "--interface",
            "wlan4",
            "--channel",
            "1",
            "--non-interactive",
            "--dry-run",
        ]
    )

    assert rc == 0
    assert not path.exists()
    assert "dry run" in capsys.readouterr().out


def test_installer_failure_keeps_written_config(tmp_path):
    path = tmp_path / "config.json"
    script = tmp_path / "install.sh"
    script.write_text("#!/usr/bin/env bash\nexit 3\n", encoding="utf-8")

    rc = run_install(
        make_args(tmp_path),
        interactive=False,
        install_script=script,
    )

    assert rc == 1
    assert path.exists()
    assert Config.load(path).interface == "wlan2"
