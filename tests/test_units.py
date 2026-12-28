from __future__ import annotations

from pathlib import Path

import pytest

PACKAGING = Path(__file__).resolve().parents[1] / "packaging"

SERVICES = [
    "wyrmd.service",
    "wyrm-control.service",
    "wyrm-capture.service",
    "wyrm-detector.service",
    "wyrm-outbox.service",
    "wyrm-health.service",
    "wyrm-monitor.service",
    "wyrm-retention.service",
    "wyrm-vpn.service",
    "wyrm-vpn-watch.service",
    "wyrm-honeypot.service",
]

COMPONENT_UNITS = [
    "wyrm-capture.service",
    "wyrm-detector.service",
    "wyrm-outbox.service",
    "wyrm-health.service",
    "wyrm-health.timer",
]


def unit_text(name: str) -> str:
    return (PACKAGING / name).read_text(encoding="utf-8")


@pytest.mark.parametrize("name", SERVICES)
def test_services_are_hardened(name):
    text = unit_text(name)
    directives = [
        "NoNewPrivileges=yes",
        "PrivateTmp=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "UMask=0077",
    ]
    # The merged VPN unit runs OpenVPN capng privilege-drop and needs its
    # prctl/capset syscalls; it must not carry seccomp/address-family limits.
    if name not in {"wyrm-vpn.service", "wyrm-vpn-watch.service"}:
        directives.append("RestrictAddressFamilies=")
    for directive in directives:
        assert directive in text, f"{name} missing {directive}"


def test_writable_paths_are_limited():
    assert "ReadWritePaths=/var/lib/wyrm/spool" in unit_text("wyrm-capture.service")
    assert "ReadWritePaths=/var/lib/wyrm/state" in unit_text("wyrm-outbox.service")
    assert "ReadWritePaths=/var/lib/wyrm/state" in unit_text("wyrm-health.service")

    daemon = unit_text("wyrmd.service")
    for path in ("/var/lib/wyrm/spool", "/var/lib/wyrm/alerts", "/var/lib/wyrm/state"):
        assert path in daemon

    detector = unit_text("wyrm-detector.service")
    for path in ("/var/lib/wyrm/spool", "/var/lib/wyrm/alerts", "/var/lib/wyrm/state"):
        assert path in detector

    retention = unit_text("wyrm-retention.service")
    for path in ("/var/lib/wyrm/spool", "/var/lib/wyrm/alerts", "/var/lib/wyrm/state"):
        assert path in retention

    vpn = unit_text("wyrm-vpn.service")
    assert (
        "ReadWritePaths=/etc/wireguard /etc/swanctl /var/lib/wyrm /run/wyrm /etc/resolv.conf"
        in vpn
    )
    # Docker rebuilds FORWARD with policy drop; apply must run after it so
    # the forward-accept rules land in DOCKER-USER.
    assert (
        "After=NetworkManager-wait-online.service network-online.target "
        "docker.service" in vpn
    )
    # DHCP/LAN must be established before the firewall is scoped to the LAN.
    assert "NetworkManager-wait-online.service" in vpn
    honeypot = unit_text("wyrm-honeypot.service")
    assert "ReadWritePaths=/var/lib/wyrm/state" in honeypot


def test_installer_does_not_enable_vpn_or_honeypot_units():
    installer = (PACKAGING / "install.sh").read_text(encoding="utf-8")
    # The live VPN/honeypot data-plane units stay opt-in. The read-only
    # liveness timer is safe to enable and is the only exception.
    assert "systemctl enable wyrm-vpn.service" not in installer
    assert "systemctl enable --now wyrm-vpn.service" not in installer
    assert "systemctl enable wyrm-vpn-watch.service" not in installer
    assert "systemctl enable wyrm-honeypot.service" not in installer
    assert "systemctl enable --now wyrm-honeypot.service" not in installer
    assert "systemctl enable --now wyrm-vpn-verify.timer" in installer


def test_installer_enables_supervisor_model_by_default():
    text = unit_text("wyrmd.service")
    assert "ExecStart=/opt/wyrm/venv/bin/wyrmd --config /etc/wyrm/config.json run" in text
    assert "Restart=always" in text
    assert "KillMode=mixed" in text
    assert "TimeoutStopSec=30" in text
    assert "ConditionPathExists=/etc/wyrm/config.json" in text
    assert "CAP_SYS_ADMIN" not in text

    installer = (PACKAGING / "install.sh").read_text(encoding="utf-8")
    assert "packaging/wyrmd.service /etc/systemd/system/" in installer
    # Supervisor model is the default; component mode is opt-in and gated.
    assert "systemctl enable --now wyrmd.service" in installer
    assert '"$COMPONENT_UNITS" = "1"' in installer
    assert "--component-units" in installer
    assert "supervisor model" in installer
    assert "component mode" in installer
    assert "legacy-units" not in installer
    assert "LEGACY_UNITS" not in installer


def test_component_units_are_gated_and_conflict_with_supervisor():
    for name in COMPONENT_UNITS:
        text = unit_text(name)
        assert "ConditionPathExists=/etc/wyrm/component-mode" in text, name
        assert "Conflicts=wyrmd.service" in text, name
    supervisor = unit_text("wyrmd.service")
    conflicts = next(
        line for line in supervisor.splitlines() if line.startswith("Conflicts=")
    )
    for name in (*COMPONENT_UNITS, "wyrm-health.timer"):
        assert name in conflicts
    # Marker is created on opt-in and removed when returning to the supervisor.
    installer = (PACKAGING / "install.sh").read_text(encoding="utf-8")
    assert "touch /etc/wyrm/component-mode" in installer
    assert "rm -f /etc/wyrm/component-mode" in installer


def test_control_unit_uses_dedicated_group_and_not_wyrmd():
    text = unit_text("wyrm-control.service")
    assert "Group=wyrm-control" in text
    assert "SupplementaryGroups=wyrm" in text
    assert "Wants=wyrmd.service" not in text
    assert "ExecStart=/opt/wyrm/venv/bin/wyrm control serve" in text
    enforcer = unit_text("wyrm-enforcer.service")
    assert "wyrm-control" in enforcer
    installer = (PACKAGING / "install.sh").read_text(encoding="utf-8")
    assert "groupadd -r wyrm-control" in installer
    assert "systemctl enable --now wyrm-control.service" in installer
    assert "systemctl enable --now wyrm-enforcer.service" in installer


def test_logrotate_policy_is_bounded():
    text = (PACKAGING / "wyrm.logrotate").read_text(encoding="utf-8")
    assert "/var/log/wyrm/*.log" in text
    assert "rotate 7" in text
    assert "daily" in text
    assert "size 10M" not in text
    assert "create 0640 wyrm wyrm" in text


def test_uninstaller_covers_vpn_and_keeps_data_by_default():
    uninstaller = (PACKAGING / "uninstall.sh").read_text(encoding="utf-8")
    assert "wyrmd.service" in uninstaller
    assert "wyrm-vpn.service" in uninstaller
    assert "wyrm-vpn-watch.service" in uninstaller
    assert "wyrm-honeypot.service" in uninstaller
    assert "kept /etc/wyrm" in uninstaller
    assert "kept /etc/wireguard" in uninstaller


def test_installer_creates_mirror_dir_and_supports_one_shot_wiring():
    installer = (PACKAGING / "install.sh").read_text(encoding="utf-8")
    assert "install -d -m 0750 -o wyrm -g wyrm /var/lib/wyrm/mirror" in installer
    assert "--oculi-url" in installer
    assert "--oculi-token-stdin" in installer
    assert "--oculi-token " not in installer
    assert "--sensor-id" in installer
    assert "config oculi" in installer


def test_deploy_script_creates_mirror_dir_before_reload():
    deploy = (PACKAGING / "deploy-host.sh").read_text(encoding="utf-8")
    assert "install -d -m 0750 -o wyrm -g wyrm /var/lib/wyrm/mirror" in deploy


def test_deploy_script_supports_vpn_suricata_flag():
    deploy = (PACKAGING / "deploy-host.sh").read_text(encoding="utf-8")
    assert "--with-vpn-suricata" in deploy
    assert "suricata-wg0.yaml" in deploy
    assert "suricata-wg0.service" in deploy


def test_suricata_wg0_instance_uses_separate_socket_and_eve():
    yaml = (PACKAGING / "suricata-wg0.yaml").read_text(encoding="utf-8")
    assert "suricata-wg0.socket" in yaml
    assert "wg0-eve.json" in yaml
    assert "interface: wg0" in yaml
    unit = (PACKAGING / "suricata-wg0.service").read_text(encoding="utf-8")
    assert "NoNewPrivileges=yes" in unit
    assert "suricata-wg0.socket" in unit
    assert "--unix-socket" not in unit


def test_suricata_wg0_config_meets_oculi_requirements():
    yaml = (PACKAGING / "suricata-wg0.yaml").read_text(encoding="utf-8")
    assert "community-id: yes" in yaml
    assert "community-id-seed" in yaml
    for record_type in ("- alert:", "- flow", "- dns", "- tls", "- http"):
        assert record_type in yaml
    assert "sensor_id" in yaml  # documented for the agent config, not emitted
    assert "cluster-id: 98" in yaml


def test_release_script_signs_and_checks_tree():
    release = (PACKAGING / ".." / "scripts" / "release.sh").read_text(encoding="utf-8")
    assert "minisign -S" not in release
    assert "status --porcelain" in release
    assert "show HEAD:pyproject.toml" in release
    assert "wyrm-$VERSION.tar.gz" in release
    assert (
        "pyproject.toml README.md README-pypi.md upgrade LICENSE NOTICE "
        "SUPPORT.md "
        "SECURITY.md "
        "TRADEMARK.md MANIFEST.in"
    ) in release
    assert "requirements.lock requirements-hashes.txt packaging" in release
    assert "':(exclude)packaging/deb' packages" in release
    assert "SHA256SUMS" in release
    assert "openssl pkeyutl -sign -rawin" in release
    assert "SHA256SUMS.sig" in release
    assert "SHA256SUMS.mldsa.sig" in release
    assert "must be mode 0600" in release
    assert "must not live inside the repository" in release
    assert "WYRM_SIGN_CRED" in release
    assert "WYRM_SIGN_PASS_FILE" in release
    assert "MINISIGN_PASSWORD" not in release


def test_build_deb_wraps_installer():
    build = (PACKAGING / ".." / "scripts" / "build-deb.sh").read_text(encoding="utf-8")
    assert "dpkg-deb" in build
    assert "--build" in build
    assert "--root-owner-group" in build
    assert "--skip-packages" in build
    assert "packaging/install.sh" in build
    assert "Package: wyrmwood" in build
    assert "userdel wyrm-openvpn" in build
    assert "groupdel wyrm-openvpn" in build
    assert "/etc/suricata/suricata-xfrmi.yaml" in build
    installer = (PACKAGING / "install.sh").read_text(encoding="utf-8")
    assert "--skip-packages" in installer
    assert "--oculi-ca" in installer
    assert "oculi-ca.crt" in installer


def test_uninstaller_removes_wyrm_vpn_artifacts():
    uninstaller = (PACKAGING / "uninstall.sh").read_text(encoding="utf-8")
    assert "suricata-xfrmi.service" in uninstaller
    assert "suricata-xfrmi.yaml" in uninstaller
    assert "SWANCTL_DIR" in uninstaller
    assert "SWANCTL_PSK" in uninstaller
    assert "wyrm.conf" in uninstaller
    assert "wyrm-secrets.conf" in uninstaller
    assert "stamp-wyrm" in uninstaller


def test_deploy_script_supports_signed_releases():
    deploy = (PACKAGING / "deploy-host.sh").read_text(encoding="utf-8")
    assert "--release" in deploy
    assert "--verify-openssl" in deploy
    assert "SHA256SUMS.sig" in deploy
    assert "pkeyutl -verify -rawin" in deploy
    assert "sha256sum -c -" in deploy
    # minisign remains only as the legacy verifier for <= 0.2.x artifacts.
    assert "minisign -V" in deploy
    assert "deploy-minisign.pub" in deploy
    assert "legacy" in deploy
    assert "config-migrate" in deploy
    assert "discovered signed release" in deploy
    assert "sudo bash $0" in deploy


def test_installer_supports_ikev2_flag():
    installer = (PACKAGING / "install.sh").read_text(encoding="utf-8")
    assert "--with-ikev2" in installer
    assert "strongswan" in installer


def test_suricata_wg0_uses_real_rule_path():
    yaml = (PACKAGING / "suricata-wg0.yaml").read_text(encoding="utf-8")
    assert "default-rule-path: /var/lib/suricata/rules" in yaml


def test_deploy_restarts_opt_in_workers():
    deploy = (PACKAGING / "deploy-host.sh").read_text(encoding="utf-8")
    assert "wyrm-vpn-watch.service" in deploy
    assert "is-enabled" in deploy
    assert "wyrm-honeypot.service" in deploy
    assert "suricata-wg0.service" in deploy


def test_suricata_wg0_defines_standard_rule_vars():
    yaml = (PACKAGING / "suricata-wg0.yaml").read_text(encoding="utf-8")
    for var in ("HTTP_SERVERS", "SMTP_SERVERS", "SQL_SERVERS", "DNS_SERVERS",
                "TELNET_SERVERS", "AIM_SERVERS", "DNP3_SERVER", "MODBUS_SERVER",
                "HTTP_PORTS", "SHELLCODE_PORTS", "SSH_PORTS"):
        assert f"{var}:" in yaml, f"{var} missing"
    assert 'HOME_NET: "[10.8.0.0/24,10.10.0.0/24]"' in yaml


def test_suricata_xfrmi_instance_guarded_by_netdev():
    yaml = (PACKAGING / "suricata-xfrmi.yaml").read_text(encoding="utf-8")
    assert "interface: xfrmi42" in yaml
    assert "xfrmi-eve.json" in yaml
    assert "cluster-id: 97" in yaml
    # Capture tuning: tpacket_v3 + large blocks + two threads, and do not
    # reuse the wg0 pid/socket path.
    assert "tpacket-v3: yes" in yaml
    assert "block-size: 1048576" in yaml
    assert "threads: 2" in yaml
    assert "pid-file: /var/run/suricata/suricata-xfrmi.pid" in yaml
    assert "suricata-wg0.pid" not in yaml
    unit = (PACKAGING / "suricata-xfrmi.service").read_text(encoding="utf-8")
    assert "ConditionPathExists=/sys/class/net/xfrmi42" not in unit
    assert "ExecStartPre=" in unit


def test_deploy_skips_wg0_suricata_for_strongswan():
    deploy = (PACKAGING / "deploy-host.sh").read_text(
        encoding="utf-8"
    )
    assert 'provider") == "wireguard"' in deploy
    assert "systemctl disable --now suricata-wg0.service" in deploy


def test_capture_ring_buffer_is_packaged():
    conf = (PACKAGING / "99-wyrm-capture.conf").read_text(encoding="utf-8")
    assert "net.core.rmem_max" in conf
    assert "268435456" in conf
    deploy = (PACKAGING / "deploy-host.sh").read_text(
        encoding="utf-8"
    )
    install = (PACKAGING / "install.sh").read_text(encoding="utf-8")
    assert "99-wyrm-capture.conf" in deploy
    assert "99-wyrm-capture.conf" in install


def test_git_hooks_are_bundled_and_installable():
    root = PACKAGING.parent
    hook = root / "scripts" / "git-hooks" / "pre-push"
    install = root / "scripts" / "install-hooks.sh"
    assert hook.is_file() and install.is_file()
    assert hook.stat().st_mode & 0o111
    text = hook.read_text(encoding="utf-8")
    assert "pytest" in text
    assert "sigma-lint" in text
    assert "SKIP_PREPUSH" in text
    assert "core.hooksPath" in install.read_text(encoding="utf-8")


def test_units_have_resource_and_syscall_bounds():
    for name in (
        "wyrmd.service",
        "wyrm-detector.service",
        "wyrm-outbox.service",
        "wyrm-vpn-verify.service",
    ):
        text = unit_text(name)
        assert "MemoryMax=1G" in text
        assert "TasksMax=256" in text
        assert "SystemCallFilter=@system-service" in text
        assert "ProtectProc=invisible" in text


def test_suricata_units_run_unprivileged_with_only_capture_caps():
    for name in ("suricata-wg0.service", "suricata-xfrmi.service"):
        unit = (PACKAGING / name).read_text(encoding="utf-8")
        assert "User=suricata" in unit
        assert "Group=suricata" in unit
        assert "AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN" in unit
        assert "CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN" in unit
        assert "User=root" not in unit


def test_suricata_xfrmi_waits_for_the_tunnel_interface():
    unit = (PACKAGING / "suricata-xfrmi.service").read_text(encoding="utf-8")
    assert "ConditionPathExists=/sys/class/net/xfrmi42" not in unit
    assert "ExecStartPre=" in unit
    assert "xfrmi42" in unit
    assert "StartLimitIntervalSec=0" in unit


def test_suricata_eve_payload_is_disabled_by_default():
    yaml = (PACKAGING / "suricata-wg0.yaml").read_text(encoding="utf-8")
    assert "payload: no" in yaml
    assert "classification-file:" in yaml
    assert "reference-config-file:" in yaml


def test_platform_service_templates_use_shared_paths():
    mac_plist = (PACKAGING / "macos" / "com.wyrm.scan.plist").read_text()
    mac_install = (PACKAGING / "macos" / "install-scan-agent.sh").read_text()
    windows = (PACKAGING / "windows" / "wyrm-scan-service.xml").read_text()
    assert "__WYRM_BIN__" in mac_plist
    assert "command -v wyrm" in mac_install
    assert "gui/$(id -u)" in mac_install
    assert "%BASE%\\wyrm.exe" in windows
    assert "WYRM_HOME" in windows


def test_deploy_installs_code_from_the_bundled_wheelhouse_offline():
    deploy = (PACKAGING / "deploy-host.sh").read_text(encoding="utf-8")
    assert "--no-index --find-links \"$STAGE/wheelhouse\"" in deploy
    assert 'PIP_INSTALL+=(--no-index --find-links "$STAGE/wheelhouse")' in deploy


def test_installer_does_not_upgrade_pip_when_offline_wheelhouse_is_bundled():
    installer = (PACKAGING / "install.sh").read_text(encoding="utf-8")
    assert 'if [ -z "$WHEELHOUSE" ]; then\n  "$VENV/bin/pip" install --upgrade pip\nfi' in installer


def test_release_tarball_ships_support_and_security_docs():
    release = (PACKAGING / ".." / "scripts" / "release.sh").read_text(encoding="utf-8")
    assert "SUPPORT.md" in release
    assert "SECURITY.md" in release


def test_deploy_discovers_only_newer_product_bundles():
    deploy = (PACKAGING / "deploy-host.sh").read_text(encoding="utf-8")
    assert "_is_product_bundle" in deploy
    assert "_is_not_older" in deploy
    assert "sort -k1,1V" in deploy
    # Compare bundle versions with the product meta-package, not the
    # independently patched wyrm-common CLI version.
    assert 'm.version("wyrmwood")' in deploy
    assert '"$VENV/bin/wyrm" --version' not in deploy


def test_deploy_handles_control_plane_and_component_mode():
    deploy = (PACKAGING / "deploy-host.sh").read_text(encoding="utf-8")
    assert "getent group wyrm-control" in deploy
    assert "wyrm-control.service" in deploy
    assert "/etc/wyrm/component-mode" in deploy
    assert "systemctl try-restart wyrm-health.timer" in deploy


def test_deploy_installs_and_verifies_every_distribution():
    deploy = (PACKAGING / "deploy-host.sh").read_text(encoding="utf-8")
    for package in (
        "wyrm-common",
        "wyrm-ids",
        "wyrm-vpn",
        "wyrm-pot",
    ):
        assert f'"$STAGE/packages/{package}"' in deploy
    assert 'pip" show "$name"' in deploy
    assert '"$installed" != "$expected"' in deploy


def test_release_manifest_covers_every_distribution():
    release = (PACKAGING / ".." / "scripts" / "release.sh").read_text(
        encoding="utf-8"
    )
    assert 'find "$SRC_REPO/packages" -name pyproject.toml' in release
    assert '${normalized}-${version}-py3-none-any.whl' in release
    assert '${normalized}-${version}.tar.gz' in release


def test_build_packages_script_builds_the_workspace():
    script = (PACKAGING / ".." / "scripts" / "build-packages.sh").read_text(
        encoding="utf-8"
    )
    assert "uv build" in script
    assert "--out-dir" in script
    assert '"$SRC_REPO"/packages/*' in script


def test_deploy_refuses_a_non_product_bundle():
    deploy = (PACKAGING / "deploy-host.sh").read_text(encoding="utf-8")
    assert 'if [ ! -d "$STAGE/packages/wyrm-common" ]' in deploy
    assert "not the PyPI sdist" in deploy


def test_release_ships_the_short_upgrade_entrypoint():
    release = (PACKAGING / ".." / "scripts" / "release.sh").read_text(encoding="utf-8")
    assert "README-pypi.md upgrade LICENSE" in release
    wrapper = (PACKAGING / ".." / "upgrade").read_text(encoding="utf-8")
    assert "packaging/deploy-host.sh" in wrapper


def test_installer_keeps_the_configured_interface_on_upgrade():
    installer = (PACKAGING / "install.sh").read_text(encoding="utf-8")
    # apt reruns the postinst with no flags; never fall back to wlan1 then.
    assert "IFACE_EXPLICIT" in installer
    assert "keeping the configured interface" in installer


def test_apt_repo_builder_indexes_and_signs():
    script = (PACKAGING / ".." / "scripts" / "build-apt-repo.sh").read_text(
        encoding="utf-8"
    )
    assert "apt-ftparchive packages" in script
    assert "binary-all" in script
    assert "--clearsign" in script
    assert "Release.gpg" in script
    assert "APT_GPG_KEY" in script
    # An old .deb in the pool must survive a publish.
    assert "cp -p" in script


def test_apt_workflow_publishes_to_github_pages():
    workflow = (
        PACKAGING / ".." / ".github" / "workflows" / "apt-repo.yml"
    ).read_text(encoding="utf-8")
    for needle in (
        "gh-pages",
        "APT_GPG_PRIVATE_KEY",
        "build-apt-repo.sh",
        "build-deb.sh",
        "contents: write",
        "git worktree prune",
    ):
        assert needle in workflow


def test_router_package_is_architecture_independent():
    makefile = (
        PACKAGING / "openwrt" / "wyrm-router" / "Makefile"
    ).read_text(encoding="utf-8")
    # Script-only package: one artifact for every OpenWrt target, not one
    # per router architecture.
    assert "PKGARCH:=all" in makefile


def test_control_unit_writes_vpn_profiles_below_state():
    text = unit_text("wyrm-control.service")
    # ProfileStore is state/vpn-profiles; a separate ReadWritePaths entry
    # for a missing directory is a 226/NAMESPACE start failure.
    assert "ReadWritePaths=/var/lib/wyrm/state" in text
    assert "/var/lib/wyrm/vpn-profiles" not in text


def test_unsigned_ref_skips_release_discovery():
    deploy = (PACKAGING / "deploy-host.sh").read_text(encoding="utf-8")
    # --unsigned-ref must install the tree, not be overridden by a signed
    # bundle that happens to sit in dist/.
    assert '"$REF_EXPLICIT" = 0 ] && [ "$UNSIGNED_REF" = 0 ]' in deploy


def test_wheel_units_match_packaging():
    import wyrm.sysinstall as sysinstall

    bundled = sysinstall.bundled_units()
    packaging = {
        path.name: path.read_bytes()
        for pattern in ("wyrm-*.service", "wyrm-*.timer", "wyrmd.service")
        for path in PACKAGING.glob(pattern)
    }
    # Duplicated for the wheel, but never allowed to drift from packaging/.
    assert bundled == packaging
    assert "wyrmd.service" in bundled


def test_sysinstall_installs_bundled_units_idempotently(tmp_path, monkeypatch):
    import wyrm.sysinstall as sysinstall

    monkeypatch.setattr(sysinstall, "UNIT_DIR", tmp_path / "systemd")
    actions = sysinstall.install_units()
    assert len(actions) == len(sysinstall.bundled_units())
    assert (tmp_path / "systemd" / "wyrmd.service").is_file()
    assert sysinstall.install_units() == []


def test_deploy_script_wires_nids_producer_for_vpn_suricata():
    deploy = (PACKAGING / "deploy-host.sh").read_text(encoding="utf-8")
    assert "nids enable --source vpn" in deploy
    assert "suricata-update" in deploy


def test_merged_vpn_units_have_unified_hardening():
    caps = "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_SETUID CAP_SETGID CAP_SETPCAP"
    rw = "ReadWritePaths=/etc/wireguard /etc/swanctl /var/lib/wyrm /run/wyrm /etc/resolv.conf"
    forbidden = (
        "RestrictAddressFamilies=",
        "SystemCallFilter=",
        "RestrictNamespaces=",
        "ProtectClock=",
        "ProtectKernelLogs=",
        "LockPersonality=",
        "RestrictRealtime=",
        "ProtectProc=",
        "ProtectKernelTunables=",
    )
    vpn = unit_text("wyrm-vpn.service")
    assert (
        "ExecStart=/opt/wyrm/venv/bin/wyrm --config /etc/wyrm/config.json vpn apply"
        in vpn
    )
    assert (
        "ExecStop=/opt/wyrm/venv/bin/wyrm --config /etc/wyrm/config.json vpn down"
        in vpn
    )
    assert caps in vpn
    assert rw in vpn
    assert "NoNewPrivileges=yes" in vpn
    assert "TimeoutStartSec=120" in vpn
    assert "Restart=on-failure" in vpn
    assert "RestartSec=10" in vpn
    for directive in forbidden:
        assert directive not in vpn, directive

    watch = unit_text("wyrm-vpn-watch.service")
    assert (
        "ExecStart=/opt/wyrm/venv/bin/wyrm --config /etc/wyrm/config.json vpn watch --interval 15"
        in watch
    )
    assert caps in watch
    assert rw in watch
    assert "NoNewPrivileges=yes" in watch
    assert "Restart=on-failure" in watch
    for directive in forbidden:
        assert directive not in watch, directive


def test_legacy_uplink_units_are_removed_and_cleaned_up():
    bundled_dir = (
        PACKAGING.parent
        / "packages"
        / "wyrm-common"
        / "src"
        / "wyrm"
        / "assets"
        / "units"
    )
    legacy = (
        "wyrm-uplink.service",
        "wyrm-uplink-watch.service",
        "wyrm-uplink-watch.timer",
    )
    manifest = (PACKAGING / "deb" / "manifest.txt").read_text()
    installer = (PACKAGING / "install.sh").read_text()
    deploy = (PACKAGING / "deploy-host.sh").read_text()
    uninstaller = (PACKAGING / "uninstall.sh").read_text()
    for name in legacy:
        assert not (PACKAGING / name).exists(), name
        assert not (bundled_dir / name).exists(), name
        assert name not in manifest
        assert f'"$SCRIPT_DIR"/packaging/{name}' not in installer
        assert f'"{name}"' not in deploy.split("for unit in wyrm-vpn-watch.service", 1)[-1]
    for name in ("wyrm-vpn.service", "wyrm-vpn-watch.service"):
        assert (bundled_dir / name).read_text() == (PACKAGING / name).read_text()
    for name in legacy:
        assert name in installer
        assert name in uninstaller
    assert "rm -f /etc/systemd/system/wyrm-uplink.service" in installer
    assert "rm -f /etc/systemd/system/wyrm-uplink.service" in deploy
    assert "wyrm uplink down" not in uninstaller
    assert "wyrm vpn down" in uninstaller
    assert "wyrm-openvpn" in installer
    assert "/var/lib/wyrm/wyrm-uplink" in installer


def test_vpn_units_required_paths_are_created_on_install_and_deploy():
    installer = (PACKAGING / "install.sh").read_text()
    deploy = (PACKAGING / "deploy-host.sh").read_text()
    assert "install -d -m 0755 -o root -g root /etc/swanctl" in installer
    assert "install -d -m 0750 -o root -g wyrm /var/lib/wyrm" in installer
    assert "install -d -m 0755 -o root -g root /etc/swanctl" in deploy
    assert "install -d -m 0750 -o root -g wyrm /var/lib/wyrm" in deploy
    assert "install -d -m 0700 -o root -g root /etc/wireguard" in deploy
    assert "install -d -m 0700 -o root -g root /var/lib/wyrm/wyrm-uplink" in deploy


def test_deploy_wires_merged_vpn_units_when_either_side_is_enabled():
    deploy = (PACKAGING / "deploy-host.sh").read_text()
    assert "systemctl enable --now wyrm-uplink.service" not in deploy
    assert "systemctl enable --now wyrm-vpn.service" in deploy
    assert "systemctl enable --now wyrm-vpn-watch.service" in deploy
    assert "for unit in wyrm-vpn-watch.service wyrm-vpn.service wyrm-honeypot.service" in deploy
