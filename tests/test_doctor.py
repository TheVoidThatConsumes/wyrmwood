from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone

import wyrm_vpn.vpn as vpn_mod
from wyrm.config import Config
from wyrm_ids.doctor import _check_dirs, _check_honeypot, _check_oculi_ca, _check_oculi_transport, _check_vpn


def test_oculi_ca_pin_passes(tmp_path):
    ca = tmp_path / "ca.crt"
    ca.write_bytes(b"test-ca")
    os.chmod(ca, 0o640)
    cfg = Config()
    cfg.outputs.oculi_url = "https://127.0.0.1:8443"
    cfg.outputs.oculi_ca = str(ca)
    cfg.outputs.oculi_ca_sha256 = hashlib.sha256(b"test-ca").hexdigest()
    assert _check_oculi_ca(cfg).status == "PASS"


def test_oculi_ca_pin_mismatch_fails(tmp_path):
    ca = tmp_path / "ca.crt"
    ca.write_bytes(b"test-ca")
    os.chmod(ca, 0o640)
    cfg = Config()
    cfg.outputs.oculi_url = "https://127.0.0.1:8443"
    cfg.outputs.oculi_ca = str(ca)
    cfg.outputs.oculi_ca_sha256 = "0" * 64
    assert _check_oculi_ca(cfg).status == "FAIL"


def test_oculi_ca_writable_fails(tmp_path):
    ca = tmp_path / "ca.crt"
    ca.write_bytes(b"test-ca")
    os.chmod(ca, 0o666)
    cfg = Config()
    cfg.outputs.oculi_url = "https://127.0.0.1:8443"
    cfg.outputs.oculi_ca = str(ca)
    cfg.outputs.oculi_ca_sha256 = hashlib.sha256(b"test-ca").hexdigest()
    assert _check_oculi_ca(cfg).status == "FAIL"


def test_oculi_ca_missing_pin_warns(tmp_path):
    ca = tmp_path / "ca.crt"
    ca.write_bytes(b"test-ca")
    os.chmod(ca, 0o640)
    cfg = Config()
    cfg.outputs.oculi_url = "https://127.0.0.1:8443"
    cfg.outputs.oculi_ca = str(ca)
    assert _check_oculi_ca(cfg).status == "WARN"


def test_oculi_transport_passes_on_hybrid_pq(monkeypatch):
    import subprocess

    from wyrm_ids import doctor as doctor_module

    cfg = Config()
    cfg.outputs.oculi_url = "https://oculi.example:8443"
    calls = []
    monkeypatch.setattr(
        doctor_module,
        "which",
        lambda name: "/usr/bin/openssl" if name == "openssl" else None,
    )

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(
            cmd,
            0,
            "Protocol version: TLSv1.3\n"
            "Server Temp Key: X25519MLKEM768, 1216 bits\n",
            "",
        )

    monkeypatch.setattr(doctor_module, "run", fake_run)
    check = _check_oculi_transport(cfg)
    assert check.name == "oculi transport"
    assert check.status == "PASS"
    assert "oculi.example:8443" in check.detail
    cmd, kwargs = calls[0]
    assert "-tls1_3" in cmd
    assert cmd[cmd.index("-groups") + 1] == "X25519MLKEM768:X25519"
    assert kwargs["timeout"] == 10


def test_oculi_transport_warns_when_classical(monkeypatch):
    import subprocess

    from wyrm_ids import doctor as doctor_module

    cfg = Config()
    cfg.outputs.oculi_url = "https://oculi.example"
    monkeypatch.setattr(doctor_module, "which", lambda name: "/usr/bin/openssl")
    monkeypatch.setattr(
        doctor_module,
        "run",
        lambda cmd, **kwargs: subprocess.CompletedProcess(
            cmd, 0, "Server Temp Key: X25519, 253 bits\n", ""
        ),
    )
    check = _check_oculi_transport(cfg)
    assert check.status == "WARN"
    assert "classical" in check.detail
    assert "oculi.example:443" in check.detail


def test_oculi_transport_warns_without_openssl(monkeypatch):
    from wyrm_ids import doctor as doctor_module

    cfg = Config()
    cfg.outputs.oculi_url = "https://oculi.example:8443"
    monkeypatch.setattr(doctor_module, "which", lambda name: None)
    monkeypatch.setattr(
        doctor_module,
        "run",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not probe")),
    )
    check = _check_oculi_transport(cfg)
    assert check.status == "WARN"
    assert "openssl" in check.detail


def test_oculi_transport_skips_without_url(monkeypatch):
    from wyrm_ids import doctor as doctor_module

    cfg = Config()
    assert cfg.outputs.oculi_url is None
    monkeypatch.setattr(
        doctor_module,
        "which",
        lambda name: (_ for _ in ()).throw(AssertionError("must not probe")),
    )
    check = _check_oculi_transport(cfg)
    assert check.status == "PASS"
    assert "disabled" in check.detail


def test_vpn_disabled_passes(tmp_path, monkeypatch):
    cfg = Config()
    cfg.vpn.enabled = False
    monkeypatch.setattr(vpn_mod, "interface_state", lambda name: (False, False))
    monkeypatch.setattr("wyrm_ids.doctor._unit_enabled", lambda unit: "disabled")
    monkeypatch.setattr("wyrm_ids.doctor._service_state", lambda unit: ("FAIL", "inactive"))
    checks = _check_vpn(cfg)
    assert len(checks) == 1
    assert checks[0].name == "vpn"
    assert checks[0].status == "PASS"


def test_vpn_disabled_fails_when_unit_enabled(tmp_path, monkeypatch):
    cfg = Config()
    cfg.vpn.enabled = False
    monkeypatch.setattr(vpn_mod, "interface_state", lambda name: (False, False))
    monkeypatch.setattr(
        "wyrm_ids.doctor._unit_enabled",
        lambda unit: "enabled" if unit == "wyrm-vpn.service" else "disabled",
    )
    monkeypatch.setattr("wyrm_ids.doctor._service_state", lambda unit: ("FAIL", "inactive"))
    checks = _check_vpn(cfg)
    assert checks[0].status == "FAIL"
    assert "enabled" in checks[0].detail


def test_vpn_enabled_loose_server_key_fails(tmp_path, monkeypatch):
    cfg = Config()
    cfg.vpn.enabled = True
    cfg.vpn.private_key_file = str(tmp_path / "server.key")
    cfg.vpn.peer_dir = str(tmp_path / "peers")
    (tmp_path / "server.key").write_text("not-a-key", encoding="ascii")
    os.chmod(tmp_path / "server.key", 0o644)

    monkeypatch.setattr(vpn_mod, "interface_state", lambda name: (False, False))
    monkeypatch.setattr(
        "wyrm_ids.doctor.which",
        lambda name: f"/usr/bin/{name}" if name in {"wg", "ip"} else None,
    )
    monkeypatch.setattr("wyrm_ids.doctor._unit_enabled", lambda unit: "disabled")
    monkeypatch.setattr("wyrm_ids.doctor._service_state", lambda unit: ("FAIL", "inactive"))

    checks = _check_vpn(cfg)
    server_key = next(c for c in checks if c.name == "vpn server key")
    assert server_key.status == "FAIL"


def test_vpn_enabled_secure_keys_pass(tmp_path, monkeypatch):
    cfg = Config()
    cfg.vpn.enabled = True
    cfg.vpn.private_key_file = str(tmp_path / "server.key")
    cfg.vpn.peer_dir = str(tmp_path / "peers")
    (tmp_path / "server.key").write_text("not-a-key", encoding="ascii")
    os.chmod(tmp_path / "server.key", 0o600)
    peer_dir = tmp_path / "peers"
    peer_dir.mkdir(mode=0o700)
    os.chmod(peer_dir, 0o700)
    (peer_dir / "laptop.key").write_text("not-a-key", encoding="ascii")
    os.chmod(peer_dir / "laptop.key", 0o600)
    (peer_dir / "laptop.json").write_text("{}", encoding="utf-8")
    os.chmod(peer_dir / "laptop.json", 0o600)

    monkeypatch.setattr(vpn_mod, "interface_state", lambda name: (False, False))
    monkeypatch.setattr(
        "wyrm_ids.doctor.which",
        lambda name: f"/usr/bin/{name}" if name in {"wg", "ip"} else None,
    )
    monkeypatch.setattr("wyrm_ids.doctor._unit_enabled", lambda unit: "disabled")
    monkeypatch.setattr("wyrm_ids.doctor._service_state", lambda unit: ("FAIL", "inactive"))

    checks = _check_vpn(cfg)
    assert next(c for c in checks if c.name == "vpn server key").status == "PASS"
    assert next(c for c in checks if c.name == "vpn peer keys").status == "PASS"


def test_vpn_watcher_state_permissions_are_checked(tmp_path, monkeypatch):
    cfg = Config()
    cfg.vpn.enabled = True
    cfg.vpn.private_key_file = str(tmp_path / "server.key")
    cfg.vpn.peer_dir = str(tmp_path / "peers")
    cfg.state_dir = str(tmp_path / "state")
    (tmp_path / "server.key").write_text("not-a-key", encoding="ascii")
    os.chmod(tmp_path / "server.key", 0o600)
    (tmp_path / "state").mkdir()
    state = tmp_path / "state" / "vpn-watch.json"
    state.write_text("{}", encoding="utf-8")
    os.chmod(state, 0o644)

    monkeypatch.setattr(vpn_mod, "interface_state", lambda name: (False, False))
    monkeypatch.setattr(
        "wyrm_ids.doctor.which",
        lambda name: f"/usr/bin/{name}" if name in {"wg", "ip"} else None,
    )
    monkeypatch.setattr("wyrm_ids.doctor._unit_enabled", lambda unit: "disabled")
    monkeypatch.setattr("wyrm_ids.doctor._service_state", lambda unit: ("FAIL", "inactive"))

    checks = _check_vpn(cfg)
    watch_state = next(c for c in checks if c.name == "vpn watch state")
    assert watch_state.status == "FAIL"


def test_honeypot_disabled_passes(tmp_path, monkeypatch):
    cfg = Config()
    cfg.honeypot.enabled = False
    monkeypatch.setattr("wyrm_ids.doctor._unit_enabled", lambda unit: "disabled")
    monkeypatch.setattr("wyrm_ids.doctor._service_state", lambda unit: ("FAIL", "inactive"))
    checks = _check_honeypot(cfg)
    assert checks[0].status == "PASS"


def test_honeypot_disabled_unit_enabled_fails(tmp_path, monkeypatch):
    cfg = Config()
    cfg.honeypot.enabled = False
    monkeypatch.setattr("wyrm_ids.doctor._unit_enabled", lambda unit: "enabled")
    monkeypatch.setattr("wyrm_ids.doctor._service_state", lambda unit: ("FAIL", "inactive"))
    checks = _check_honeypot(cfg)
    assert checks[0].status == "FAIL"


def test_honeypot_state_permissions_and_freshness(tmp_path, monkeypatch):
    cfg = Config(state_dir=str(tmp_path / "state"))
    cfg.honeypot.enabled = True
    cfg.honeypot.listeners = [
        {
            "name": "ssh-test",
            "service": "ssh",
            "bind": "127.0.0.1",
            "port": 2222,
            "protocol": "tcp",
        }
    ]
    # The doctor reads listener objects; build through the parser.
    cfg = Config.from_dict(cfg.to_dict())
    state_path = tmp_path / "state" / "honeypot-state.json"
    state_path.parent.mkdir()
    state_path.write_text(
        json.dumps(
            {
                "status": "listening",
                "updated_at": datetime.now(timezone.utc)
                .isoformat()
                .replace("+00:00", "Z"),
                "listeners": [],
            }
        ),
        encoding="utf-8",
    )
    os.chmod(state_path, 0o644)

    monkeypatch.setattr("wyrm_ids.doctor._unit_enabled", lambda unit: "enabled")
    monkeypatch.setattr("wyrm_ids.doctor._service_state", lambda unit: ("PASS", "active"))
    checks = _check_honeypot(cfg)
    assert next(c for c in checks if c.name == "honeypot state").status == "FAIL"


def test_state_dir_world_writable_fails(tmp_path):
    cfg = Config(
        spool_dir=str(tmp_path / "spool"),
        alert_file=str(tmp_path / "alerts" / "alerts.jsonl"),
        state_dir=str(tmp_path / "state"),
        log_dir=str(tmp_path / "log"),
    )
    state = tmp_path / "state"
    state.mkdir()
    os.chmod(state, 0o777)

    checks = _check_dirs(cfg)
    state_check = next(c for c in checks if c.name == "state dir")
    assert state_check.status == "FAIL"


def _supervisor_patch(monkeypatch, capture_state=("FAIL", "inactive")):
    from wyrm_ids import doctor as doctor_module
    import wyrm_ids.wyrmd as wyrmd_module

    monkeypatch.setattr(
        doctor_module,
        "_service_state",
        lambda unit: (
            ("PASS", "active")
            if unit == "wyrmd.service"
            else (capture_state if unit == "wyrm-capture.service" else ("FAIL", "inactive"))
        ),
    )
    monkeypatch.setattr(
        doctor_module,
        "_unit_enabled",
        lambda unit: "enabled" if unit == "wyrmd.service" else "disabled",
    )
    monkeypatch.setattr(
        wyrmd_module,
        "component_states",
        lambda config, **kw: {
            "capture": "active",
            "detector": "active",
            "outbox": "active",
        },
    )
    monkeypatch.setattr(doctor_module, "component_mode", lambda: False)
    return doctor_module


def test_services_under_supervisor_expect_inactive_legacy_units(tmp_path, monkeypatch):
    """Audit W-11: doctor must not FAIL a healthy wyrmd host."""
    doctor_module = _supervisor_patch(monkeypatch)
    checks = {c.name: c.status for c in doctor_module._check_services(Config())}
    assert checks["wyrmd.service"] == "PASS"
    assert checks["wyrmd children"] == "PASS"
    assert checks["wyrm-capture.service"] == "PASS"  # inactive is expected
    assert checks["wyrm-detector.service"] == "PASS"
    assert checks["wyrm-outbox.service"] == "PASS"


def test_services_under_supervisor_flag_double_capture(tmp_path, monkeypatch):
    """Audit W-2: legacy capture running beside wyrmd must FAIL doctor."""
    doctor_module = _supervisor_patch(monkeypatch, capture_state=("PASS", "active"))
    checks = {c.name: c.status for c in doctor_module._check_services(Config())}
    assert checks["wyrm-capture.service"] == "FAIL"


def test_services_under_supervisor_without_status_file(tmp_path, monkeypatch):
    from wyrm_ids import doctor as doctor_module
    import wyrm_ids.wyrmd as wyrmd_module

    monkeypatch.setattr(
        doctor_module,
        "_service_state",
        lambda unit: ("PASS", "active") if unit == "wyrmd.service" else ("FAIL", "inactive"),
    )
    monkeypatch.setattr(
        doctor_module,
        "_unit_enabled",
        lambda unit: "enabled" if unit == "wyrmd.service" else "disabled",
    )
    monkeypatch.setattr(wyrmd_module, "component_states", lambda config, **kw: {})
    checks = {c.name: c.status for c in doctor_module._check_services(Config())}
    assert checks["wyrmd children"] == "FAIL"


def test_health_timer_supervised_by_wyrmd(tmp_path, monkeypatch):
    """Under wyrmd the health timer must be inactive and doctor must say PASS."""
    from wyrm_ids import doctor as doctor_module
    import wyrm_ids.wyrmd as wyrmd_module

    monkeypatch.setattr(
        doctor_module,
        "_service_state",
        lambda unit: ("PASS", "active")
        if unit == "wyrmd.service"
        else ("FAIL", "inactive"),
    )
    monkeypatch.setattr(
        doctor_module,
        "_unit_enabled",
        lambda unit: "enabled" if unit == "wyrmd.service" else "disabled",
    )
    monkeypatch.setattr(
        wyrmd_module,
        "component_states",
        lambda config, **kw: {
            "capture": "active",
            "detector": "active",
            "outbox": "active",
        },
    )
    check = doctor_module._check_health_timer(Config())
    assert check.status == "PASS"


def test_health_timer_active_under_wyrmd_warns(tmp_path, monkeypatch):
    from wyrm_ids import doctor as doctor_module

    monkeypatch.setattr(
        doctor_module,
        "_service_state",
        lambda unit: ("PASS", "active"),
    )
    monkeypatch.setattr(
        doctor_module,
        "_unit_enabled",
        lambda unit: "enabled",
    )
    check = doctor_module._check_health_timer(Config())
    assert check.status == "WARN"
    assert "duplicate heartbeats" in check.detail


def test_services_component_mode_requires_marker(monkeypatch):
    from wyrm_ids import doctor as doctor_module

    monkeypatch.setattr(
        doctor_module,
        "_service_state",
        lambda unit: (
            ("PASS", "active")
            if unit in (
                "wyrm-capture.service",
                "wyrm-detector.service",
                "wyrm-outbox.service",
                "wyrm-monitor.timer",
                "wyrm-retention.timer",
            )
            else ("FAIL", "inactive")
        ),
    )
    monkeypatch.setattr(doctor_module, "_unit_enabled", lambda unit: "disabled")
    monkeypatch.setattr(doctor_module, "component_mode", lambda: False)
    checks = {c.name: c.status for c in doctor_module._check_services(Config())}
    assert checks["component mode"] == "FAIL"

    monkeypatch.setattr(doctor_module, "component_mode", lambda: True)
    checks = {c.name: c.status for c in doctor_module._check_services(Config())}
    assert checks["component mode"] == "PASS"
    assert checks["wyrm-capture.service"] == "PASS"
    assert checks["wyrm-detector.service"] == "PASS"
    assert checks["wyrm-outbox.service"] == "PASS"


def test_supervisor_warns_when_component_marker_left_behind(monkeypatch):
    doctor_module = _supervisor_patch(monkeypatch)
    monkeypatch.setattr(doctor_module, "component_mode", lambda: True)
    checks = {c.name: c.status for c in doctor_module._check_services(Config())}
    assert checks["component mode"] == "WARN"


def test_control_units_checked_when_enabled(monkeypatch):
    doctor_module = _supervisor_patch(monkeypatch)
    cfg = Config()
    cfg.control.enabled = True

    def states(unit):
        if unit in ("wyrmd.service", "wyrm-control.service"):
            return ("PASS", "active")
        if unit == "wyrm-enforcer.service":
            return ("FAIL", "inactive")
        return ("FAIL", "inactive")

    monkeypatch.setattr(doctor_module, "_service_state", states)
    monkeypatch.setattr(
        doctor_module,
        "_unit_enabled",
        lambda unit: "enabled" if unit in ("wyrmd.service", "wyrm-control.service") else "disabled",
    )
    checks = {c.name: c.status for c in doctor_module._check_services(cfg)}
    assert checks["wyrm-control.service"] == "PASS"
    assert checks["wyrm-enforcer.service"] == "WARN"

    monkeypatch.setattr(
        doctor_module,
        "_service_state",
        lambda unit: ("PASS", "active") if unit == "wyrmd.service" else ("FAIL", "inactive"),
    )
    monkeypatch.setattr(
        doctor_module,
        "_unit_enabled",
        lambda unit: "enabled" if unit in ("wyrmd.service", "wyrm-control.service") else "disabled",
    )
    checks = {c.name: c.status for c in doctor_module._check_services(cfg)}
    assert checks["wyrm-control.service"] == "FAIL"

    checks = {c.name: c.status for c in doctor_module._check_services(Config())}
    assert "wyrm-control.service" not in checks


def test_health_timer_without_supervisor_needs_component_marker(monkeypatch):
    from wyrm_ids import doctor as doctor_module

    monkeypatch.setattr(doctor_module, "_service_state", lambda unit: ("FAIL", "inactive"))
    monkeypatch.setattr(doctor_module, "_unit_enabled", lambda unit: "disabled")
    monkeypatch.setattr(doctor_module, "component_mode", lambda: False)
    check = doctor_module._check_health_timer(Config())
    assert check.status == "WARN"
    assert "component-mode" in check.detail
    monkeypatch.setattr(doctor_module, "component_mode", lambda: True)
    check = doctor_module._check_health_timer(Config())
    assert "start after Oculi" in check.detail


def test_vpn_suricata_check_unconfigured():
    from wyrm_ids import doctor as doctor_module

    check = doctor_module._check_vpn_suricata(Config())
    assert check.status == "PASS"
    assert "unset" in check.detail


def test_vpn_suricata_check_attached(tmp_path, monkeypatch):
    from pathlib import Path

    from wyrm_ids import doctor as doctor_module

    cfg = Config()
    cfg.vpn.enabled = True
    cfg.vpn.suricata_interface = "wg0"
    monkeypatch.setattr(Path, "exists", lambda self: True)
    monkeypatch.setattr(
        doctor_module, "_service_state", lambda unit: ("PASS", "active")
    )
    check = doctor_module._check_vpn_suricata(cfg)
    assert check.status == "PASS"
    assert "suricata active" in check.detail


def test_vpn_suricata_check_missing_suricata(tmp_path, monkeypatch):
    from pathlib import Path

    from wyrm_ids import doctor as doctor_module

    cfg = Config()
    cfg.vpn.enabled = True
    cfg.vpn.suricata_interface = "wg0"
    monkeypatch.setattr(Path, "exists", lambda self: True)
    monkeypatch.setattr(
        doctor_module, "_service_state", lambda unit: ("FAIL", "inactive")
    )
    check = doctor_module._check_vpn_suricata(cfg)
    assert check.status == "WARN"


def test_vpn_suricata_check_missing_interface(tmp_path, monkeypatch):
    from pathlib import Path

    from wyrm_ids import doctor as doctor_module

    cfg = Config()
    cfg.vpn.enabled = True
    cfg.vpn.suricata_interface = "wg0"
    monkeypatch.setattr(Path, "exists", lambda self: False)
    check = doctor_module._check_vpn_suricata(cfg)
    assert check.status == "FAIL"


def test_vpn_exposure_warns_without_firewall_rule(tmp_path, monkeypatch):
    import subprocess

    from wyrm_ids import doctor as doctor_module

    cfg = Config()
    cfg.vpn.enabled = True
    monkeypatch.setattr(doctor_module, "which", lambda name: f"/usr/bin/{name}")
    ss_out = "udp UNCONN 0 0 0.0.0.0:42069 0.0.0.0:*\nudp UNCONN 0 0 [::]:42069 [::]:*\n"

    def fake_run(cmd, *a, **k):
        joined = " ".join(cmd)
        if "ss " in joined or joined.endswith("ss"):
            return subprocess.CompletedProcess(cmd, 0, ss_out, "")
        return subprocess.CompletedProcess(cmd, 0, "", "")  # nft/ufw: no rule

    monkeypatch.setattr(doctor_module, "run", fake_run)
    check = doctor_module._check_vpn_exposure(cfg)
    assert check.status == "WARN"
    assert "0.0.0.0:42069" in check.detail
    assert "firewall" in check.detail


def test_vpn_exposure_passes_with_drop_rule(tmp_path, monkeypatch):
    import subprocess

    from wyrm_ids import doctor as doctor_module

    cfg = Config()
    cfg.vpn.enabled = True
    monkeypatch.setattr(doctor_module, "which", lambda name: f"/usr/bin/{name}")
    ss_out = "udp UNCONN 0 0 0.0.0.0:42069 0.0.0.0:*\n"
    nft_out = "table inet filter {\n  chain input {\n    udp dport 42069 ip saddr 192.0.2.0/24 accept\n    udp dport 42069 drop\n  }\n}\n"

    def fake_run(cmd, *a, **k):
        joined = " ".join(cmd)
        if "ss " in joined or joined.endswith("ss"):
            return subprocess.CompletedProcess(cmd, 0, ss_out, "")
        if "nft" in joined:
            return subprocess.CompletedProcess(cmd, 0, nft_out, "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(doctor_module, "run", fake_run)
    check = doctor_module._check_vpn_exposure(cfg)
    assert check.status == "PASS"
    assert "firewall rule" in check.detail


def test_vpn_exposure_passes_when_bound_specifically(tmp_path, monkeypatch):
    import subprocess

    from wyrm_ids import doctor as doctor_module

    cfg = Config()
    cfg.vpn.enabled = True
    monkeypatch.setattr(doctor_module, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(
        doctor_module,
        "run",
        lambda *a, **k: subprocess.CompletedProcess(
            a, 0, "udp UNCONN 0 0 192.0.2.5:42069 0.0.0.0:*\n", ""
        ),
    )
    check = doctor_module._check_vpn_exposure(cfg)
    assert check.status == "PASS"


def test_strongswan_doctor_accepts_active_apply_unit(monkeypatch):
    from wyrm_ids.doctor import _check_strongswan

    cfg = Config()
    cfg.vpn.provider = "strongswan"
    cfg.vpn.enabled = True
    cfg.vpn.endpoint_name = "sensor.test"
    cfg.vpn.strongswan.xfrm_if_id = 42

    monkeypatch.setattr("wyrm_ids.doctor.which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(
        "wyrm_ids.doctor._unit_enabled",
        lambda unit: "enabled" if unit == "wyrm-vpn.service" else "disabled",
    )
    monkeypatch.setattr(
        "wyrm_ids.doctor._service_state",
        lambda unit: ("PASS", "active")
        if unit == "wyrm-vpn.service"
        else ("FAIL", "inactive"),
    )
    monkeypatch.setattr("wyrm_ids.doctor.interface_state", lambda name: (True, True))

    checks = _check_strongswan(cfg)
    assert all(check.status != "FAIL" for check in checks)
    interface = next(c for c in checks if c.name == "vpn interface")
    assert "xfrmi42 up" in interface.detail
    service = next(
        c for c in checks if c.name == "vpn service" and "wyrm-vpn.service" in c.detail
    )
    assert service.status == "PASS"


def test_strongswan_doctor_flags_wireguard_watcher(monkeypatch):
    from wyrm_ids.doctor import _check_strongswan

    cfg = Config()
    cfg.vpn.provider = "strongswan"
    cfg.vpn.enabled = True
    cfg.vpn.endpoint_name = "sensor.test"
    cfg.vpn.strongswan.xfrm_if_id = 42

    monkeypatch.setattr("wyrm_ids.doctor.which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr("wyrm_ids.doctor._unit_enabled", lambda unit: "enabled")
    monkeypatch.setattr("wyrm_ids.doctor._service_state", lambda unit: ("PASS", "active"))
    monkeypatch.setattr("wyrm_ids.doctor.interface_state", lambda name: (True, True))

    checks = _check_strongswan(cfg)
    watch = next(
        c for c in checks if c.name == "vpn service" and "wyrm-vpn-watch" in c.detail
    )
    assert watch.status == "WARN"
    assert "disable --now wyrm-vpn-watch.service" in watch.fix


def test_vpn_exposure_strongswan_checks_ikev2_ports(monkeypatch):
    import subprocess

    from wyrm_ids import doctor as doctor_module

    cfg = Config()
    cfg.vpn.provider = "strongswan"
    cfg.vpn.enabled = True
    monkeypatch.setattr(doctor_module, "which", lambda name: f"/usr/bin/{name}")
    ss_out = (
        "udp UNCONN 0 0 0.0.0.0:500 0.0.0.0:*\n"
        "udp UNCONN 0 0 0.0.0.0:4500 0.0.0.0:*\n"
    )

    def fake_run(cmd, *a, **k):
        if cmd and cmd[0] == "ss":
            return subprocess.CompletedProcess(cmd, 0, ss_out, "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(doctor_module, "run", fake_run)
    check = doctor_module._check_vpn_exposure(cfg)
    assert check.status == "WARN"
    assert "500" in check.detail and "4500" in check.detail
    assert "LAN-only" in check.detail


def test_vpn_exposure_strongswan_parses_no_netid(monkeypatch):
    import subprocess

    from wyrm_ids import doctor as doctor_module

    cfg = Config()
    cfg.vpn.provider = "strongswan"
    cfg.vpn.enabled = True
    monkeypatch.setattr(doctor_module, "which", lambda name: f"/usr/bin/{name}")
    ss_out = (
        "UNCONN 0 0 0.0.0.0:500 0.0.0.0:*\n"
        "UNCONN 0 0 0.0.0.0:4500 0.0.0.0:*\n"
    )
    monkeypatch.setattr(
        doctor_module,
        "run",
        lambda *a, **k: subprocess.CompletedProcess(a, 0, ss_out, ""),
    )
    monkeypatch.setattr(doctor_module, "_firewall_covers_port", lambda port: "drop")

    check = doctor_module._check_vpn_exposure(cfg)
    assert check.status == "PASS"
    assert "500" in check.detail and "4500" in check.detail


def test_no_systemd_reports_one_honest_warning(monkeypatch):
    from wyrm_ids import doctor

    monkeypatch.setattr(
        doctor, "which", lambda name: None if name == "systemctl" else "/bin/true"
    )
    checks = doctor._service_checks(doctor.Config())
    assert len(checks) == 1
    assert checks[0].status == "WARN"
    assert "systemctl not available" in checks[0].detail


def test_vpn_suricata_check_selects_provider_unit(monkeypatch):
    from pathlib import Path

    from wyrm_ids import doctor as doctor_module

    seen = []
    monkeypatch.setattr(Path, "exists", lambda self: True)
    monkeypatch.setattr(
        doctor_module, "_service_state", lambda unit: (seen.append(unit) or ("PASS", "active"))
    )
    cfg = Config()
    cfg.vpn.enabled = True
    cfg.vpn.provider = "wireguard"
    cfg.vpn.suricata_interface = "wg0"
    assert doctor_module._check_vpn_suricata(cfg).status == "PASS"
    cfg.vpn.provider = "strongswan"
    cfg.vpn.suricata_interface = "xfrmi42"
    assert doctor_module._check_vpn_suricata(cfg).status == "PASS"
    assert seen == ["suricata-wg0.service", "suricata-xfrmi.service"]


def test_doctor_uplink_check_disabled_and_enabled(monkeypatch, tmp_path):
    from wyrm_ids import doctor
    cfg = Config(state_dir=str(tmp_path / "state"))
    assert doctor._check_uplink(cfg)[0].status == "PASS"
    cfg.uplink.enabled = True
    monkeypatch.setattr("wyrm_vpn.vpn.collect_uplink_health", lambda config: {"enabled": True, "state": "up", "name": "warp", "kind": "wireguard", "interface": "wyrmup0"})
    monkeypatch.setattr(doctor, "_unit_enabled", lambda unit: "enabled")
    checks = doctor._check_uplink(cfg)
    assert checks[0].status == "PASS"
    assert checks[1].name == "uplink service"
    assert "wyrm-vpn.service" in checks[1].detail
    assert "wyrm-uplink.service" not in checks[1].detail
    monkeypatch.setattr("wyrm_vpn.vpn.collect_uplink_health", lambda config: {"enabled": True, "state": "down"})
    failed = doctor._check_uplink(cfg)
    assert failed[0].status == "FAIL"
    assert "wyrm-vpn.service" in failed[1].detail
    assert "wyrm vpn apply" in failed[0].fix
