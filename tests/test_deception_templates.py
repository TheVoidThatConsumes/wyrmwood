from __future__ import annotations

import copy
import ipaddress
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
PACK = ROOT / "packaging" / "deception"
COMPOSE = PACK / "compose.yaml"
README = PACK / "README.md"
CHECKER = ROOT / "scripts" / "deception-check.py"

SECRET_KEY_RE = re.compile(
    r"(?:password|passwd|passphrase|secret|token|credential|"
    r"api[_-]?key|private[_-]?key|access[_-]?key|auth[_-]?key|"
    r"session[_-]?key|cookie|bearer)",
    re.IGNORECASE,
)
SECRET_SUFFIXES = {".key", ".pem", ".p12", ".pfx", ".crt"}
PRIVATE_KEY_MARKER = "-----BEGIN"


def _compose() -> dict[str, Any]:
    document = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))
    assert isinstance(document, dict)
    return document


def _services() -> dict[str, Any]:
    services = _compose().get("services")
    assert isinstance(services, dict)
    return services


def _run_checker(*paths: Path) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, str(CHECKER)]
    command.extend(str(path) for path in paths)
    return subprocess.run(
        command,
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


def _walk_keys(value: Any) -> list[str]:
    keys: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            keys.append(str(key))
            keys.extend(_walk_keys(item))
    elif isinstance(value, list):
        for item in value:
            keys.extend(_walk_keys(item))
    return keys


def _valid_compose() -> dict[str, Any]:
    return {
        "name": "wyrm-deception-test",
        "services": {
            "svc": {
                "image": "nginx:1.29.8-alpine",
                "read_only": True,
                "cap_drop": ["ALL"],
                "security_opt": ["no-new-privileges:true"],
                "mem_limit": "64m",
                "pids_limit": 64,
                "cpus": 0.25,
                "restart": "unless-stopped",
                "logging": {
                    "driver": "json-file",
                    "options": {"max-size": "10m", "max-file": "3"},
                },
                "networks": ["deception"],
                "expose": ["8080/tcp"],
            }
        },
        "networks": {
            "deception": {
                "name": "wyrm-deception-test",
                "driver": "bridge",
                "internal": True,
            }
        },
    }


def _mutate(document: dict[str, Any], case: str) -> None:
    service = document["services"]["svc"]
    network = document["networks"]["deception"]
    if case == "host-network":
        service["network_mode"] = "host"
    elif case == "host-pid":
        service["pid"] = "host"
    elif case == "privileged":
        service["privileged"] = True
    elif case == "missing-cap-drop":
        del service["cap_drop"]
    elif case == "added-capability":
        service["cap_add"] = ["SYS_ADMIN"]
    elif case == "missing-security-opt":
        del service["security_opt"]
    elif case == "writable-root":
        service["read_only"] = False
    elif case == "missing-restart":
        del service["restart"]
    elif case == "missing-memory-limit":
        del service["mem_limit"]
    elif case == "missing-pids-limit":
        del service["pids_limit"]
    elif case == "missing-logging":
        del service["logging"]
    elif case == "wildcard-port":
        service["ports"] = [
            {"target": 80, "published": "8080", "host_ip": "0.0.0.0"}
        ]
    elif case == "short-wildcard-port":
        service["ports"] = ["0.0.0.0:8080:80"]
    elif case == "short-default-all-interfaces":
        service["ports"] = ["8080:80"]
    elif case == "ipv6-wildcard-port":
        service["ports"] = ["[::]:8080:80"]
    elif case == "ipv6-unspecified-port":
        service["ports"] = [
            {"target": 80, "published": "8080", "host_ip": "::0"}
        ]
    elif case == "placeholder-ipv6-wildcard-port":
        service["ports"] = [
            {
                "target": 80,
                "published": "8080",
                "host_ip": "${DECEPTION_BIND_ADDR:-[::]}",
            }
        ]
    elif case == "null-host-ip":
        service["ports"] = [
            {"target": 80, "published": "8080", "host_ip": None}
        ]
    elif case == "non-internal-network":
        network["internal"] = False
    elif case == "external-network":
        network["external"] = True
    elif case == "inline-password":
        service["environment"] = {"MYSQL_ROOT_PASSWORD": "sentinel"}
    elif case == "inline-secret-default":
        service["environment"] = {"API_TOKEN": "${API_TOKEN:-sentinel}"}
    elif case == "env-file":
        service["env_file"] = ["./secrets.env"]
    elif case == "docker-socket":
        service["volumes"] = [
            "/var/run/docker.sock:/var/run/docker.sock:ro"
        ]
    else:  # pragma: no cover - protects the test table
        raise AssertionError(f"unknown mutation: {case}")


NEGATIVE_CASES = [
    ("host-network", "network_mode"),
    ("host-pid", "pid"),
    ("privileged", "privileged"),
    ("missing-cap-drop", "cap_drop"),
    ("added-capability", "cap_add"),
    ("missing-security-opt", "no-new-privileges"),
    ("writable-root", "read_only"),
    ("missing-restart", "restart"),
    ("missing-memory-limit", "memory limit"),
    ("missing-pids-limit", "pids limit"),
    ("missing-logging", "logging"),
    ("wildcard-port", "0.0.0.0"),
    ("short-wildcard-port", "0.0.0.0"),
    ("short-default-all-interfaces", "explicit"),
    ("ipv6-wildcard-port", "0.0.0.0/::"),
    ("ipv6-unspecified-port", "0.0.0.0/::"),
    ("placeholder-ipv6-wildcard-port", "0.0.0.0/::"),
    ("null-host-ip", "host_ip"),
    ("non-internal-network", "internal"),
    ("external-network", "external"),
    ("inline-password", "inline secret"),
    ("inline-secret-default", "inline secret"),
    ("env-file", "env_file"),
    ("docker-socket", "Docker socket"),
]


def test_checker_passes_on_templates():
    result = _run_checker()
    assert result.returncode == 0, result.stderr
    assert "1 compose file, 4 services, 1 network, 0 errors" in result.stdout


def test_checker_passes_with_explicit_pack_path():
    result = _run_checker(PACK)
    assert result.returncode == 0, result.stderr
    assert "0 errors" in result.stdout


def test_expected_profiles_and_services():
    services = _services()
    expected = {
        "ssh-telnet": "cowrie",
        "http": "web-http",
        "https": "web-https",
        "files": "dionaea",
    }
    assert set(services) == set(expected.values())
    for profile, service_name in expected.items():
        assert services[service_name]["profiles"] == [profile]


def test_cowrie_covers_ssh_and_telnet():
    service = _services()["cowrie"]
    assert service["image"].startswith("cowrie/cowrie:")
    assert service["environment"]["COWRIE_SSH_ENABLED"] == "yes"
    assert service["environment"]["COWRIE_TELNET_ENABLED"] == "yes"
    assert set(service["expose"]) == {"2222/tcp", "2223/tcp"}
    assert "ports" not in service
    assert service["volumes"]


def test_web_services_cover_http_and_https():
    services = _services()
    http = services["web-http"]
    https = services["web-https"]
    assert http["image"] == https["image"] == "nginx:1.29.8-alpine"
    assert http["expose"] == ["8080/tcp"]
    assert https["expose"] == ["8443/tcp"]
    assert "ports" not in http and "ports" not in https

    http_conf = (PACK / "nginx" / "http.conf").read_text(encoding="utf-8")
    https_conf = (PACK / "nginx" / "https.conf").read_text(encoding="utf-8")
    main_conf = (PACK / "nginx" / "nginx.conf").read_text(encoding="utf-8")
    assert "listen 8080;" in http_conf
    assert "listen 8443 ssl;" in https_conf
    assert "ssl_certificate /etc/nginx/tls/tls.crt;" in https_conf
    assert "ssl_certificate_key /etc/nginx/tls/tls.key;" in https_conf
    assert "access_log /dev/stdout deception;" in http_conf
    assert "access_log /dev/stdout deception;" in https_conf
    assert "access_log /dev/stdout deception;" in main_conf
    assert "log_format deception" in main_conf
    assert "escape=json" in main_conf
    assert "$request_method $request_uri $server_protocol" in main_conf
    assert "$uri" not in main_conf
    assert "$http_user_agent" not in main_conf
    assert "error_log /dev/stderr" in main_conf
    assert (PACK / "nginx" / "html" / "index.html").is_file()

    secret_refs = {entry["source"] for entry in https["secrets"]}
    assert secret_refs == {"deception_tls_cert", "deception_tls_key"}
    secrets = _compose()["secrets"]
    assert "DECEPTION_TLS_DIR" in secrets["deception_tls_cert"]["file"]
    assert secrets["deception_tls_cert"]["file"].endswith("/tls.crt")
    assert "DECEPTION_TLS_DIR" in secrets["deception_tls_key"]["file"]
    assert secrets["deception_tls_key"]["file"].endswith("/tls.key")
    assert not any(
        isinstance(volume, str) and "/etc/nginx/tls" in volume
        for volume in https["volumes"]
    )


def test_dionaea_covers_smb_ftp_mysql():
    service = _services()["dionaea"]
    assert service["image"] == "dinotools/dionaea:0.11.0"
    assert set(service["expose"]) == {"21/tcp", "445/tcp", "3306/tcp"}
    assert "ports" not in service
    assert service["sysctls"]["net.ipv4.ip_unprivileged_port_start"] == "0"
    assert service["user"] == "1000:1000"
    assert service["command"] == ["-l", "all,-debug"]
    assert any(
        volume.endswith(
            ":/opt/dionaea/template/etc/dionaea/services-enabled:ro"
        )
        for volume in service["volumes"]
    )
    assert any(
        volume.endswith(
            ":/opt/dionaea/template/etc/dionaea/dionaea.cfg:ro"
        )
        for volume in service["volumes"]
    )
    assert any(path.startswith("/opt/dionaea/etc:") for path in service["tmpfs"])

    config = (PACK / "dionaea" / "dionaea.cfg").read_text(encoding="utf-8")
    assert "default.filename=/dev/stdout" in config
    assert "errors.filename=/dev/stderr" in config
    assert "service_configs=etc/dionaea/services-enabled/*.yaml" in config

    config_dir = PACK / "dionaea" / "services-enabled"
    names = set()
    for path in sorted(config_dir.glob("*.yaml")):
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert isinstance(document, list) and len(document) == 1
        names.add(document[0]["name"])
    assert names == {"ftp", "smb", "mysql"}


def test_shared_network_is_internal_and_deterministic():
    document = _compose()
    networks = document["networks"]
    assert set(networks) == {"deception"}
    network = networks["deception"]
    assert network["internal"] is True
    assert network["driver"] == "bridge"
    assert network.get("external") is not True
    assert network["name"] == "wyrm-deception"
    driver_opts = network["driver_opts"]
    assert driver_opts["com.docker.network.bridge.enable_ip_masquerade"] == "false"
    assert driver_opts["com.docker.network.bridge.enable_icc"] == "false"

    subnet = ipaddress.ip_network(
        network["ipam"]["config"][0]["subnet"]
    )
    addresses = []
    for service in document["services"].values():
        assert set(service["networks"]) == {"deception"}
        address = ipaddress.ip_address(
            service["networks"]["deception"]["ipv4_address"]
        )
        addresses.append(address)
        assert address in subnet
    assert len(addresses) == len(set(addresses))


@pytest.mark.parametrize("service_name", sorted(_services()))
def test_every_service_is_hardened(service_name: str):
    service = _services()[service_name]
    assert "network_mode" not in service
    assert service.get("privileged", False) is False
    assert "ALL" in service["cap_drop"]
    assert not service.get("cap_add")
    assert "no-new-privileges:true" in service["security_opt"]
    assert service["read_only"] is True
    assert service["restart"] in {"unless-stopped", "always"}
    assert not service.get("pid")
    assert not service.get("ipc")
    assert not service.get("uts")
    assert "ports" not in service
    assert service["logging"]["driver"] == "json-file"
    assert service["logging"]["options"]["max-size"]
    assert service["logging"]["options"]["max-file"]
    assert service["mem_limit"]
    assert service["pids_limit"] > 0
    assert service["cpus"] > 0
    assert service.get("tmpfs") or service.get("volumes")


def test_all_services_use_read_only_root_and_no_docker_socket():
    for service in _services().values():
        assert service["read_only"] is True
        for volume in service.get("volumes", []):
            source = volume.split(":", 1)[0] if isinstance(volume, str) else ""
            assert source != "/var/run/docker.sock"


def test_templates_have_no_inline_secrets_or_committed_key_material():
    document = _compose()
    for service in document["services"].values():
        for key in _walk_keys(service.get("environment", {})):
            assert not SECRET_KEY_RE.search(key), key
        for key in _walk_keys(service.get("labels", {})):
            assert not SECRET_KEY_RE.search(key), key
        assert "env_file" not in service

    for name, spec in document.get("secrets", {}).items():
        assert isinstance(spec, dict), name
        assert "environment" not in spec, name
        assert str(spec.get("file", "")).startswith("${DECEPTION_TLS_DIR")

    for path in PACK.rglob("*"):
        if not path.is_file():
            continue
        assert path.suffix.lower() not in SECRET_SUFFIXES, path
        if path.suffix.lower() in {".yaml", ".yml"}:
            loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                # The Compose `secrets:` section names external files; it is
                # structural, not an inline secret value. Its entries are
                # checked for inline `environment:` by the checker.
                loaded.pop("secrets", None)
                services = loaded.get("services")
                if isinstance(services, dict):
                    for service in services.values():
                        if isinstance(service, dict):
                            service.pop("secrets", None)
            for key in _walk_keys(loaded):
                assert not SECRET_KEY_RE.search(key), f"{path}: {key}"
        assert PRIVATE_KEY_MARKER not in path.read_text(
            encoding="utf-8", errors="replace"
        ), path


def test_readme_documents_the_internal_only_contract():
    text = README.read_text(encoding="utf-8")
    lowered = text.lower()
    required = [
        "no public vps",
        "no ssid",
        "no bait wi-fi",
        "no route to the lan or management plane",
        "isolated vlan",
        "no host networking",
        "internal: true",
        "docker compose",
        "deployment",
        "teardown",
        "secrets handling",
        "oculi forwarding (metadata only)",
        "metadata only",
    ]
    missing = [phrase for phrase in required if phrase not in lowered]
    assert not missing, f"README missing internal-only guidance: {missing}"


def test_no_public_vps_or_host_network_template_exists():
    compose_files = sorted(
        {
            *PACK.rglob("compose*.yml"),
            *PACK.rglob("compose*.yaml"),
            *PACK.rglob("docker-compose*.yml"),
            *PACK.rglob("docker-compose*.yaml"),
        }
    )
    assert compose_files == [COMPOSE]
    for path in PACK.rglob("*"):
        lowered = path.name.lower()
        assert "vps" not in lowered
        assert "public" not in lowered
        assert "host" not in lowered
        assert "hostnet" not in lowered
        assert "host-network" not in lowered

    text = COMPOSE.read_text(encoding="utf-8")
    assert "network_mode" not in text
    for service in _services().values():
        assert "network_mode" not in service
        assert service.get("privileged", False) is False


@pytest.mark.parametrize(("case", "expected"), NEGATIVE_CASES)
def test_checker_rejects_unsafe_compose(tmp_path: Path, case: str, expected: str):
    document = copy.deepcopy(_valid_compose())
    _mutate(document, case)
    path = tmp_path / "compose.yaml"
    path.write_text(
        yaml.safe_dump(document, sort_keys=False), encoding="utf-8"
    )

    result = _run_checker(path)
    output = result.stdout + result.stderr
    assert result.returncode != 0, output
    assert "FAILED" in output
    assert "compose.yaml" in output
    if case in {"non-internal-network", "external-network"}:
        assert "networks.deception" in output
    else:
        assert "services.svc" in output
    assert expected.lower() in output.lower()


def test_checker_accepts_explicit_non_wildcard_binding(tmp_path: Path):
    document = copy.deepcopy(_valid_compose())
    document["services"]["svc"]["ports"] = [
        {"target": 80, "published": "8080", "host_ip": "127.0.0.1"}
    ]
    path = tmp_path / "compose.yaml"
    path.write_text(
        yaml.safe_dump(document, sort_keys=False), encoding="utf-8"
    )

    result = _run_checker(path)
    assert result.returncode == 0, result.stderr
    assert "0 errors" in result.stdout


def test_checker_reports_missing_path(tmp_path: Path):
    missing = tmp_path / "does-not-exist"
    result = _run_checker(missing)
    assert result.returncode != 0
    assert str(missing) in result.stderr
    assert "path does not exist" in result.stderr


def test_checker_detects_private_key_material(tmp_path: Path):
    document = _valid_compose()
    document["x-private-material"] = (
        "-----BEGIN PRIVATE KEY-----\nnot-a-real-key\n"
        "-----END PRIVATE KEY-----"
    )
    path = tmp_path / "compose.yaml"
    path.write_text(
        yaml.safe_dump(document, sort_keys=False), encoding="utf-8"
    )

    result = _run_checker(path)
    assert result.returncode != 0
    assert "private key material" in result.stderr
