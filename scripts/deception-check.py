#!/usr/bin/env python3
"""Validate the Wyrm internal service deception Compose templates.

Usage:
    python scripts/deception-check.py [PATH ...]

The default path is ``packaging/deception``. Every ``compose*.yml``,
``compose*.yaml``, ``docker-compose*.yml`` and ``docker-compose*.yaml`` below
the supplied paths is checked. The checker intentionally depends only on
PyYAML and the standard library so CI can run it before Wyrm is installed.

These templates are internal-only. A failure means a compose file could expose
a deception service beyond the isolated deception network, run with elevated
container privileges, weaken isolation, or embed a credential.
"""
from __future__ import annotations

import argparse
import ipaddress
import re
import sys
from pathlib import Path
from typing import Any, Iterable

try:
    import yaml
except ImportError:  # pragma: no cover - only runs without test extras
    print(
        "deception-check: PyYAML is required; install with "
        "`pip install -e '.[test]'`",
        file=sys.stderr,
    )
    raise SystemExit(2)

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PATH = ROOT / "packaging" / "deception"
COMPOSE_PATTERNS = (
    "compose*.yml",
    "compose*.yaml",
    "docker-compose*.yml",
    "docker-compose*.yaml",
)
ALLOWED_LOG_DRIVERS = frozenset({"json-file", "local"})
NO_NEW_PRIVILEGES = frozenset(
    {"no-new-privileges", "no-new-privileges:true", "no-new-privileges=true"}
)
WILDCARD_HOSTS = frozenset(
    {"", "*", "0.0.0.0", "::", "[::]", "0:0:0:0:0:0:0:0"}
)
SECRET_KEY_RE = re.compile(
    r"(?:password|passwd|passphrase|secret|token|credential|"
    r"api[_-]?key|private[_-]?key|access[_-]?key|auth[_-]?key|"
    r"session[_-]?key|cookie|bearer)",
    re.IGNORECASE,
)
MEMORY_RE = re.compile(
    r"^(?P<size>\d+(?:\.\d+)?)(?P<unit>[bkmgt](?:i?b)?)?$",
    re.IGNORECASE,
)
PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
)
REFERENCE_RE = re.compile(r"^\$\{([^}]+)\}$")
SECRET_PATH_PREFIXES = ("/run/secrets/", "file:")


def _display(path: Path) -> str:
    """Prefer a repo-relative path in diagnostics when possible."""
    try:
        return str(path.resolve().relative_to(Path.cwd().resolve()))
    except ValueError:
        return str(path)


def _compose_files(paths: Iterable[Path]) -> tuple[list[Path], list[str]]:
    files: set[Path] = set()
    errors: list[str] = []
    for path in paths:
        if not path.exists():
            errors.append(f"{_display(path)}: path does not exist")
            continue
        if path.is_dir():
            for pattern in COMPOSE_PATTERNS:
                files.update(
                    candidate
                    for candidate in path.rglob(pattern)
                    if candidate.is_file()
                )
        elif path.is_file():
            if path.suffix.lower() not in {".yml", ".yaml"}:
                errors.append(f"{_display(path)}: not a YAML file")
            else:
                files.add(path)
        else:
            errors.append(f"{_display(path)}: not a regular file or directory")
    if not files and not errors:
        errors.append("no compose files found")
    return sorted(files), errors


def _is_secret_reference(value: Any) -> bool:
    """Return true when a secret value is supplied outside the compose file."""
    if value is None:
        return False
    text = str(value).strip()
    if not text:
        return True
    if text.startswith(SECRET_PATH_PREFIXES):
        return True
    match = REFERENCE_RE.fullmatch(text)
    if not match:
        return False
    expression = match.group(1)
    for separator in (":-", "-"):
        if separator in expression:
            default = expression.split(separator, 1)[1]
            return not default.strip()
    return True


def _secret_value_error(value: Any) -> str | None:
    if _is_secret_reference(value):
        return None
    return "inline secret/credential value is forbidden; use an external reference"


def _check_secret_mapping(
    values: Any,
    label: str,
    errors: list[str],
) -> None:
    if values is None:
        return
    if not isinstance(values, dict):
        errors.append(f"{label} must be a mapping")
        return
    for raw_key, value in values.items():
        key = str(raw_key)
        if SECRET_KEY_RE.search(key):
            error = _secret_value_error(value)
            if error:
                errors.append(f"{label}.{key}: {error}")


def _check_environment(
    environment: Any,
    label: str,
    errors: list[str],
) -> None:
    if environment is None:
        return
    if isinstance(environment, dict):
        items = list(environment.items())
    elif isinstance(environment, list):
        items = []
        for entry in environment:
            if not isinstance(entry, str):
                errors.append(f"{label} entries must be strings")
                continue
            if "=" in entry:
                key, value = entry.split("=", 1)
            else:
                key, value = entry, None
            items.append((key, value))
    else:
        errors.append(f"{label} must be a mapping or a list")
        return
    for raw_key, value in items:
        key = str(raw_key)
        if SECRET_KEY_RE.search(key):
            error = _secret_value_error(value)
            if error:
                errors.append(f"{label}.{key}: {error}")


def _is_wildcard_host(host_ip: Any) -> bool:
    text = str(host_ip).strip()
    normalized = text.strip("[]").lower()
    if normalized in WILDCARD_HOSTS:
        return True
    try:
        if ipaddress.ip_address(normalized).is_unspecified:
            return True
    except ValueError:
        pass
    # Reject a wildcard hidden in a shell-style default, e.g.
    # ${DECEPTION_BIND_ADDR:-0.0.0.0} or ${DECEPTION_BIND_ADDR:-[::]}.
    if text.startswith("${") and text.endswith("}"):
        expression = text[2:-1]
        for separator in (":-", "-"):
            if separator in expression:
                default = expression.split(separator, 1)[1]
                candidate = default.strip().strip("[]").lower()
                if candidate in WILDCARD_HOSTS or "0.0.0.0" in candidate:
                    return True
                break
    return "0.0.0.0" in normalized


def _short_syntax_host_ip(port: str) -> str | None:
    """Return the explicit host IP from short syntax, or None.

    Only ``IP:HOST:CONTAINER`` is accepted. A two-part mapping such as
    ``8080:80`` omits the host IP, so Docker binds every interface and the
    mapping is rejected.
    """
    body = port.strip()
    if "/" in body:
        body = body.rsplit("/", 1)[0]
    if body.startswith("["):
        end = body.find("]")
        if end < 0:
            return None
        host = body[1:end]
        remainder = body[end + 1 :]
        if not remainder.startswith(":"):
            return None
        remainder = remainder[1:]
        if remainder.count(":") != 1:
            return None
        published, container = remainder.split(":", 1)
        if not published or not container:
            return None
        return host
    if body.startswith("${"):
        end = body.find("}")
        if end < 0:
            return None
        host = body[: end + 1]
        remainder = body[end + 1 :]
        if not remainder.startswith(":"):
            return None
        remainder = remainder[1:]
        if remainder.count(":") != 1:
            return None
        published, container = remainder.split(":", 1)
        if not published or not container:
            return None
        return host
    parts = body.rsplit(":", 2)
    if len(parts) != 3:
        return None
    host, published, container = parts
    if not host or not published or not container:
        return None
    return host


def _check_ports(ports: Any, label: str, errors: list[str]) -> None:
    if ports is None:
        return
    if not isinstance(ports, list):
        errors.append(f"{label} must be a list")
        return
    for index, port in enumerate(ports):
        item = f"{label}[{index}]"
        if isinstance(port, dict):
            host_ip = port.get("host_ip")
            if not isinstance(host_ip, str) or not host_ip.strip():
                errors.append(
                    f"{item}: must set an explicit non-wildcard host_ip"
                )
                continue
            if _is_wildcard_host(host_ip):
                errors.append(
                    f"{item}: published port must not bind 0.0.0.0/::"
                )
            published = port.get("published")
            if (
                isinstance(published, bool)
                or published is None
                or not str(published).strip()
            ):
                errors.append(
                    f"{item}: must set 'published' to avoid a random host port"
                )
            target = port.get("target")
            if (
                isinstance(target, bool)
                or target is None
                or not str(target).strip()
            ):
                errors.append(f"{item}: missing container 'target' port")
        elif isinstance(port, str):
            host = _short_syntax_host_ip(port)
            if host is None:
                errors.append(
                    f"{item}: short port syntax must include an explicit "
                    "non-wildcard host IP (IP:HOST:CONTAINER)"
                )
            elif _is_wildcard_host(host):
                errors.append(
                    f"{item}: published port must not bind 0.0.0.0/::"
                )
        else:
            errors.append(f"{item}: invalid port mapping")


def _valid_memory_limit(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return value > 0
    if not isinstance(value, str):
        return False
    match = MEMORY_RE.fullmatch(value.strip())
    return bool(match) and float(match.group("size")) > 0


def _valid_pids_limit(value: Any) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return value > 0
    return isinstance(value, str) and value.isdigit() and int(value) > 0


def _resource_limit(service: dict[str, Any], name: str) -> Any:
    if name in service:
        return service[name]
    deploy = service.get("deploy")
    if not isinstance(deploy, dict):
        return None
    resources = deploy.get("resources")
    if not isinstance(resources, dict):
        return None
    limits = resources.get("limits")
    if not isinstance(limits, dict):
        return None
    return limits.get(name)


def _service_network_names(
    service: dict[str, Any],
    label: str,
    errors: list[str],
) -> list[str]:
    networks = service.get("networks")
    if networks is None:
        return ["default"]
    if isinstance(networks, list):
        if not networks:
            errors.append(f"{label}.networks: must not be empty")
            return []
        names: list[str] = []
        for entry in networks:
            if not isinstance(entry, str) or not entry.strip():
                errors.append(f"{label}.networks: entries must be strings")
            else:
                names.append(entry)
        return names
    if isinstance(networks, dict):
        if not networks:
            errors.append(f"{label}.networks: must not be empty")
        return [str(name) for name in networks]
    errors.append(f"{label}.networks must be a mapping or a list")
    return []


def _validate_network(
    name: str,
    network: Any,
    errors: list[str],
) -> None:
    label = f"networks.{name}"
    if not isinstance(network, dict):
        errors.append(f"{label}: must be a mapping")
        return
    if network.get("internal") is not True:
        errors.append(f"{label}.internal: must be true")
    if network.get("external"):
        errors.append(
            f"{label}.external: external networks cannot be verified as isolated"
        )
    if network.get("driver") == "host":
        errors.append(f"{label}.driver: host networking is forbidden")
    options = network.get("driver_opts")
    if isinstance(options, dict):
        masquerade = options.get(
            "com.docker.network.bridge.enable_ip_masquerade"
        )
        if masquerade is not None and str(masquerade).strip().lower() not in {
            "false",
            "0",
            "no",
        }:
            errors.append(
                f"{label}.driver_opts: bridge IP masquerade must be disabled"
            )


def _validate_service(
    name: str,
    service: Any,
    networks: dict[str, Any],
    errors: list[str],
) -> None:
    label = f"services.{name}"
    if not isinstance(service, dict):
        errors.append(f"{label}: must be a mapping")
        return

    if "network_mode" in service:
        errors.append(
            f"{label}.network_mode: network_mode is forbidden; attach the "
            "service to the isolated deception network"
        )
    for key in ("pid", "ipc", "uts", "userns_mode"):
        if str(service.get(key, "")).lower() == "host":
            errors.append(f"{label}.{key}: host namespace sharing is forbidden")

    if "privileged" in service and service["privileged"] is not False:
        errors.append(f"{label}.privileged: privileged mode is forbidden")

    cap_drop = service.get("cap_drop")
    if not isinstance(cap_drop, list) or not any(
        isinstance(cap, str) and cap.upper() == "ALL" for cap in cap_drop
    ):
        errors.append(f"{label}.cap_drop: must include ALL")
    cap_add = service.get("cap_add")
    if cap_add not in (None, []):
        errors.append(
            f"{label}.cap_add: adding capabilities is forbidden for deception "
            "services"
        )

    security_opt = service.get("security_opt")
    if not isinstance(security_opt, list) or not any(
        isinstance(option, str) and option in NO_NEW_PRIVILEGES
        for option in security_opt
    ):
        errors.append(
            f"{label}.security_opt: must include no-new-privileges:true"
        )

    if service.get("read_only") is not True:
        errors.append(
            f"{label}.read_only: must be true; use tmpfs or a named volume "
            "for writable paths"
        )

    restart = service.get("restart")
    if (
        not isinstance(restart, str)
        or restart in {"", "no", "none"}
        or not (
            restart in {"always", "unless-stopped"}
            or restart.startswith("on-failure")
        )
    ):
        errors.append(
            f"{label}.restart: must be unless-stopped, always or on-failure"
        )

    memory = _resource_limit(service, "memory")
    if memory is None:
        memory = _resource_limit(service, "mem_limit")
    if not _valid_memory_limit(memory):
        errors.append(
            f"{label}: a positive memory limit is required (mem_limit or "
            "deploy.resources.limits.memory)"
        )
    pids = _resource_limit(service, "pids")
    if pids is None:
        pids = _resource_limit(service, "pids_limit")
    if not _valid_pids_limit(pids):
        errors.append(
            f"{label}: a positive pids limit is required (pids_limit or "
            "deploy.resources.limits.pids)"
        )

    logging = service.get("logging")
    if not isinstance(logging, dict):
        errors.append(
            f"{label}.logging: stdout capture with rotation is required"
        )
    else:
        driver = logging.get("driver", "json-file")
        if driver not in ALLOWED_LOG_DRIVERS:
            errors.append(
                f"{label}.logging.driver: must be json-file or local so "
                "container stdout is captured"
            )
        options = logging.get("options")
        if not isinstance(options, dict):
            errors.append(
                f"{label}.logging.options: max-size and max-file are required"
            )
        elif not options.get("max-size") or not options.get("max-file"):
            errors.append(
                f"{label}.logging.options: max-size and max-file are required"
            )

    _check_ports(service.get("ports"), f"{label}.ports", errors)
    _check_environment(service.get("environment"), f"{label}.environment", errors)
    _check_secret_mapping(service.get("labels"), f"{label}.labels", errors)
    build = service.get("build")
    if isinstance(build, dict):
        _check_secret_mapping(build.get("args"), f"{label}.build.args", errors)
    if "env_file" in service:
        errors.append(
            f"{label}.env_file: env files are not allowed in deception "
            "templates; inject only log-shipper credentials outside Compose"
        )

    volumes = service.get("volumes")
    if isinstance(volumes, list):
        for index, volume in enumerate(volumes):
            entry = f"{label}.volumes[{index}]"
            if isinstance(volume, str):
                source = volume.split(":", 1)[0]
            elif isinstance(volume, dict):
                source = str(volume.get("source", ""))
            else:
                errors.append(f"{entry}: invalid volume entry")
                continue
            if source == "/var/run/docker.sock":
                errors.append(f"{entry}: mounting the Docker socket is forbidden")

    if not networks:
        return
    for network_name in _service_network_names(service, label, errors):
        if network_name not in networks:
            errors.append(
                f"{label}.networks: undeclared network {network_name!r}"
            )


def validate_document(document: Any) -> list[str]:
    errors: list[str] = []
    if not isinstance(document, dict):
        return ["document must be a mapping"]

    services = document.get("services")
    if not isinstance(services, dict) or not services:
        errors.append("services: must be a non-empty mapping")
        services = {}

    networks = document.get("networks")
    if not isinstance(networks, dict) or not networks:
        errors.append("networks: a shared internal network is required")
        networks = {}
    else:
        for name, network in networks.items():
            _validate_network(str(name), network, errors)

    for name, service in services.items():
        _validate_service(str(name), service, networks, errors)

    secrets = document.get("secrets")
    if isinstance(secrets, dict):
        for name, secret in secrets.items():
            if isinstance(secret, dict) and "environment" in secret:
                errors.append(
                    f"secrets.{name}.environment: inline secrets are forbidden"
                )
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate internal service deception Compose templates."
    )
    parser.add_argument(
        "paths",
        nargs="*",
        type=Path,
        help=(
            "compose files or directories to scan "
            f"(default: {DEFAULT_PATH.relative_to(ROOT)})"
        ),
    )
    args = parser.parse_args(argv)

    paths = args.paths or [DEFAULT_PATH]
    files, errors = _compose_files(paths)
    service_count = 0
    network_count = 0

    for path in files:
        display = _display(path)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            errors.append(f"{display}: cannot read file: {exc}")
            continue
        if PRIVATE_KEY_RE.search(text):
            errors.append(f"{display}: private key material is forbidden")
        try:
            document = yaml.safe_load(text)
        except (yaml.YAMLError, ValueError) as exc:
            errors.append(f"{display}: invalid YAML: {exc}")
            continue
        if document is None:
            errors.append(f"{display}: document is empty")
            continue
        file_errors = validate_document(document)
        if isinstance(document, dict):
            services = document.get("services")
            networks = document.get("networks")
            if isinstance(services, dict):
                service_count += len(services)
            if isinstance(networks, dict):
                network_count += len(networks)
        errors.extend(f"{display}: {error}" for error in file_errors)

    if errors:
        for error in errors:
            print(f"deception-check: {error}", file=sys.stderr)
        print(
            f"deception-check: FAILED with {len(errors)} error(s)",
            file=sys.stderr,
        )
        return 1

    def plural(count: int, noun: str) -> str:
        suffix = "" if count == 1 else "s"
        return f"{count} {noun}{suffix}"

    print(
        f"deception-check: OK - {plural(len(files), 'compose file')}, "
        f"{plural(service_count, 'service')}, "
        f"{plural(network_count, 'network')}, 0 errors"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
