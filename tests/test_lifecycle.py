from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPATIBILITY = ROOT / "packaging" / "compatibility.json"
ADVISORIES = ROOT / "packaging" / "advisories.json"
SIGMA_PACK = ROOT / "packaging" / "sigma" / "pack.json"
SIGMA_DIR = SIGMA_PACK.parent
SBOM = ROOT / "scripts" / "sbom.py"
SECURITY = ROOT / "SECURITY.md"
REQUIREMENTS = ROOT / "requirements.lock"


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def pyproject_version() -> str:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', text)
    assert match, "pyproject version missing"
    return match.group(1)


def locked_packages() -> list[tuple[str, str]]:
    packages: list[tuple[str, str]] = []
    for raw_line in REQUIREMENTS.read_text(encoding="utf-8").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        match = re.match(
            r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*==\s*([^\s;]+)",
            line,
        )
        if match:
            packages.append((match.group(1), match.group(2)))
    return packages


def run_sbom(fmt: str, output: Path, *extra: str) -> tuple[dict, str]:
    command = [
        sys.executable,
        str(SBOM),
        "--format",
        fmt,
        "--output",
        str(output),
        *extra,
    ]
    result = subprocess.run(
        command, cwd=ROOT, capture_output=True, text=True
    )
    assert result.returncode == 0, result.stdout + result.stderr
    raw = output.read_text(encoding="utf-8")
    return json.loads(raw), raw


def test_compatibility_identity_and_support_matrix():
    data = load(COMPATIBILITY)
    assert data["schema_version"] == 1
    assert data["product"] == "wyrmwood"
    assert data["version"] == "0.8.0"
    assert data["event_schema"] == 1
    assert data["sigma"] == "2.1"
    assert data["uplink"]["unified_tool"] == "wyrm vpn"
    assert data["uplink"]["advanced_commands"] == "wyrm vpn uplink <action>"
    assert data["uplink"]["warp_anonymity"] is False
    assert data["uplink"]["state_dir"] == "/var/lib/wyrm/wyrm-uplink"
    assert data["uplink"]["dns_policy_default"] == "unchanged"
    assert data["uplink"]["dns_policy_tunnel_modifies_host_resolver"] is True
    assert data["python"]["minimum"] == "3.11"
    assert set(data["python"]["supported"]) == {"3.11", "3.12", "3.13", "3.14"}
    platforms = {item["name"]: item for item in data["platforms"]}
    assert set(platforms) == {"Linux", "Docker", "Android"}
    assert platforms["Linux"]["deployment"] == "systemd"
    assert platforms["Linux"]["architectures"] == ["x86_64", "aarch64"]
    assert platforms["Docker"]["deployment"] == "container"
    assert platforms["Android"]["support"] == "unsupported"
    assert all(
        item["support"] == "supported"
        for name, item in platforms.items()
        if name != "Android"
    )


def test_compatibility_links_point_to_existing_files():
    data = load(COMPATIBILITY)
    for key in ("security_policy", "advisory_log", "release_process", "sbom_generator"):
        relative = data["lifecycle"][key]
        assert (ROOT / relative).is_file(), f"lifecycle.{key} missing: {relative}"
    pack_source = data["content_pack"]["source"]
    assert (ROOT / pack_source).is_file(), pack_source
    assert data["lifecycle"]["advisory_log"] == "packaging/advisories.json"


def test_oculi_boundary_is_local_only():
    oculi = load(COMPATIBILITY)["oculi"]
    assert oculi["event_schema"] == 1
    assert oculi["network_scope"] == "same-LAN"
    assert oculi["offline_first"] is True
    assert oculi["boundary"] == "same-LAN/offline-first"
    assert oculi["public_relay"] is False
    assert oculi["cross_network"] is False
    assert oculi["notes"]


def test_content_pack_link_and_pack_hash():
    compatibility = load(COMPATIBILITY)["content_pack"]
    manifest = load(SIGMA_PACK)

    assert compatibility["name"] == manifest["name"] == "wyrmwood-sigma"
    assert compatibility["version"] == manifest["version"] == "1.0.1"
    assert compatibility["pack_id"] == manifest["pack_id"]
    assert compatibility["pack_sha256"] == manifest["pack_sha256"]
    assert compatibility["event_schema"] == manifest["event_schema_version"] == 1
    assert compatibility["sigma"] == manifest["sigma_version"] == "2.1"
    assert uuid.UUID(compatibility["pack_id"]).version == 4

    for entry in manifest["files"]:
        path = SIGMA_DIR / entry["path"]
        assert path.is_file(), entry["path"]
        assert hashlib.sha256(path.read_bytes()).hexdigest() == entry["sha256"]

    fixtures = SIGMA_DIR / manifest["fixtures"]
    assert hashlib.sha256(fixtures.read_bytes()).hexdigest() == manifest[
        "fixtures_sha256"
    ]

    canonical_pack = json.dumps(
        {
            "files": sorted(manifest["files"], key=lambda item: item["path"]),
            "fixtures_sha256": manifest["fixtures_sha256"],
            "rules": sorted(rule["id"] for rule in manifest["rules"]),
            "correlations": sorted(
                correlation["id"] for correlation in manifest["correlations"]
            ),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    computed = hashlib.sha256(canonical_pack).hexdigest()
    assert computed == manifest["pack_sha256"] == compatibility["pack_sha256"]


def test_deprecation_policy_is_ratified():
    deprecation = load(COMPATIBILITY)["deprecation"]
    assert deprecation["policy_version"] == 1
    assert deprecation["status"] == "ratified"
    support = deprecation["support_window"]
    assert support["status"] == "ratified"
    assert support["decided"] is True
    assert support["decided_on"] == "2026-12-28"
    assert support["current_minor"] == "0.8"
    assert support["previous_minor"] == "0.7"
    assert support["previous_minor_security_until"] == "2027-06-28"
    assert support["minimum_security_window_months"] == 6
    assert support["lts"]["offered"] is False
    assert support["lts"]["dates"] is None
    notice = deprecation["notice_period"]
    assert notice["decided"] is True
    assert notice["days"] == 90
    assert notice["minimum_releases"] == 1
    assert "event_schema" in notice["applies_to"]
    assert deprecation["removal"]["decided"] is True
    assert deprecation["removal"]["status"] == "none_scheduled"
    assert deprecation["deprecated"] == []
    assert deprecation["announcement"]


def test_advisory_log_is_empty_with_documented_fields():
    data = load(ADVISORIES)
    assert data["schema_version"] == 1
    assert data["product"] == "wyrmwood"
    assert data["advisories"] == []
    assert data["id_format"] == "WYRM-YYYY-NNNN"
    required = {
        "id",
        "cve",
        "title",
        "severity",
        "affected_versions",
        "fixed_versions",
        "reported",
        "disclosed",
        "credit",
        "references",
        "advisory_url",
    }
    assert required <= set(data["advisory_fields"])
    for name, spec in data["advisory_fields"].items():
        assert spec["type"], name
        assert isinstance(spec["required"], bool), name
        assert spec["description"], name


def test_security_policy_keeps_reporting_and_adds_cve_process():
    text = SECURITY.read_text(encoding="utf-8")
    assert "## Reporting a vulnerability" in text
    assert "## Operational safety" in text
    assert "--i-own-this-ap" in text
    assert "## CVE response" in text
    assert "private security advisory" in text
    assert "packaging/advisories.json" in text
    assert "90 days" in text
    assert "Credit" in text
    assert "support window" in text


def test_spdx_sbom_has_project_and_locked_packages(tmp_path):
    document, raw = run_sbom("spdx", tmp_path / "wyrm.spdx.json")
    assert document["spdxVersion"] == "SPDX-2.3"
    assert document["dataLicense"] == "CC0-1.0"
    assert document["SPDXID"] == "SPDXRef-DOCUMENT"
    assert document["creationInfo"]["created"].endswith("Z")

    packages = {canonical(package["name"]): package for package in document["packages"]}
    project = packages["wyrmwood"]
    assert project["versionInfo"] == pyproject_version()
    assert project["licenseDeclared"] == "Apache-2.0"
    assert project["primaryPackagePurpose"] == "APPLICATION"
    assert project["externalRefs"][0]["referenceLocator"].startswith("pkg:pypi/wyrmwood@")

    locked = {
        canonical(name): version for name, version in locked_packages()
    }
    for name, version in locked.items():
        assert name in packages, name
        assert packages[name]["versionInfo"] == version, name

    ids = [package["SPDXID"] for package in document["packages"]]
    assert len(ids) == len(set(ids))
    assert document["documentDescribes"] == [project["SPDXID"]]
    assert any(
        item["relationshipType"] == "DEPENDS_ON" for item in document["relationships"]
    )
    assert "SECRET" not in raw.upper()


def test_cyclonedx_sbom_has_project_and_components(tmp_path):
    document, raw = run_sbom("cyclonedx", tmp_path / "wyrm.cdx.json")
    assert document["bomFormat"] == "CycloneDX"
    assert document["specVersion"] == "1.5"
    assert document["version"] == 1
    serial = document["serialNumber"]
    assert serial.startswith("urn:uuid:")
    uuid.UUID(serial.removeprefix("urn:uuid:"))

    component = document["metadata"]["component"]
    assert component["type"] == "application"
    assert component["name"] == "wyrmwood"
    assert component["version"] == pyproject_version()
    assert component["purl"] == f"pkg:pypi/wyrmwood@{pyproject_version()}"
    assert component["licenses"] == [{"license": {"name": "Apache-2.0"}}]

    names = {canonical(item["name"]): item for item in document["components"]}
    locked = {
        canonical(name): version for name, version in locked_packages()
    }
    for name, version in locked.items():
        assert name in names, name
        assert names[name]["version"] == version, name

    refs = [item["bom-ref"] for item in document["components"]]
    assert refs == sorted(refs)
    assert document["dependencies"][0]["ref"] == component["bom-ref"]
    assert set(document["dependencies"][0]["dependsOn"]) == set(refs)
    assert "SECRET" not in raw.upper()


def test_sbom_output_is_deterministic(tmp_path):
    for fmt, suffix in (("spdx", "spdx.json"), ("cyclonedx", "cdx.json")):
        first, first_raw = run_sbom(fmt, tmp_path / f"first.{suffix}")
        second, second_raw = run_sbom(fmt, tmp_path / f"second.{suffix}")
        assert first == second
        assert first_raw == second_raw


def test_sbom_handles_missing_installed_metadata(tmp_path):
    lock = tmp_path / "requirements.lock"
    lock.write_text(
        "# offline fixture\n"
        "definitely-not-installed-wyrm-test==9.9.9\n",
        encoding="utf-8",
    )

    spdx, _ = run_sbom(
        "spdx", tmp_path / "missing.spdx.json", "--requirements", str(lock)
    )
    package = next(
        item
        for item in spdx["packages"]
        if item["name"] == "definitely-not-installed-wyrm-test"
    )
    assert package["versionInfo"] == "9.9.9"
    assert package["licenseDeclared"] == "NOASSERTION"
    assert "requirements.lock" in package["comment"]

    cyclonedx, _ = run_sbom(
        "cyclonedx",
        tmp_path / "missing.cdx.json",
        "--requirements",
        str(lock),
    )
    component = next(
        item
        for item in cyclonedx["components"]
        if item["name"] == "definitely-not-installed-wyrm-test"
    )
    assert component["version"] == "9.9.9"
    assert "licenses" not in component


def test_sbom_generator_has_no_network_imports():
    source = SBOM.read_text(encoding="utf-8")
    for token in (
        "import requests",
        "import socket",
        "import urllib",
        "from urllib",
        "http.client",
        "urlopen",
    ):
        assert token not in source


def test_csv_escapes_formula_and_control_characters():
    from wyrm_ids.report import build_csv

    csv_text = build_csv(
        [
            {
                "timestamp": "2026-12-09T00:00:00Z",
                "type": "BEACON_FLOOD",
                "severity": "medium",
                "ssid": "=HYPERLINK(\"http://evil\")\x1b[2J",
            }
        ]
    )
    assert "\x1b" not in csv_text
    assert "'=HYPERLINK" in csv_text


def test_python_contract_matches_compatibility_ci_and_readme():
    import re as _re

    data = load(COMPATIBILITY)
    minimum = data["python"]["minimum"]
    supported = set(data["python"]["supported"])
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    match = _re.search(r'requires-python\s*=\s*">=([0-9.]+)"', pyproject)
    assert match and match.group(1) == minimum
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    matrix = _re.search(r'python-version:\s*\[([^\]]+)\]', ci)
    assert matrix
    ci_versions = set(_re.findall(r'"([0-9.]+)"', matrix.group(1)))
    assert ci_versions == supported
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert f"Python {minimum}" in readme or f"3.11" in readme


def test_component_distributions_ship_license_and_notice():
    for package in (ROOT / "packages").iterdir():
        if not (package / "pyproject.toml").is_file():
            continue
        assert (package / "LICENSE").is_file(), package
        assert (package / "NOTICE").is_file(), package
        project = (package / "pyproject.toml").read_text(encoding="utf-8")
        assert 'license-files = ["LICENSE", "NOTICE"]' in project, package


def test_workspace_dependencies_are_bounded():
    root = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    ids = (ROOT / "packages" / "wyrm-ids" / "pyproject.toml").read_text(
        encoding="utf-8"
    )
    # The meta-package floor must match the version shipped in the bundle, or
    # `pip install --upgrade wyrmwood` leaves older components installed.
    for name, upper in (
        ("wyrm-common", "0.9"),
        ("wyrm-ids", "0.9"),
        ("wyrm-vpn", "0.9"),
        ("wyrm-pot", "0.9"),
        ("wyrm-canary", "0.9"),
    ):
        project = (ROOT / "packages" / name / "pyproject.toml").read_text(
            encoding="utf-8"
        )
        version = re.search(r'^version = "([^"]+)"', project, re.MULTILINE)
        assert version, name
        assert f'"{name}>={version.group(1)},<{upper}"' in root, name
    # wyrmtap is published from its own repository but remains a pinned dependency.
    assert '"wyrmtap>=0.1.3,<0.2"' in root
    # Components keep compatible ranges for their own dependencies.
    assert '"wyrm-common~=0.8.0"' in ids
    assert '"wyrmtap~=0.1.3"' in ids


def test_meta_package_exposes_the_wyrm_dispatcher():
    root = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    # pipx/uv tool install expose entry points of the requested package only;
    # without this, `uv tool install wyrmwood` installs no executable.
    assert "[project.scripts]" in root
    assert 'wyrm = "wyrm.cli:main"' in root


def test_release_sbom_generation_and_determinism(tmp_path):
    release = (ROOT / "scripts" / "release.sh").read_text(encoding="utf-8")
    assert "scripts/sbom.py" in release
    assert "wyrmwood-${VERSION}.spdx.json" in release
    assert "wyrmwood-${VERSION}.cdx.json" in release
    assert "tar --sort=name --mtime='UTC 1970-01-01'" in release
    _, first = run_sbom("spdx", tmp_path / "a.spdx.json")
    _, second = run_sbom("spdx", tmp_path / "b.spdx.json")
    assert first == second
