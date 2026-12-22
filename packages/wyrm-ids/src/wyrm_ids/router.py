"""Pair Oculi with the OpenWrt router enforcement agent.

The agent is a ucode CGI on the router; this module only talks to it over
SSH (to read the bearer token and the uhttpd certificate) and HTTPS (to
verify the typed action contract). It never prints the token.
"""
from __future__ import annotations

import json
import re
import ssl
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from wyrm.pairing import (
    PairingError,
    _atomic_write,
    _owner,
    discover_oculi_config,
)

ACTIONS_PATH = "/cgi-bin/wyrm-router/actions"
# Path to the agent's bearer token; the value is never embedded.
TOKEN_REMOTE = "/etc/wyrm-router/token"  # nosec B105
# Prefer the CA certificate; fall back to the leaf for self-signed setups.
CA_REMOTE = "/etc/uhttpd-ca.crt"
CERT_REMOTE = "/etc/uhttpd.crt"
SSH_USER = "root"
SSH_OPTS = ("-o", "BatchMode=yes", "-o", "ConnectTimeout=5")

_USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*$")
# Hostname, IPv4, IPv6 (optionally zone-scoped) or an ssh config alias.
# Deliberately excludes whitespace, '=', quotes, '/', '$' and a leading '-',
# so ssh can never parse any part of the target as an option or a shell
# metacharacter. '_' and '+' are legal in ssh aliases.
_HOST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:%+\-]*$")


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """urllib copies headers onto redirects, so a redirect would leak the token."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url, code, f"redirect refused: {newurl}", headers, fp
        )


def default_router_host() -> str:
    """The default gateway, which is the router on a typical LAN."""
    try:
        proc = subprocess.run(
            ["ip", "-4", "route", "show", "default"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return ""
    for line in proc.stdout.splitlines():
        parts = line.split()
        if "via" in parts:
            return parts[parts.index("via") + 1]
    return ""


def _target(host: str) -> str:
    """Validate ``[user@]host`` and return the ssh destination.

    The value reaches an ssh argv, so only characters that cannot be read as
    an option or a shell metacharacter are accepted.
    """
    value = (host or "").strip()
    user = SSH_USER
    if "@" in value:
        user, _, value = value.partition("@")
        if not _USER_RE.fullmatch(user):
            raise PairingError(f"invalid ssh user in router host: {host!r}")
    if not _HOST_RE.fullmatch(value):
        raise PairingError(f"invalid router host: {host!r}")
    return f"{user}@{value}"


def _url_host(host: str) -> str:
    """The address a certificate can match: resolve ssh aliases via ssh -G."""
    target = _target(host)
    name = target.split("@", 1)[1]
    try:
        proc = subprocess.run(
            ["ssh", "-G", "--", target],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError:
        return name
    if proc.returncode == 0:
        for line in proc.stdout.splitlines():
            if line.lower().startswith("hostname "):
                resolved = line.split(None, 1)[1].strip()
                return resolved or name
    return name


def _remote(host: str, command: str) -> str:
    target = _target(host)
    try:
        proc = subprocess.run(
            ["ssh", *SSH_OPTS, "--", target, command],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise PairingError(f"cannot run ssh: {exc}") from exc
    if proc.returncode != 0:
        lines = proc.stderr.strip().splitlines()
        detail = lines[-1] if lines else f"exit {proc.returncode}"
        raise PairingError(f"ssh {target} failed: {detail}")
    return proc.stdout


def fetch_token(host: str) -> str:
    token = _remote(host, f"cat {TOKEN_REMOTE}").strip()
    if not token:
        raise PairingError(
            f"{TOKEN_REMOTE} is empty on {_target(host)}; install the router agent"
        )
    return token


def fetch_ca(host: str) -> bytes:
    pem = _remote(
        host, f"cat {CA_REMOTE} 2>/dev/null || cat {CERT_REMOTE}"
    ).encode()
    if b"BEGIN CERTIFICATE" not in pem:
        raise PairingError(
            f"no PEM certificate at {CA_REMOTE} or {CERT_REMOTE} on {_target(host)}"
        )
    return pem


def capabilities(base_url: str, token: str, cafile: Path) -> dict:
    """Call the agent's capabilities endpoint with the pinned certificate."""
    try:
        parsed = urllib.parse.urlsplit(base_url)
    except ValueError as exc:
        raise PairingError(f"invalid router actions URL: {base_url}") from exc
    if parsed.scheme != "https" or not parsed.netloc:
        raise PairingError(f"router actions URL must be https: {base_url}")
    context = ssl.create_default_context(cafile=str(cafile))
    request = urllib.request.Request(
        f"{base_url}/capabilities",
        headers={"Authorization": f"Bearer {token}"},
    )
    # urllib copies request headers onto redirects, which would hand the
    # bearer token to whatever host the router points at. Refuse them.
    opener = urllib.request.build_opener(
        _RefuseRedirects, urllib.request.HTTPSHandler(context=context)
    )
    try:
        with opener.open(request, timeout=10) as response:
            data = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise PairingError(f"router did not answer at {base_url}: {exc}") from exc
    if not isinstance(data, dict):
        raise PairingError(f"router returned an unexpected payload at {base_url}")
    return data


def _read_oculi(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise PairingError(f"cannot read Oculi config: {exc}") from exc
    if not isinstance(data, dict):
        raise PairingError("Oculi config must be a JSON object")
    return data


def pair(
    host: str | None = None,
    *,
    oculi_config: str | None = None,
    token_file: str | None = None,
    ca_file: str | None = None,
) -> dict:
    """Fetch the router token/CA and wire Oculi's ``wyrm`` block."""
    host = (host or default_router_host()).strip()
    if not host:
        raise PairingError(
            "no router host found; pass --host root@ROUTER (default gateway unknown)"
        )
    oculi_path = discover_oculi_config(oculi_config)
    data = _read_oculi(oculi_path)
    token = fetch_token(host)
    ca = fetch_ca(host)
    token_path = (
        Path(token_file).expanduser()
        if token_file
        else oculi_path.parent / "wyrm-router.token"
    )
    ca_path = (
        Path(ca_file).expanduser()
        if ca_file
        else oculi_path.parent / "wyrm-router-ca.pem"
    )
    uid, gid = _owner(oculi_path)
    _atomic_write(token_path, (token + "\n").encode(), 0o600, uid, gid)
    _atomic_write(ca_path, ca, 0o644, uid, gid)
    base_url = f"https://{_url_host(host)}{ACTIONS_PATH}"
    wyrm = data.get("wyrm")
    if not isinstance(wyrm, dict):
        wyrm = {}
    wyrm["actions_base_url"] = base_url
    wyrm["actions_token_file"] = str(token_path)
    wyrm["cafile"] = str(ca_path)
    data["wyrm"] = wyrm
    mode = oculi_path.stat().st_mode & 0o777
    _atomic_write(
        oculi_path,
        (json.dumps(data, indent=2) + "\n").encode(),
        mode,
        uid,
        gid,
    )
    info = capabilities(base_url, token, ca_path)
    return {
        "host": host,
        "base_url": base_url,
        "token_file": str(token_path),
        "cafile": str(ca_path),
        "oculi_config": str(oculi_path),
        "capabilities": info.get("capabilities", []),
        "oculi_restart_required": True,
    }


def status(*, oculi_config: str | None = None) -> dict:
    """Check the paired router agent using Oculi's stored configuration."""
    oculi_path = discover_oculi_config(oculi_config)
    data = _read_oculi(oculi_path)
    wyrm = data.get("wyrm") if isinstance(data.get("wyrm"), dict) else {}
    base_url = str(wyrm.get("actions_base_url") or "")
    token_path = str(wyrm.get("actions_token_file") or "")
    ca_path = str(wyrm.get("cafile") or "")
    if not (base_url and token_path and ca_path):
        raise PairingError("router is not paired; run: sudo wyrm router pair")
    try:
        token = Path(token_path).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise PairingError(f"cannot read router token: {exc}") from exc
    info = capabilities(base_url, token, Path(ca_path))
    return {
        "base_url": base_url,
        "ok": info.get("ok", False),
        "capabilities": info.get("capabilities", []),
        "details": info.get("details", {}),
    }
