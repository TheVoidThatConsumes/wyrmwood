"""Zero-input Cloudflare WARP WireGuard profile provisioning (wgcf-style).

Uses Cloudflare's client API over stdlib HTTP, the same approach as the
unofficial wgcf CLI.  No Cloudflare account is required; device metadata and
keys stay 0600 under the uplink state directory.  This is an unofficial API:
drift/rate-limits fail cleanly without leaking secrets.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import time
from datetime import datetime, timezone
import urllib.error
import urllib.request
from pathlib import Path

from wyrm.util import write_private_atomic

from .uplink import UplinkError, UplinkStore, ensure_private_dir

API_BASE = "https://api.cloudflareclient.com/v0a5641"
WARP_ENDPOINT = "engage.cloudflareclient.com:2408"
WARP_PEER_KEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
MAX_RESPONSE = 1024 * 1024
USER_AGENT = "wyrm-uplink/0.2"
MAX_RETRIES = 3
RETRY_STATUSES = {429, 500, 502, 503, 504}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None
ACCOUNT_FILE = "warp.json"


def _url(path: str) -> str:
    return API_BASE + path


def _keypair(wg: str) -> tuple[str, str]:
    gen = subprocess.run(
        [wg, "genkey"], capture_output=True, text=True, timeout=15, check=False
    )
    if gen.returncode != 0 or not gen.stdout.strip():
        raise UplinkError("wg genkey failed; WireGuard runtime unavailable")
    private = gen.stdout.strip()
    pub = subprocess.run(
        [wg, "pubkey"],
        input=private + "\n",
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if pub.returncode != 0 or not pub.stdout.strip():
        raise UplinkError("wg pubkey failed; WireGuard runtime unavailable")
    return private, pub.stdout.strip()


def _default_opener(method: str, url: str, data: bytes | None, headers: dict) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=20) as resp:
            body = resp.read(MAX_RESPONSE + 1)
            if len(body) > MAX_RESPONSE:
                raise UplinkError("WARP response too large")
            return int(resp.status), body
    except urllib.error.HTTPError as exc:
        body = exc.read(MAX_RESPONSE) if exc.fp is not None else b""
        return int(exc.code), body
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise UplinkError(f"WARP API request failed: {type(exc).__name__}") from exc


def _call(
    opener,
    method: str,
    path: str,
    payload: dict | None = None,
    *,
    token: str | None = None,
    empty_ok: bool = False,
) -> dict:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": USER_AGENT,
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    status = 0
    body = b""
    for attempt in range(MAX_RETRIES):
        status, body = opener(method, _url(path), data, headers)
        if status not in RETRY_STATUSES:
            break
        if attempt + 1 < MAX_RETRIES:
            time.sleep(min(8.0, 1.5 ** attempt))
    if status == 204 and empty_ok:
        return {}
    if status not in (200, 201):
        raise UplinkError(f"WARP registration failed (HTTP {status})")
    if not body.strip() and empty_ok:
        return {}
    try:
        parsed = json.loads(body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise UplinkError("WARP registration returned invalid JSON") from exc
    if not isinstance(parsed, dict):
        raise UplinkError("WARP registration returned an unexpected payload")
    return parsed


def _render_profile(private_key: str, public_key: str, addresses: list[str]) -> str:
    lines = [
        "[Interface]",
        f"PrivateKey = {private_key}",
        "Address = " + ", ".join(addresses),
        "DNS = 1.1.1.1",
        "MTU = 1280",
        "",
        "[Peer]",
        f"PublicKey = {public_key}",
        "AllowedIPs = 0.0.0.0/0, ::/0",
        f"Endpoint = {WARP_ENDPOINT}",
        "PersistentKeepalive = 25",
    ]
    return "\n".join(lines) + "\n"


def _account_path(store: UplinkStore) -> Path:
    return store.base / ACCOUNT_FILE


def _save_account(store: UplinkStore, data: dict) -> None:
    ensure_private_dir(store.base)
    write_private_atomic(
        _account_path(store),
        (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8"),
    )


def provision_warp(
    store: UplinkStore,
    *,
    name: str = "warp",
    opener=None,
    wg_path: str | None = None,
    refresh: bool = False,
) -> dict:
    """Provision/import a WARP WireGuard profile into ``store``.

    Reuses an existing profile of ``name`` unless ``refresh`` is true.
    Returns the stored endpoint metadata dict.
    """
    existing = store.selected() if name == (store.selected() or {}).get("name") else None
    if existing is None:
        for row in store.list():
            if row.get("name") == name:
                existing = row
                break
    if existing is not None and not refresh:
        return existing

    wg = wg_path or shutil.which("wg")
    if not wg:
        raise UplinkError("wg is unavailable; install WireGuard first")
    private_key, public_key = _keypair(wg)
    opener = opener or _default_opener

    reg = _call(
        opener,
        "POST",
        "/reg",
        {
            "key": public_key,
            "install_id": "",
            "fcm_token": "",  # nosec B105 - empty registration field
            "tos": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "serial_number": "",
            "os_version": "16.0.0",
            "key_type": "curve25519",
            "tunnel_type": "wireguard",
            "model": "Linux",
            "type": "Linux",
            "locale": "en_US",
        },
    )
    device_id = reg.get("id")
    token = reg.get("token")
    config_obj = reg.get("config") if isinstance(reg.get("config"), dict) else {}
    iface = config_obj.get("interface") if isinstance(config_obj.get("interface"), dict) else {}
    addr_obj = iface.get("addresses") if isinstance(iface.get("addresses"), dict) else {}
    v4 = addr_obj.get("v4")
    v6 = addr_obj.get("v6")
    addresses: list[str] = []
    if isinstance(v4, str) and v4:
        addresses.append(v4 + "/32")
    if isinstance(v6, str) and v6:
        addresses.append(v6 + "/128")
    if not addresses or not device_id or not token:
        raise UplinkError("WARP registration response is incomplete")

    enabled = _call(
        opener,
        "PATCH",
        f"/reg/{device_id}",
        {"warp_enabled": True},
        token=str(token),
    )
    if enabled.get("warp_enabled") is not True:
        raise UplinkError("WARP registration response is incomplete")

    peer_key = WARP_PEER_KEY
    for source in (enabled, reg):
        cfg_source = source.get("config") if isinstance(source.get("config"), dict) else {}
        peers = cfg_source.get("peers")
        if isinstance(peers, list) and peers and isinstance(peers[0], dict):
            candidate = peers[0].get("public_key")
            if isinstance(candidate, str) and candidate:
                peer_key = candidate
                break

    profile_text = _render_profile(private_key, peer_key, addresses)

    if existing is not None:
        store.remove(name)
    endpoint = store.import_config(
        profile_text,
        name=name,
        provider="cloudflare-warp",
    )
    _save_account(
        store,
        {
            "version": 1,
            "name": name,
            "device_id": str(device_id),
            "token": str(token),
            "public_key": public_key,
            "addresses": addresses,
            "endpoint": WARP_ENDPOINT,
        },
    )
    return endpoint.public()


def delete_warp(
    store: UplinkStore,
    *,
    name: str = "warp",
    opener=None,
    wg_path: str | None = None,
) -> dict:
    """Delete the remote WARP device (best-effort API) and local profile/account.

    The API call is attempted first so an API/network failure never removes the
    only local metadata needed to retry or manually revoke the device.
    """
    prof = next((row for row in store.list() if row.get("name") == name), None)
    account_path = _account_path(store)
    try:
        account = json.loads(account_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        account = {}
    device_id = account.get("device_id") if isinstance(account, dict) else None
    token = account.get("token") if isinstance(account, dict) else None
    if prof is not None or device_id:
        if not device_id or not token:
            raise UplinkError("WARP account metadata is incomplete; cannot delete device")
        opener = opener or _default_opener
        _call(
            opener,
            "DELETE",
            f"/reg/{device_id}",
            token=str(token),
            empty_ok=True,
        )
    removed_profile = store.remove(name) if prof is not None else False
    try:
        account_path.unlink()
    except OSError:
        pass
    return {
        "status": "deleted" if (removed_profile or device_id) else "absent",
        "name": name,
        "profile_removed": removed_profile,
    }
