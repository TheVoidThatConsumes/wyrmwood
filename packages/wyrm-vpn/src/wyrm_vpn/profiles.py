"""One-time VPN client profile issuance.

A profile is a 0600 artifact (Apple IKEv2 mobileconfig, Android IKEv2 setup
sheet, or WireGuard config) stored under ``state_dir/vpn-profiles/``. Metadata
records identity, endpoint,
Opaque non-secret revision and expiry, never the secret. The artifact is delivered once
and removed; callers never print the PSK/private key.
"""
from __future__ import annotations

import hashlib
import json
import os
import plistlib
import secrets
import ssl
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import ike_peers
from wyrm.util import write_private_atomic

PROFILE_SCHEMA_VERSION = 1
DEFAULT_TTL_SECONDS = 24 * 3600
PROFILE_KINDS = ("ikev2-psk", "ikev2-psk-android", "wireguard")


class ProfileError(ValueError):
    """Invalid profile operation."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


@dataclass
class Profile:
    id: str
    name: str
    kind: str
    endpoint: str
    revision: str
    created_at: str
    expires_at: str
    consumed_at: str | None = None
    revoked: bool = False

    def public(self) -> dict:
        return asdict(self)


class ProfileStore:
    def __init__(self, directory: str | os.PathLike[str]) -> None:
        self.directory = Path(directory)
        self.metadata = self.directory / "profiles.json"

    def _load(self) -> dict:
        try:
            data = json.loads(self.metadata.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {"schema_version": PROFILE_SCHEMA_VERSION, "profiles": {}}
        except (OSError, ValueError) as exc:
            raise ProfileError(f"cannot read profile metadata: {exc}") from exc
        if not isinstance(data, dict) or not isinstance(data.get("profiles"), dict):
            raise ProfileError("profile metadata is malformed")
        return data

    def _save(self, data: dict) -> None:
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        write_private_atomic(
            self.metadata,
            (json.dumps(data, indent=2) + "\n").encode("utf-8"),
        )

    def artifact_path(self, profile_id: str) -> Path:
        """Local 0600 artifact path for an issued profile."""
        return self._artifact(profile_id)

    def _artifact(self, profile_id: str) -> Path:
        return self.directory / f"{profile_id}.profile"

    def issue(
        self,
        *,
        name: str,
        kind: str,
        endpoint: str,
        payload: bytes,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
    ) -> Profile:
        if kind not in PROFILE_KINDS:
            raise ProfileError(f"unknown profile kind: {kind}")
        if not name or not endpoint:
            raise ProfileError("profile name and endpoint are required")
        if not payload:
            raise ProfileError("profile payload is empty")
        profile_id = uuid.uuid4().hex
        created = _now()
        expires = created + timedelta(seconds=max(60, int(ttl_seconds)))
        artifact = self._artifact(profile_id)
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        artifact.write_bytes(payload)
        os.chmod(artifact, 0o600)
        profile = Profile(
            id=profile_id,
            name=name,
            kind=kind,
            endpoint=endpoint,
            revision=hashlib.sha256(
                f"{profile_id}:{name}:{kind}:{endpoint}:{created.isoformat()}".encode()
            ).hexdigest(),
            created_at=_iso(created),
            expires_at=_iso(expires),
        )
        data = self._load()
        data["profiles"][profile_id] = profile.public()
        self._save(data)
        return profile

    def _profile(self, data: dict, profile_id: str) -> dict:
        raw = data["profiles"].get(profile_id)
        if not isinstance(raw, dict):
            raise ProfileError("unknown profile")
        return raw

    def consume(self, profile_id: str) -> bytes:
        data = self._load()
        raw = self._profile(data, profile_id)
        if raw.get("revoked"):
            raise ProfileError("profile is revoked")
        if raw.get("consumed_at"):
            raise ProfileError("profile has already been downloaded")
        try:
            expires = datetime.fromisoformat(str(raw["expires_at"]).replace("Z", "+00:00"))
        except (KeyError, ValueError) as exc:
            raise ProfileError("profile expiry is malformed") from exc
        if expires <= _now():
            raise ProfileError("profile has expired")
        artifact = self._artifact(profile_id)
        try:
            payload = artifact.read_bytes()
        except OSError as exc:
            raise ProfileError(f"profile artifact unavailable: {exc}") from exc
        artifact.unlink(missing_ok=True)
        raw["consumed_at"] = _iso(_now())
        data["profiles"][profile_id] = raw
        self._save(data)
        return payload

    def revoke(self, profile_id: str) -> None:
        data = self._load()
        raw = self._profile(data, profile_id)
        raw["revoked"] = True
        self._artifact(profile_id).unlink(missing_ok=True)
        data["profiles"][profile_id] = raw
        self._save(data)

    def rotate(
        self,
        profile_id: str,
        payload: bytes,
        *,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
    ) -> Profile:
        """Reissue an existing profile with a fresh artifact and revoke the old."""
        data = self._load()
        raw = self._profile(data, profile_id)
        if raw.get("revoked"):
            raise ProfileError("profile is revoked")
        new = self.issue(
            name=str(raw.get("name") or ""),
            kind=str(raw.get("kind") or ""),
            endpoint=str(raw.get("endpoint") or ""),
            payload=payload,
            ttl_seconds=ttl_seconds,
        )
        data = self._load()
        raw = self._profile(data, profile_id)
        raw["revoked"] = True
        raw["rotated_to"] = new.id
        data["profiles"][profile_id] = raw
        self._save(data)
        self._artifact(profile_id).unlink(missing_ok=True)
        return new

    def list(self) -> list[dict]:
        data = self._load()
        return [
            dict(raw)
            for raw in data["profiles"].values()
            if isinstance(raw, dict)
        ]

    def get(self, profile_id: str) -> dict | None:
        raw = self._load()["profiles"].get(profile_id)
        return dict(raw) if isinstance(raw, dict) else None

    def prune(self, *, keep_days: int = 7) -> int:
        data = self._load()
        cutoff = _now() - timedelta(days=max(1, keep_days))
        removed = 0
        for profile_id, raw in list(data["profiles"].items()):
            if not isinstance(raw, dict):
                continue
            consumed = raw.get("consumed_at") or raw.get("expires_at") or ""
            try:
                when = datetime.fromisoformat(str(consumed).replace("Z", "+00:00"))
            except ValueError:
                continue
            if when < cutoff:
                self._artifact(profile_id).unlink(missing_ok=True)
                data["profiles"].pop(profile_id, None)
                removed += 1
        if removed:
            self._save(data)
        return removed


def build_configured_profile(
    config, name: str, kind: str, *, rotate_secret: bool = False
) -> tuple[bytes, str]:
    """Build a profile payload from the live VPN config (no printing)."""
    from .vpn import WireGuardPeerStore, build_peer_conf, endpoint_for_client, lan_ip, server_public_key

    if kind not in PROFILE_KINDS:
        raise ProfileError(f"unknown profile kind: {kind}")
    if kind == "ikev2-psk-android":
        # Android's built-in client has no profile-import format. It also
        # cannot resolve the host's .local name in its VPN settings, so the
        # one-time sheet carries a literal LAN address or an explicitly
        # configured name the Android resolver can reach.
        endpoint = (config.vpn.android_endpoint or lan_ip() or "").strip()
        if not endpoint:
            raise ProfileError(
                "no LAN IPv4 address for the Android IKEv2 sheet"
            )
        if endpoint.lower().endswith(".local"):
            raise ProfileError(
                "Android cannot resolve .local; set vpn.android_endpoint to "
                "a literal LAN address or resolvable DNS name"
            )
    else:
        endpoint = endpoint_for_client(config, with_port=(kind == "wireguard"))
        if not endpoint:
            raise ProfileError(
                "no stable VPN endpoint; set vpn.endpoint_name to a LAN DNS/mDNS "
                "name first"
            )
    if kind in {"ikev2-psk", "ikev2-psk-android"}:
        if config.vpn.provider != "strongswan":
            raise ProfileError(
                f"{kind} profile requires vpn.provider=strongswan "
                "(restart wyrmd after changing VPN settings)"
            )
        if config.vpn.strongswan.eap_username:
            raise ProfileError(
                "per-device PSK profiles require PSK mode, not EAP"
            )
        # Per-device identity: the server learns this profile's PSK through a
        # root-owned swanctl secrets sync; revoke removes exactly this identity.
        if kind == "ikev2-psk-android":
            # The first Android sheet must not rotate a PSK that the operator
            # may already be testing manually. Reuse the existing identity;
            # only generate if it is missing/malformed, or when the caller
            # explicitly asks for a rotation.
            existing = ike_peers.load(config).get(name) or {}
            psk = str(existing.get("secret") or "")
            if rotate_secret or not ike_peers.SAFE_SECRET.fullmatch(psk):
                psk = secrets.token_urlsafe(32)
                try:
                    ike_peers.upsert(config, name, psk)
                except ike_peers.IkePeerError as exc:
                    raise ProfileError(str(exc)) from exc
        else:
            # Upserting the same name rotates that identity rather than
            # duplicating it.
            psk = secrets.token_urlsafe(32)
            try:
                ike_peers.upsert(config, name, psk)
            except ike_peers.IkePeerError as exc:
                raise ProfileError(str(exc)) from exc
        if kind == "ikev2-psk-android":
            return (
                ikev2_psk_android_sheet(
                    endpoint=endpoint, psk=psk, name=name
                ),
                endpoint,
            )
        ca_pem = None
        ca_path = config.vpn.strongswan.ca_file
        if ca_path:
            try:
                ca_pem = Path(ca_path).read_bytes()
            except OSError:
                ca_pem = None
        return (
            ikev2_psk_mobileconfig(
                endpoint=endpoint, psk=psk, name=name, ca_pem=ca_pem
            ),
            endpoint,
        )
    peer_store = WireGuardPeerStore(config.vpn.peer_dir, config.vpn.address)
    peer = peer_store.get(name)
    if peer is None:
        raise ProfileError(f"no WireGuard peer {name}")
    if not peer.active:
        raise ProfileError(f"WireGuard peer {name} is revoked")
    public_key = server_public_key(config)
    if not public_key:
        raise ProfileError("cannot read the WireGuard server key")
    conf = build_peer_conf(
        config, peer, public_key, endpoint=endpoint, full_tunnel=False
    )
    if conf is None:
        raise ProfileError(
            "peer has a client-generated key; no private key exists to embed"
        )
    return conf.encode("utf-8"), endpoint


def ikev2_psk_android_sheet(
    *, endpoint: str, psk: str, name: str
) -> bytes:
    """One-time Android setup sheet for the built-in IKEv2/IPsec PSK client.

    Android has no importable IKEv2 PSK profile format and its built-in VPN
    editor does not resolve .local names. The operator types these fields once;
    Oculi delivers the file directly, so the PSK is never printed or copied
    through chat.
    """
    if not endpoint:
        raise ProfileError("endpoint is required")
    if not psk:
        raise ProfileError("PSK is required")
    if not name:
        raise ProfileError("profile name is required")
    lines = [
        "Wyrmwood Android IKEv2/IPsec PSK",
        f"Server: {endpoint}",
        f"IPsec identifier: {name}",
        f"PSK: {psk}",
        "",
    ]
    return "\n".join(lines).encode("utf-8")


def ikev2_psk_mobileconfig(
    *,
    endpoint: str,
    psk: str,
    name: str,
    display_name: str = "Wyrmwood VPN",
    ca_pem: bytes | str | None = None,
) -> bytes:
    """Apple configuration profile for IKEv2/IPsec PSK (iOS/iPadOS/macOS).

    When ``ca_pem`` is supplied, the CA is embedded as a
    ``com.apple.security.root`` payload so one install carries both the VPN and
    the trust needed to validate it. iOS still asks the operator to enable full
    trust for a root installed this way unless it is pushed by MDM; embedding
    it saves a download, not the toggle.
    """
    if not endpoint:
        raise ProfileError("endpoint is required")
    if not psk:
        raise ProfileError("PSK is required")
    payload_uuid = str(uuid.uuid4()).upper()
    content_uuid = str(uuid.uuid4()).upper()
    contents = [
        {
            "PayloadType": "com.apple.vpn.managed",
            "PayloadVersion": 1,
            "PayloadIdentifier": f"local.wyrm.vpn.{content_uuid.lower()}",
            "PayloadUUID": content_uuid,
            "PayloadDisplayName": display_name,
            "UserDefinedName": display_name,
            "VPNType": "IKEv2",
            "IKEv2": {
                "RemoteAddress": endpoint,
                "RemoteIdentifier": endpoint,
                "LocalIdentifier": name,
                "AuthenticationMethod": "SharedSecret",
                "SharedSecret": psk.encode("utf-8"),
            },
        }
    ]
    if ca_pem is not None:
        try:
            pem = ca_pem.decode("ascii") if isinstance(ca_pem, bytes) else ca_pem
            ca_der = ssl.PEM_cert_to_DER_cert(pem)
        except (UnicodeDecodeError, ValueError) as exc:
            raise ProfileError(f"invalid CA certificate: {exc}") from exc
        contents.append(
            {
                "PayloadType": "com.apple.security.root",
                "PayloadVersion": 1,
                "PayloadIdentifier": f"local.wyrm.ca.{uuid.uuid4().hex}",
                "PayloadUUID": str(uuid.uuid4()).upper(),
                "PayloadDisplayName": "Wyrmwood Local CA",
                "PayloadCertificateFileName": "wyrmwood-ca.crt",
                "PayloadContent": ca_der,
            }
        )
    profile = {
        "PayloadType": "Configuration",
        "PayloadVersion": 1,
        "PayloadIdentifier": f"local.wyrm.profile.{payload_uuid.lower()}",
        "PayloadUUID": payload_uuid,
        "PayloadDisplayName": display_name,
        "PayloadOrganization": "Wyrmwood",
        "PayloadDescription": (
            "Wyrmwood IKEv2 VPN profile. Same-LAN only; offline-first."
        ),
        "PayloadContent": contents,
    }
    return plistlib.dumps(profile, fmt=plistlib.FMT_XML)
