"""One-time VPN client profile issuance.

A profile is a 0600 artifact (Apple IKEv2 mobileconfig or WireGuard config)
stored under ``state_dir/vpn-profiles/``. Metadata records identity, endpoint,
SHA-256 revision and expiry, never the secret. The artifact is delivered once
and removed; callers never print the PSK/private key.
"""
from __future__ import annotations

import hashlib
import json
import os
import plistlib
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

PROFILE_SCHEMA_VERSION = 1
DEFAULT_TTL_SECONDS = 24 * 3600
PROFILE_KINDS = ("ikev2-psk", "wireguard")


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
        tmp = self.metadata.with_name(self.metadata.name + ".tmp")
        tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.metadata)
        os.chmod(self.metadata, 0o600)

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
            revision=hashlib.sha256(payload).hexdigest(),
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

    def list(self) -> list[dict]:
        data = self._load()
        return [
            dict(raw)
            for raw in data["profiles"].values()
            if isinstance(raw, dict)
        ]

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


def ikev2_psk_mobileconfig(
    *, endpoint: str, psk: str, name: str, display_name: str = "Wyrmwood VPN"
) -> bytes:
    """Apple configuration profile for IKEv2/IPsec PSK (iOS/iPadOS/macOS)."""
    if not endpoint:
        raise ProfileError("endpoint is required")
    if not psk:
        raise ProfileError("PSK is required")
    payload_uuid = str(uuid.uuid4()).upper()
    content_uuid = str(uuid.uuid4()).upper()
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
        "PayloadContent": [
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
        ],
    }
    return plistlib.dumps(profile, fmt=plistlib.FMT_XML)
