from __future__ import annotations

import ipaddress
import json
import os
try:  # Windows has no pwd module; secret ownership falls back to the caller.
    import pwd
except ImportError:  # pragma: no cover - exercised on Windows CI
    pwd = None
import re
import stat
import tempfile
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .platform import paths as platform_paths
from .iface import IFACE_PATTERN, valid_interface_name

DEFAULT_CONFIG_PATH = str(platform_paths.config_path())


def default_config_path() -> str:
    """Config path, honouring WYRM_CONFIG for non-root/alternate deployments."""
    import os

    return os.environ.get("WYRM_CONFIG") or DEFAULT_CONFIG_PATH
DEFAULT_SPOOL_DIR = str(platform_paths.spool_dir())
DEFAULT_ALERT_FILE = str(platform_paths.alert_file())
DEFAULT_STATE_DIR = str(platform_paths.state_dir())
DEFAULT_LOG_DIR = str(platform_paths.log_dir())
DEFAULT_MIRROR_SPOOL_DIR = str(platform_paths.mirror_spool_dir())
CONFIG_SCHEMA_VERSION = 2
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}\.?$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?$"
)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _is_http_url(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    parsed = urlparse(value)
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


def _is_host_port(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    try:
        host, port = value.rsplit(":", 1)
    except ValueError:
        return False
    return bool(host) and port.isdigit() and 1 <= int(port) <= 65535


def _allowed_secret_owner(uid: int) -> bool:
    allowed = {0, os.geteuid() if hasattr(os, "geteuid") else 0}
    if pwd is not None:
        try:
            allowed.add(pwd.getpwnam("wyrm").pw_uid)
        except KeyError:
            pass
    return uid in allowed


def _check_secret_file(errors: list[str], label: str, value: Any) -> None:
    """Validate a path-only secret without echoing the path or contents."""
    if not isinstance(value, str) or not value:
        errors.append(f"{label} must be a non-empty path")
        return
    path = Path(value)
    if ".." in path.parts:
        errors.append(f"{label} must not contain '..'")
        return
    if not path.is_absolute():
        errors.append(f"{label} must be an absolute path")
        return
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        errors.append(f"{label} does not exist")
        return
    except OSError:
        errors.append(f"{label} cannot be inspected")
        return
    if stat.S_ISLNK(st.st_mode):
        errors.append(f"{label} must not be a symlink")
        return
    if not stat.S_ISREG(st.st_mode):
        errors.append(f"{label} must be a regular file")
        return
    mode = stat.S_IMODE(st.st_mode)
    if mode & 0o077:
        errors.append(f"{label} must not be group/world accessible")
    if not _allowed_secret_owner(st.st_uid):
        errors.append(f"{label} has an unexpected owner")


def _known(cls: type, data: dict[str, Any]) -> dict[str, Any]:
    allowed = {f.name for f in fields(cls)}
    return {k: v for k, v in data.items() if k in allowed}


def _unknown_keys(cls: type, data: dict[str, Any]) -> list[str]:
    allowed = {f.name for f in fields(cls)}
    return [str(k) for k in data if k not in allowed]


@dataclass
class CaptureConfig:
    rotate_seconds: int = 300
    snaplen: int = 0
    settle_seconds: int = 8
    # Optional multi-adapter support. Empty = use Config.interface only.
    interfaces: list[str] = field(default_factory=list)
    # Optional channel hopping. Empty = stay on Config.channel.
    hop_channels: list[int] = field(default_factory=list)
    hop_seconds: int = 5
    # Per-interface hop plans. An interface listed here with an empty list is a
    # fixed-channel sentinel (stays on Config.channel); a non-empty list is its
    # own hop plan. Interfaces not listed use hop_channels.
    channel_plans: dict[str, list[int]] = field(default_factory=dict)
    # Re-tune a 2.4 GHz monitor to the active uplink's channel. This keeps the
    # sensor on the BSSID the host is actually using after a roam.
    follow_uplink: bool = False
    # tcpdump ring buffer in KiB. 128 MiB prevents kernel drops at 10k pps;
    # net.core.rmem_max must be at least as large (packaged sysctl).
    buffer_kib: int = 131072


@dataclass
class DetectionConfig:
    window_seconds: int = 10
    deauth_threshold: int = 10
    disassoc_threshold: int = 10
    assoc_threshold: int = 20
    auth_threshold: int = 20
    probe_threshold: int = 50
    beacon_threshold: int = 50
    beacon_bssid_threshold: int = 100
    deauth_slow_threshold: int = 12
    emit_single: bool = False
    require_pmf: bool = False
    rogue_ap_allowlist: list[str] = field(default_factory=list)
    # Separate enable flags: the BSSID allowlist is also the legitimate-BSSID
    # check for EVIL_TWIN, so it must be populated even when ROGUE_AP is off.
    detect_rogue_ap: bool = True
    # Opt-in detections (M8): all off by default except the SSID allowlist
    # gate, which is inert while the list is empty.
    rogue_ssid_allowlist: list[str] = field(default_factory=list)
    detect_evil_twin: bool = True
    # Maximum Levenshtein distance for lookalike-SSID matching (0 = exact only).
    evil_twin_lookalike_distance: int = 1
    # Adjacent-BSSID suppression for EVIL_TWIN: a candidate BSSID whose last
    # octet is within this distance of an allowlisted BSSID on the same NIC
    # (same first five octets) is treated as the router's other band. 0 = off.
    evil_twin_adjacent_octet_span: int = 4
    detect_karma: bool = False
    detect_multichannel: bool = False
    detect_pmf_downgrade: bool = False
    detect_malformed_ie: bool = False
    # Structured, low-severity anomalies (truncated/oversized IEs, malformed
    # RSN/WPS). Off by default: they are noisy on hostile captures.
    detect_weird: bool = False
    # M8 roadmap detections.
    detect_wps: bool = False
    wps_threshold: int = 10
    detect_csa: bool = False
    detect_mac_rotation: bool = False
    mac_rotation_threshold: int = 8
    # M8 layer-4 detections (device timelines, audit §2.2 layer 4).
    detect_fingerprint_change: bool = False
    detect_signal_deviation: bool = False
    signal_deviation_db: int = 20
    detect_security_downgrade: bool = False
    # IE-value fingerprinting: these IE IDs contribute their full payload to
    # the beacon fingerprint (all other IEs contribute their ID only).
    fingerprint_ie_ids: list[int] = field(default_factory=lambda: [48, 50, 74])
    # OUI rules: an allowlisted SSID beaconed by a BSSID whose vendor is not
    # in allowed_vendors is a VENDOR_MISMATCH (evil twin on foreign hardware).
    detect_vendor_mismatch: bool = False
    allowed_vendors: list[str] = field(default_factory=list)
    # Optional IEEE OUI database (oui.txt) for vendor classification; the
    # built-in curated table is used when this is unset.
    oui_file: str | None = None
    # Client kick-loop detection: a client that repeatedly associates and is
    # deauthenticated/disassociated within the window (classic deauth-kick).
    detect_kick_loop: bool = False
    kick_loop_threshold: int = 3
    # RF-layer DoS: RTS/CTS floods and forged long NAV durations in control
    # frames. Opt-in: needs control frames in the capture and is noisy on
    # busy channels.
    detect_rf_dos: bool = False
    rf_dos_threshold: int = 50
    nav_duration_threshold: int = 10_000
    nav_abuse_threshold: int = 5
    # Forged-deauth heuristic: a deauth sent by the BSSID whose 802.11
    # sequence number is behind the AP's own recent counter suggests a
    # spoofed source. Off by default: heuristic and capture-order sensitive.
    detect_forged_deauth: bool = False
    # Statistical behavioral baselines: learn per-pass management-frame rates
    # per BSSID/source MAC and time-of-day bucket, then alert when a bucket
    # deviates far from its learned mean. Off by default; state is bounded.
    detect_behavioral_baselines: bool = False
    baseline_threshold_z: float = 4.0
    baseline_min_observations: int = 30
    baseline_buckets: int = 6
    baseline_max_entries: int = 50000
    # A frame heard by two monitor radios yields one alert per radio. The
    # watchdog suppresses the duplicate when the same alert arrives from a
    # different interface within this many seconds of the alert's event time.
    # Zero disables the cross-radio layer; same-interface repeats are owned by
    # the detector and are never suppressed here.
    cross_radio_dedupe_seconds: float = 2.0


@dataclass
class RFConfig:
    """Aggregate RF anomaly producer (wyrm-rf), disabled by default."""

    enabled: bool = False
    window_seconds: int = 60
    baseline_windows: int = 15
    min_baseline_frames: int = 100
    visibility_drop_pct: int = 80
    noise_delta_db: int = 15
    congestion_frames: int = 2000
    rate_limit_seconds: int = 60


@dataclass
class NidsConfig:
    """Suricata/Zeek log tailing producer (wyrm-nids / wyrm-nsm), off by default."""

    enabled: bool = False
    suricata_eve_paths: list[str] = field(default_factory=list)
    zeek_log_dir: str = ""
    include_flows: bool = False
    max_events_per_pass: int = 200
    offset_file: str | None = None


@dataclass
class RetentionConfig:
    pcap_days: int = 7
    alert_days: int = 30
    # Terminal outbox rows (accepted/duplicate) and dead/blocked rows have
    # separate ages; pending/inflight rows are never pruned by age but are
    # capped by outbox_max_pending (oldest pending rows are promoted to dead
    # letters and counted in dropped_total rather than silently dropped).
    outbox_days: int = 30
    dead_letter_days: int = 90
    outbox_max_rows: int = 100000
    outbox_max_pending: int = 100000
    outbox_replay_max_days: int = 90
    # The watcher state file is bounded by both age and peer count.
    watcher_state_days: int = 30
    watcher_state_max_peers: int = 1000
    # The device-timeline store is bounded by age and device count.
    devices_days: int = 30
    devices_max: int = 10000
    # Mirror (AP mirror-port / SPAN) pcaps, separate from the radio spool.
    mirror_days: int = 7
    mirror_max_gb: int = 20


@dataclass
class OutputConfig:
    """Optional alert sinks. Local JSONL is always written by the watchdog."""

    eve_file: str | None = None
    webhook_url: str | None = None
    webhook_timeout: float = 5.0
    syslog_address: str | None = None
    syslog_port: int = 514
    syslog_protocol: str = "udp"  # udp | tcp | tls
    syslog_ca: str | None = None
    syslog_verify_tls: bool = True
    elastic_url: str | None = None
    elastic_index: str = "wyrm-alerts"
    elastic_api_key: str | None = None
    oculi_url: str | None = None
    oculi_token: str | None = None
    # 0600 file holding the ingest token; preferred over an inline token.
    oculi_token_file: str | None = None
    oculi_source: str = "wyrm-ids"
    oculi_verify_tls: bool = True
    oculi_ca: str | None = None
    oculi_ca_sha256: str | None = None
    oculi_cert: str | None = None
    oculi_key: str | None = None
    oculi_host: str | None = None
    # Stable sensor identity for enterprise multi-sensor deployments
    # (Oculi requirement): a name like sensor-wifi-01, never an IP, and
    # never the same label for two capture roles on one box.
    sensor_id: str | None = None


@dataclass
class StrongSwanConfig:
    connection: str = "wyrm"
    config_dir: str = "/etc/swanctl/conf.d"
    remote_gateway: str | None = None
    # charon file log the watch command tails for IKE/CHILD_SA events.
    # Debian/Kali default; syslog-only setups may leave this empty (the
    # watcher then emits nothing rather than erroring).
    log_file: str = "/var/log/charon.log"
    local_ts: list[str] = field(default_factory=list)
    remote_ts: list[str] = field(default_factory=list)
    certificate_file: str | None = None
    ca_file: str | None = None
    private_key_file: str | None = None
    psk_file: str | None = None
    # Per-device PSK road-warrior mode: profiles carry unique identities;
    # no global PSK/file is required.
    per_device_psk: bool = False
    # Sealed at rest via systemd-creds; the credential name is resolved at
    # apply time from $CREDENTIALS_DIRECTORY (see vpn.py).
    psk_credential: str | None = None
    ike_proposal: str = "aes256-sha256-modp2048"
    esp_proposal: str = "aes256-sha256-modp2048"
    # Road-warrior mode for phones WITHOUT an app: EAP-MSCHAPv2 with a
    # username/password typed into the phone's built-in VPN settings.
    # The server authenticates with certificate_file; the password lives in
    # a 0600 file and is rendered into a wyrm-managed 0600 secrets conf.
    eap_username: str | None = None
    eap_password_file: str | None = None
    # Virtual-IP pool handed to road-warrior clients (phone gets an address
    # from this subnet when it connects).
    eap_pool: str = "10.10.0.0/24"
    # Route-based mode: assign this XFRM interface ID to road-warrior
    # children and create an xfrmi<id> netdev, so Suricata can watch the
    # decrypted tunnel as a real interface. Null = policy-based (no
    # interface; traffic is only visible post-NAT on the uplink).
    xfrm_if_id: int | None = None


@dataclass
class VpnConfig:
    enabled: bool = False
    provider: str = "wireguard"
    interface: str = "wg0"
    listen_port: int = 42069
    address: str = "10.8.0.1/24"
    private_key_file: str = "/etc/wireguard/wg0.key"
    peer_dir: str = "/etc/wireguard/peers"
    public_endpoint: str | None = None
    # Stable name clients dial instead of a LAN IP. A LAN change must never
    # invalidate an issued profile; resolve this name to the current address
    # (DNS, mDNS or the Oculi endpoint record).
    endpoint_name: str | None = None
    # Android's built-in IKEv2 editor does not resolve .local names. Set this
    # to a literal LAN address or a DNS name the Android resolver can reach;
    # when unset, the current LAN IPv4 is used for one-time Android sheets.
    android_endpoint: str | None = None
    endpoint_mode: str = "lan"  # lan | public (relay is not implemented)
    # WiFi-native full-L7 path: when set, this is the tunnel interface a
    # Suricata instance watches (traffic lands decrypted on the concentrator);
    # doctor and health verify the interface and Suricata attachment.
    suricata_interface: str | None = None
    # Opt-in routing for tunnel clients: enables ip_forward and masquerades
    # the VPN subnets (WireGuard network + IKEv2 pool) so phones reach the
    # internet through the concentrator. Off by default: never touches
    # forwarding/NAT unless explicitly requested.
    nat: bool = False
    strongswan: StrongSwanConfig = field(default_factory=StrongSwanConfig)


@dataclass
class UplinkConfig:
    """Outbound WireGuard/OpenVPN uplink (disabled by default)."""

    enabled: bool = False
    interface: str = "wyrmup0"
    fwmark: int = 0x574D
    route_table: int = 51820
    rule_priority: int = 1000
    handshake_timeout: int = 180
    nft_table: str = "wyrmuplink"
    kill_switch: bool = False
    # Opt-in resolver policy: "unchanged" preserves the host resolver;
    # "tunnel" points the host resolver at upstream-routed servers and makes
    # the nft output chain reject non-tunnel DNS/DoT.
    dns_policy: str = "unchanged"
    dns_servers: list[str] = field(default_factory=list)


@dataclass
class HoneypotListenerConfig:
    name: str = ""
    service: str = "generic-tcp"
    bind: str = "127.0.0.1"
    port: int = 0
    protocol: str = "tcp"
    read_timeout_s: int = 5
    max_connections: int = 32


@dataclass
class HoneypotConfig:
    enabled: bool = False
    deployment_profile: str = "host"
    host_deployment_confirmed: bool = False
    allowed_bind_addresses: list[str] = field(default_factory=list)
    allowed_ports: list[int] = field(default_factory=list)
    listeners: list[HoneypotListenerConfig] = field(default_factory=list)


@dataclass
class LocationConfig:
    """Multi-sensor trilateration parameters.

    Sensors export per-BSSID signal observations; `wyrm location solve`
    combines observations from several sensor files with these parameters.
    Coordinates are local metres; a sensor without coordinates exports data
    but cannot be used as an anchor.
    """

    p0_dbm: int = -40  # received power at 1 m (calibration constant)
    path_loss_n: float = 2.5  # log-distance path-loss exponent
    sensors: list[dict] = field(default_factory=list)


@dataclass
class MirrorConfig:
    """AP mirror-port / SPAN capture (full L7 visibility, opt-in).

    When enabled, the supervisor captures the mirrored Ethernet feed to a
    separate spool (never parsed by the 802.11 detector). Suricata remains
    the recommended live detector on the same interface; Wyrmwood owns
    capture, health, retention and supervision of the mirror path.
    """

    enabled: bool = False
    interface: str = ""
    spool_dir: str = DEFAULT_MIRROR_SPOOL_DIR
    rotate_seconds: int = 300
    settle_seconds: int = 8
    snaplen: int = 0


@dataclass
class ControlConfig:
    """Local authenticated profile API. Loopback by default, no public ingress."""

    enabled: bool = False
    bind: str = "127.0.0.1"
    port: int = 6666
    token: str | None = None
    # Alternative to inline token: a path readable by the wyrm-control group
    # only, so the packet-parsing wyrm children (group wyrm) cannot read it.
    token_file: str | None = None
    # Required for a non-loopback bind: the API carries a bearer token and
    # one-time profile artifacts (PSK / private key).
    tls_cert: str | None = None
    tls_key: str | None = None


@dataclass
class FleetConfig:
    """Signed fleet config-agent. Oculi owns fleet state; Wyrm caches/offline."""

    enabled: bool = False
    manager_url: str | None = None
    sensor_id: str | None = None
    token: str | None = None
    token_file: str | None = None
    public_key: str | None = None
    public_key_file: str | None = None
    interval_seconds: int = 60
    timeout_seconds: int = 10
    ca_file: str | None = None
    verify_tls: bool = True


@dataclass
class ResponseConfig:
    """Opt-in active response. Never automatic: disabled and dry-run by default."""

    enabled: bool = False
    dry_run: bool = True
    min_severity: str = "high"
    block_seconds: int = 3600
    max_actions_per_minute: int = 3
    allowlist: list[str] = field(default_factory=list)
    alert_types: list[str] = field(
        default_factory=lambda: ["DEAUTH_FLOOD", "EVIL_TWIN", "ROGUE_AP"]
    )


@dataclass
class CanaryConfig:
    """Tripwire artifacts and their local callback listener."""

    enabled: bool = False
    bind: str = "127.0.0.1"
    http_port: int = 2345
    dns_port: int = 2468
    zone: str = "canary.lan"
    allow_lan: bool = False
    rate_limit_per_minute: int = 30
    max_tokens: int = 1000


@dataclass
class Config:
    schema_version: int = CONFIG_SCHEMA_VERSION
    interface: str = "wlan1"
    channel: int | None = 6
    spool_dir: str = DEFAULT_SPOOL_DIR
    alert_file: str = DEFAULT_ALERT_FILE
    state_dir: str = DEFAULT_STATE_DIR
    log_dir: str = DEFAULT_LOG_DIR
    capture: CaptureConfig = field(default_factory=CaptureConfig)
    detection: DetectionConfig = field(default_factory=DetectionConfig)
    rf: RFConfig = field(default_factory=RFConfig)
    nids: NidsConfig = field(default_factory=NidsConfig)
    retention: RetentionConfig = field(default_factory=RetentionConfig)
    outputs: OutputConfig = field(default_factory=OutputConfig)
    vpn: VpnConfig = field(default_factory=VpnConfig)
    uplink: UplinkConfig = field(default_factory=UplinkConfig)
    honeypot: HoneypotConfig = field(default_factory=HoneypotConfig)
    location: LocationConfig = field(default_factory=LocationConfig)
    mirror: MirrorConfig = field(default_factory=MirrorConfig)
    control: ControlConfig = field(default_factory=ControlConfig)
    fleet: FleetConfig = field(default_factory=FleetConfig)
    response: ResponseConfig = field(default_factory=ResponseConfig)
    canary: CanaryConfig = field(default_factory=CanaryConfig)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Config":
        if not isinstance(data, dict):
            raise ValueError("config must be a JSON object")
        raw_version = data.get("schema_version", CONFIG_SCHEMA_VERSION)
        if not _is_int(raw_version) or raw_version < 1:
            raise ValueError("schema_version must be a positive integer")
        if raw_version > CONFIG_SCHEMA_VERSION:
            raise ValueError(
                f"config schema {raw_version} is newer than supported "
                f"{CONFIG_SCHEMA_VERSION}"
            )
        if raw_version < CONFIG_SCHEMA_VERSION:
            raise ValueError(
                f"config schema {raw_version} is no longer supported; back it "
                f"up and run `sudo wyrm config-migrate` (this build needs "
                f"schema {CONFIG_SCHEMA_VERSION})"
            )
        # Reject unknown keys loudly: a misspelled section or key would
        # otherwise silently fall back to defaults (audit W-4).
        unknown: list[str] = []
        top_allowed = {f.name for f in fields(cls)} | {"schema_version"}
        unknown.extend(f"config.{k}" for k in data if k not in top_allowed)
        for section, datacls in (
            ("capture", CaptureConfig),
            ("detection", DetectionConfig),
            ("rf", RFConfig),
            ("nids", NidsConfig),
            ("retention", RetentionConfig),
            ("outputs", OutputConfig),
            ("control", ControlConfig),
            ("fleet", FleetConfig),
            ("response", ResponseConfig),
            ("canary", CanaryConfig),
            ("uplink", UplinkConfig),
        ):
            raw = data.get(section, {})
            if isinstance(raw, dict):
                unknown.extend(
                    f"{section}.{k}" for k in _unknown_keys(datacls, raw)
                )
        raw_vpn = data.get("vpn", {})
        if isinstance(raw_vpn, dict):
            raw_ss = raw_vpn.get("strongswan", {})
            if isinstance(raw_ss, dict):
                inline_secrets = {
                    "psk",
                    "password",
                    "private_key",
                    "secret",
                    "credentials",
                    "auth_token",
                }
                bad_inline = inline_secrets.intersection(raw_ss)
                if bad_inline:
                    raise ValueError(
                        "vpn.strongswan must use secret file paths, not inline "
                        + ", ".join(sorted(bad_inline))
                    )
            unknown.extend(
                f"vpn.{k}" for k in _unknown_keys(VpnConfig, raw_vpn) if k != "strongswan"
            )
            if isinstance(raw_ss, dict):
                unknown.extend(
                    f"vpn.strongswan.{k}" for k in _unknown_keys(StrongSwanConfig, raw_ss)
                )
        raw_uplink = data.get("uplink", {})
        if not isinstance(raw_uplink, dict):
            raise ValueError("uplink must be a JSON object")
        raw_hp = data.get("honeypot", {})
        if isinstance(raw_hp, dict):
            unknown.extend(
                f"honeypot.{k}"
                for k in _unknown_keys(HoneypotConfig, raw_hp)
                if k != "listeners"
            )
            raw_listeners = raw_hp.get("listeners", [])
            if isinstance(raw_listeners, list):
                for index, item in enumerate(raw_listeners):
                    if isinstance(item, dict):
                        unknown.extend(
                            f"honeypot.listeners[{index}].{k}"
                            for k in _unknown_keys(HoneypotListenerConfig, item)
                        )
        if unknown:
            raise ValueError(
                "unknown config key(s): " + ", ".join(sorted(set(unknown)))
            )
        top = {
            k: v
            for k, v in data.items()
            if k
            not in {
                "schema_version",
                "capture",
                "detection",
                "rf",
                "nids",
                "retention",
                "outputs",
                "vpn",
                "honeypot",
                "location",
                "mirror",
                "control",
                "fleet",
                "response",
                "canary",
                "uplink",
            }
        }
        hp_data = data.get("honeypot", {})
        if not isinstance(hp_data, dict):
            raise ValueError("honeypot must be a JSON object")
        raw_listeners = hp_data.get("listeners", [])
        if not isinstance(raw_listeners, list):
            raise ValueError("honeypot.listeners must be a list")
        listeners = [
            HoneypotListenerConfig(
                **_known(HoneypotListenerConfig, item)
            )
            for item in raw_listeners
            if isinstance(item, dict)
        ]
        honeypot = HoneypotConfig(
            **{
                k: v
                for k, v in _known(HoneypotConfig, hp_data).items()
                if k != "listeners"
            },
            listeners=listeners,
        )
        raw_vpn = data.get("vpn", {})
        if not isinstance(raw_vpn, dict):
            raise ValueError("vpn must be a JSON object")
        raw_strongswan = raw_vpn.get("strongswan", {})
        if not isinstance(raw_strongswan, dict):
            raise ValueError("vpn.strongswan must be a JSON object")
        raw_nids = data.get("nids", {})
        if not isinstance(raw_nids, dict):
            raise ValueError("nids must be a JSON object")
        strongswan = StrongSwanConfig(
            **_known(StrongSwanConfig, raw_strongswan)
        )
        vpn = VpnConfig(
            **{
                k: v
                for k, v in _known(VpnConfig, raw_vpn).items()
                if k != "strongswan"
            },
            strongswan=strongswan,
        )
        return cls(
            **_known(cls, top),
            schema_version=CONFIG_SCHEMA_VERSION,
            capture=CaptureConfig(**_known(CaptureConfig, data.get("capture", {}))),
            detection=DetectionConfig(**_known(DetectionConfig, data.get("detection", {}))),
            rf=RFConfig(**_known(RFConfig, data.get("rf", {}))),
            nids=NidsConfig(**_known(NidsConfig, raw_nids)),
            retention=RetentionConfig(**_known(RetentionConfig, data.get("retention", {}))),
            outputs=OutputConfig(**_known(OutputConfig, data.get("outputs", {}))),
            vpn=vpn,
            uplink=UplinkConfig(**_known(UplinkConfig, data.get("uplink", {}))),
            honeypot=honeypot,
            location=LocationConfig(**_known(LocationConfig, data.get("location", {}))),
            mirror=MirrorConfig(**_known(MirrorConfig, data.get("mirror", {}))),
            control=ControlConfig(**_known(ControlConfig, data.get("control", {}))),
            fleet=FleetConfig(**_known(FleetConfig, data.get("fleet", {}))),
            response=ResponseConfig(
                **_known(ResponseConfig, data.get("response", {}))
            ),
            canary=CanaryConfig(**_known(CanaryConfig, data.get("canary", {}))),
        )

    def validate(self) -> None:
        """Reject configs that can break capture or cause alert floods."""
        errors: list[str] = []

        def check(condition: bool, message: str) -> None:
            if not condition:
                errors.append(message)

        check(
            self.schema_version == CONFIG_SCHEMA_VERSION,
            f"schema_version must be {CONFIG_SCHEMA_VERSION}",
        )
        check(
            valid_interface_name(self.interface),
            f"interface must match {IFACE_PATTERN}",
        )
        check(
            self.channel is None
            or (_is_int(self.channel) and 1 <= self.channel <= 233),
            "channel must be null or an integer 1..233",
        )
        check(isinstance(self.spool_dir, str) and bool(self.spool_dir), "spool_dir is required")
        check(isinstance(self.alert_file, str) and bool(self.alert_file), "alert_file is required")

        cap = self.capture
        check(
            isinstance(cap.interfaces, list)
            and all(valid_interface_name(i) for i in cap.interfaces),
            "capture.interfaces must be a list of interface names",
        )
        check(
            _is_int(cap.rotate_seconds) and 1 <= cap.rotate_seconds <= 86400,
            "capture.rotate_seconds must be 1..86400",
        )
        check(
            _is_int(cap.settle_seconds) and 0 <= cap.settle_seconds <= 3600,
            "capture.settle_seconds must be 0..3600",
        )
        check(
            _is_int(cap.hop_seconds) and 1 <= cap.hop_seconds <= 3600,
            "capture.hop_seconds must be 1..3600",
        )
        check(
            isinstance(cap.hop_channels, list)
            and all(_is_int(c) and 1 <= c <= 233 for c in cap.hop_channels),
            "capture.hop_channels must be a list of channels 1..233",
        )
        check(
            isinstance(cap.follow_uplink, bool),
            "capture.follow_uplink must be true or false",
        )
        check(
            _is_int(cap.buffer_kib) and 1024 <= cap.buffer_kib <= 1048576,
            "capture.buffer_kib must be 1024..1048576",
        )
        check(
            isinstance(cap.channel_plans, dict),
            "capture.channel_plans must be an object",
        )
        if isinstance(cap.channel_plans, dict):
            for iface, plan in cap.channel_plans.items():
                label = f"capture.channel_plans[{iface!r}]"
                check(
                    valid_interface_name(iface),
                    f"{label} interface must match {IFACE_PATTERN}",
                )
                check(
                    isinstance(plan, list)
                    and all(_is_int(c) and 1 <= c <= 233 for c in plan),
                    f"{label} must be a list of channels 1..233",
                )

        det = self.detection
        check(
            _is_int(det.window_seconds) and 1 <= det.window_seconds <= 3600,
            "detection.window_seconds must be 1..3600",
        )
        for name in (
            "deauth_threshold",
            "disassoc_threshold",
            "assoc_threshold",
            "auth_threshold",
            "probe_threshold",
            "beacon_threshold",
            "beacon_bssid_threshold",
            "deauth_slow_threshold",
        ):
            value = getattr(det, name)
            check(
                _is_int(value) and 1 <= value <= 1_000_000,
                f"detection.{name} must be 1..1000000",
            )
        check(isinstance(det.emit_single, bool), "detection.emit_single must be boolean")
        check(isinstance(det.require_pmf, bool), "detection.require_pmf must be boolean")
        check(
            isinstance(det.rogue_ap_allowlist, list)
            and all(isinstance(m, str) for m in det.rogue_ap_allowlist),
            "detection.rogue_ap_allowlist must be a list of MAC strings",
        )
        check(
            isinstance(det.rogue_ssid_allowlist, list)
            and all(isinstance(s, str) and s for s in det.rogue_ssid_allowlist),
            "detection.rogue_ssid_allowlist must be a list of non-empty SSID strings",
        )
        for name in (
            "detect_rogue_ap",
            "detect_evil_twin",
            "detect_karma",
            "detect_multichannel",
            "detect_pmf_downgrade",
            "detect_malformed_ie",
            "detect_weird",
            "detect_wps",
            "detect_csa",
            "detect_mac_rotation",
            "detect_fingerprint_change",
            "detect_signal_deviation",
            "detect_security_downgrade",
            "detect_behavioral_baselines",
        ):
            check(
                isinstance(getattr(det, name), bool),
                f"detection.{name} must be boolean",
            )
        check(
            _is_int(det.signal_deviation_db) and 1 <= det.signal_deviation_db <= 80,
            "detection.signal_deviation_db must be 1..80",
        )
        check(
            _is_int(det.evil_twin_lookalike_distance)
            and 0 <= det.evil_twin_lookalike_distance <= 3,
            "detection.evil_twin_lookalike_distance must be 0..3",
        )
        check(isinstance(det.detect_vendor_mismatch, bool), "detection.detect_vendor_mismatch must be boolean")
        check(
            isinstance(det.fingerprint_ie_ids, list)
            and all(_is_int(i) and 0 <= i <= 255 for i in det.fingerprint_ie_ids),
            "detection.fingerprint_ie_ids must be a list of IE ids 0..255",
        )
        check(
            isinstance(det.allowed_vendors, list)
            and all(isinstance(v, str) and v for v in det.allowed_vendors),
            "detection.allowed_vendors must be a list of non-empty vendor names",
        )
        check(
            det.oui_file is None or isinstance(det.oui_file, str),
            "detection.oui_file must be a string or null",
        )
        check(isinstance(det.detect_kick_loop, bool), "detection.detect_kick_loop must be boolean")
        check(
            _is_int(det.kick_loop_threshold) and 1 <= det.kick_loop_threshold <= 1_000_000,
            "detection.kick_loop_threshold must be 1..1000000",
        )
        check(
            _is_int(det.wps_threshold) and 1 <= det.wps_threshold <= 1_000_000,
            "detection.wps_threshold must be 1..1000000",
        )
        check(
            _is_int(det.mac_rotation_threshold)
            and 2 <= det.mac_rotation_threshold <= 1_000_000,
            "detection.mac_rotation_threshold must be 2..1000000",
        )
        check(
            _is_number(det.baseline_threshold_z)
            and 1.0 <= det.baseline_threshold_z <= 20.0,
            "detection.baseline_threshold_z must be 1..20",
        )
        check(
            _is_int(det.baseline_min_observations)
            and det.baseline_min_observations >= 5,
            "detection.baseline_min_observations must be >= 5",
        )
        check(
            _is_int(det.baseline_buckets) and 1 <= det.baseline_buckets <= 48,
            "detection.baseline_buckets must be 1..48",
        )
        check(
            _is_int(det.baseline_max_entries) and det.baseline_max_entries >= 1,
            "detection.baseline_max_entries must be a positive integer",
        )
        check(
            _is_number(det.cross_radio_dedupe_seconds)
            and 0 <= det.cross_radio_dedupe_seconds <= 60,
            "detection.cross_radio_dedupe_seconds must be 0..60",
        )

        rf = self.rf
        check(isinstance(rf.enabled, bool), "rf.enabled must be boolean")
        check(
            _is_int(rf.window_seconds) and 1 <= rf.window_seconds <= 3600,
            "rf.window_seconds must be 1..3600",
        )
        check(
            _is_int(rf.baseline_windows) and 1 <= rf.baseline_windows <= 1440,
            "rf.baseline_windows must be 1..1440",
        )
        check(
            _is_int(rf.min_baseline_frames)
            and 1 <= rf.min_baseline_frames <= 1_000_000,
            "rf.min_baseline_frames must be 1..1000000",
        )
        check(
            _is_int(rf.visibility_drop_pct)
            and 1 <= rf.visibility_drop_pct <= 100,
            "rf.visibility_drop_pct must be 1..100",
        )
        check(
            _is_int(rf.noise_delta_db) and 1 <= rf.noise_delta_db <= 80,
            "rf.noise_delta_db must be 1..80",
        )
        check(
            _is_int(rf.congestion_frames)
            and 1 <= rf.congestion_frames <= 1_000_000,
            "rf.congestion_frames must be 1..1000000",
        )
        check(
            _is_int(rf.rate_limit_seconds)
            and 1 <= rf.rate_limit_seconds <= 86400,
            "rf.rate_limit_seconds must be 1..86400",
        )

        nids = self.nids
        check(isinstance(nids.enabled, bool), "nids.enabled must be boolean")
        check(
            isinstance(nids.include_flows, bool),
            "nids.include_flows must be boolean",
        )
        check(
            isinstance(nids.suricata_eve_paths, list)
            and all(isinstance(path, str) and path for path in nids.suricata_eve_paths),
            "nids.suricata_eve_paths must be a list of non-empty path strings",
        )
        if isinstance(nids.suricata_eve_paths, list):
            for index, path_value in enumerate(nids.suricata_eve_paths):
                if isinstance(path_value, str):
                    check(
                        ".." not in Path(path_value).parts,
                        f"nids.suricata_eve_paths[{index}] must not contain '..'",
                    )
        check(
            isinstance(nids.zeek_log_dir, str),
            "nids.zeek_log_dir must be a string",
        )
        if isinstance(nids.zeek_log_dir, str):
            check(
                ".." not in Path(nids.zeek_log_dir).parts,
                "nids.zeek_log_dir must not contain '..'",
            )
        check(
            nids.offset_file is None
            or (
                isinstance(nids.offset_file, str)
                and bool(nids.offset_file)
                and ".." not in Path(nids.offset_file).parts
            ),
            "nids.offset_file must be a path without '..' or null",
        )
        check(
            _is_int(nids.max_events_per_pass) and nids.max_events_per_pass >= 0,
            "nids.max_events_per_pass must be a non-negative integer",
        )
        if nids.enabled:
            zeek_dir = nids.zeek_log_dir if isinstance(nids.zeek_log_dir, str) else ""
            check(
                bool(nids.suricata_eve_paths) or bool(zeek_dir.strip()),
                "nids.enabled requires at least one of "
                "nids.suricata_eve_paths or nids.zeek_log_dir",
            )

        ret = self.retention
        check(_is_int(ret.pcap_days) and 0 <= ret.pcap_days <= 3650, "retention.pcap_days must be 0..3650")
        check(_is_int(ret.alert_days) and 0 <= ret.alert_days <= 3650, "retention.alert_days must be 0..3650")
        check(
            _is_int(ret.mirror_days) and 0 <= ret.mirror_days <= 3650,
            "retention.mirror_days must be 0..3650",
        )
        check(
            _is_int(ret.mirror_max_gb) and 0 <= ret.mirror_max_gb <= 10000,
            "retention.mirror_max_gb must be 0..10000",
        )
        check(
            _is_int(ret.outbox_days) and 1 <= ret.outbox_days <= 3650,
            "retention.outbox_days must be 1..3650",
        )
        check(
            _is_int(ret.dead_letter_days) and 1 <= ret.dead_letter_days <= 3650,
            "retention.dead_letter_days must be 1..3650",
        )
        check(
            _is_int(ret.outbox_max_rows) and 100 <= ret.outbox_max_rows <= 10_000_000,
            "retention.outbox_max_rows must be 100..10000000",
        )
        check(
            _is_int(ret.outbox_max_pending)
            and 1000 <= ret.outbox_max_pending <= 10_000_000,
            "retention.outbox_max_pending must be 1000..10000000",
        )
        check(
            _is_int(ret.outbox_replay_max_days)
            and 1 <= ret.outbox_replay_max_days <= 3650,
            "retention.outbox_replay_max_days must be 1..3650",
        )
        check(
            _is_int(ret.watcher_state_days) and 1 <= ret.watcher_state_days <= 3650,
            "retention.watcher_state_days must be 1..3650",
        )
        check(
            _is_int(ret.watcher_state_max_peers)
            and 1 <= ret.watcher_state_max_peers <= 100_000,
            "retention.watcher_state_max_peers must be 1..100000",
        )
        check(
            _is_int(ret.devices_days) and 1 <= ret.devices_days <= 3650,
            "retention.devices_days must be 1..3650",
        )
        check(
            _is_int(ret.devices_max) and 100 <= ret.devices_max <= 10_000_000,
            "retention.devices_max must be 100..10000000",
        )

        out = self.outputs
        if out.eve_file is not None:
            check(isinstance(out.eve_file, str) and bool(out.eve_file), "outputs.eve_file must be a path")
        if out.webhook_url:
            check(_is_http_url(out.webhook_url), "outputs.webhook_url must be http(s)")
        check(_is_number(out.webhook_timeout) and 1 <= out.webhook_timeout <= 120, "outputs.webhook_timeout must be 1..120")
        if out.syslog_address:
            check(isinstance(out.syslog_address, str), "outputs.syslog_address must be a string")
            check(_is_int(out.syslog_port) and 1 <= out.syslog_port <= 65535, "outputs.syslog_port must be 1..65535")
            check(
                out.syslog_protocol in {"udp", "tcp", "tls"},
                "outputs.syslog_protocol must be udp, tcp or tls",
            )
        if out.elastic_url:
            check(_is_http_url(out.elastic_url), "outputs.elastic_url must be http(s)")
            check(
                isinstance(out.elastic_index, str)
                and bool(re.fullmatch(r"[A-Za-z0-9._-]+", out.elastic_index)),
                "outputs.elastic_index must contain only letters, digits, dot, underscore or dash",
            )
        if out.oculi_url:
            check(_is_http_url(out.oculi_url), "outputs.oculi_url must be http(s)")
        check(
            out.oculi_source in {"wyrm-ids", "wyrm"},
            "outputs.oculi_source must be wyrm-ids or wyrm (legacy migration)",
        )
        check(isinstance(out.oculi_verify_tls, bool), "outputs.oculi_verify_tls must be boolean")
        if out.oculi_ca_sha256:
            check(
                bool(re.fullmatch(r"[0-9a-fA-F]{64}", out.oculi_ca_sha256)),
                "outputs.oculi_ca_sha256 must be a 64-character hex SHA-256",
            )
            check(bool(out.oculi_ca), "outputs.oculi_ca_sha256 requires outputs.oculi_ca")
        check(
            bool(out.oculi_cert) == bool(out.oculi_key),
            "outputs.oculi_cert and outputs.oculi_key must be set together",
        )
        for name in ("oculi_token", "oculi_token_file", "oculi_ca", "oculi_cert", "oculi_key", "oculi_host", "sensor_id"):
            value = getattr(out, name)
            check(value is None or isinstance(value, str), f"outputs.{name} must be a string or null")
        check(
            out.sensor_id is None
            or bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", out.sensor_id)),
            "outputs.sensor_id must be a stable name: letters, digits, dot, underscore, dash (not an IP)",
        )
        if out.oculi_token_file is not None:
            check(
                isinstance(out.oculi_token_file, str)
                and bool(out.oculi_token_file)
                and ".." not in Path(out.oculi_token_file).parts,
                "outputs.oculi_token_file must be a path without '..'",
            )
        check(
            out.elastic_api_key is None or isinstance(out.elastic_api_key, str),
            "outputs.elastic_api_key must be a string or null",
        )

        vpn = self.vpn
        check(isinstance(vpn.enabled, bool), "vpn.enabled must be boolean")
        check(
            vpn.provider in {"wireguard", "strongswan"},
            "vpn.provider must be wireguard or strongswan",
        )
        check(
            isinstance(vpn.interface, str)
            and bool(re.fullmatch(r"[A-Za-z0-9_=+.-]{1,15}", vpn.interface)),
            "vpn.interface must be a valid WireGuard interface name (max 15 chars)",
        )
        check(
            _is_int(vpn.listen_port) and 1 <= vpn.listen_port <= 65535,
            "vpn.listen_port must be 1..65535",
        )
        try:
            ipaddress.ip_interface(vpn.address)
        except (TypeError, ValueError):
            errors.append("vpn.address must be a valid CIDR (e.g. 10.8.0.1/24)")
        check(
            isinstance(vpn.private_key_file, str) and bool(vpn.private_key_file),
            "vpn.private_key_file is required",
        )
        check(
            isinstance(vpn.peer_dir, str) and bool(vpn.peer_dir),
            "vpn.peer_dir is required",
        )
        for path_value, label in (
            (vpn.private_key_file, "vpn.private_key_file"),
            (vpn.peer_dir, "vpn.peer_dir"),
        ):
            if isinstance(path_value, str):
                check(".." not in Path(path_value).parts, f"{label} must not contain '..'")
        if vpn.public_endpoint is not None:
            check(
                _is_host_port(vpn.public_endpoint),
                "vpn.public_endpoint must be host:port",
            )
        if vpn.endpoint_name is not None and vpn.endpoint_name != "auto":
            check(
                isinstance(vpn.endpoint_name, str)
                and bool(_HOSTNAME_RE.fullmatch(vpn.endpoint_name)),
                "vpn.endpoint_name must be 'auto' or a DNS hostname "
                "(no scheme, path or port)",
            )
        if vpn.android_endpoint is not None:
            check(
                isinstance(vpn.android_endpoint, str)
                and bool(_HOSTNAME_RE.fullmatch(vpn.android_endpoint))
                and not vpn.android_endpoint.lower().endswith(".local"),
                "vpn.android_endpoint must be a literal address or resolvable "
                "DNS name (not .local)",
            )
        check(
            vpn.endpoint_mode in {"lan", "public"},
            "vpn.endpoint_mode must be one of: lan, public",
        )
        check(
            vpn.suricata_interface is None
            or valid_interface_name(vpn.suricata_interface),
            f"vpn.suricata_interface must match {IFACE_PATTERN} or be null",
        )
        check(isinstance(vpn.nat, bool), "vpn.nat must be boolean")

        uplink = self.uplink
        check(isinstance(uplink.enabled, bool), "uplink.enabled must be boolean")
        check(
            isinstance(uplink.interface, str)
            and valid_interface_name(uplink.interface),
            f"uplink.interface must match {IFACE_PATTERN}",
        )
        if isinstance(uplink.interface, str):
            check(
                uplink.interface != self.interface
                and uplink.interface != vpn.interface,
                "uplink.interface must not collide with the capture or downstream VPN interface",
            )
        check(
            _is_int(uplink.fwmark) and 1 <= uplink.fwmark <= 0xFFFFFFFF,
            "uplink.fwmark must be 1..4294967295",
        )
        check(
            _is_int(uplink.route_table)
            and 1 <= uplink.route_table <= 4294967295
            and uplink.route_table not in {253, 254, 255},
            "uplink.route_table must be 1..4294967295 and not 253/254/255",
        )
        check(
            _is_int(uplink.rule_priority) and 1 <= uplink.rule_priority <= 31999,
            "uplink.rule_priority must be 1..31999",
        )
        check(
            _is_int(uplink.handshake_timeout)
            and 30 <= uplink.handshake_timeout <= 3600,
            "uplink.handshake_timeout must be 30..3600",
        )
        check(
            isinstance(uplink.nft_table, str)
            and bool(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,31}", uplink.nft_table)),
            "uplink.nft_table is invalid",
        )
        check(isinstance(uplink.kill_switch, bool), "uplink.kill_switch must be boolean")
        check(
            uplink.dns_policy in {"unchanged", "tunnel"},
            "uplink.dns_policy must be one of: unchanged, tunnel",
        )
        check(
            isinstance(uplink.dns_servers, list)
            and all(isinstance(server, str) and bool(server.strip()) for server in uplink.dns_servers),
            "uplink.dns_servers must be a list of IP addresses",
        )
        if isinstance(uplink.dns_servers, list):
            for server in uplink.dns_servers:
                if not isinstance(server, str):
                    continue
                try:
                    parsed = ipaddress.ip_address(server.strip())
                except ValueError:
                    errors.append(f"uplink.dns_servers entry is not an IP address: {server!r}")
                    continue
                if parsed.is_unspecified or parsed.is_multicast or parsed.is_loopback:
                    errors.append(
                        f"uplink.dns_servers entry must be a unicast non-loopback address: {server!r}"
                    )

        if vpn.provider == "strongswan":
            strong = vpn.strongswan
            check(
                isinstance(strong.config_dir, str)
                and bool(strong.config_dir)
                and Path(strong.config_dir).is_absolute()
                and ".." not in Path(strong.config_dir).parts,
                "vpn.strongswan.config_dir must be an absolute path without '..'",
            )
            check(
                isinstance(strong.connection, str)
                and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", strong.connection)),
                "vpn.strongswan.connection is invalid",
            )
            check(
                strong.remote_gateway is None
                or (
                    isinstance(strong.remote_gateway, str)
                    and bool(re.fullmatch(r"[A-Za-z0-9_.:\[\]-]+", strong.remote_gateway))
                ),
                "vpn.strongswan.remote_gateway must be a host/IP or host:port",
            )
            for label, values in (
                ("vpn.strongswan.local_ts", strong.local_ts),
                ("vpn.strongswan.remote_ts", strong.remote_ts),
            ):
                check(
                    isinstance(values, list)
                    and all(isinstance(value, str) and value and " " not in value for value in values),
                    f"{label} must be a list of non-empty selectors",
                )
            for label, value in (
                ("vpn.strongswan.ike_proposal", strong.ike_proposal),
                ("vpn.strongswan.esp_proposal", strong.esp_proposal),
            ):
                check(
                    isinstance(value, str)
                    and bool(re.fullmatch(r"[A-Za-z0-9_,.-]+", value)),
                    f"{label} is invalid",
                )
            for label, value in (
                ("vpn.strongswan.certificate_file", strong.certificate_file),
                ("vpn.strongswan.ca_file", strong.ca_file),
                ("vpn.strongswan.private_key_file", strong.private_key_file),
                ("vpn.strongswan.psk_file", strong.psk_file),
            ):
                if value is not None:
                    check(
                        isinstance(value, str)
                        and bool(value)
                        and ".." not in Path(value).parts,
                        f"{label} must be a path without '..'",
                    )
            if vpn.enabled:
                psk_road_warrior = bool(
                    (
                        strong.psk_file
                        or strong.psk_credential
                        or strong.per_device_psk
                    )
                    and not strong.private_key_file
                    and not strong.certificate_file
                    and not strong.remote_gateway
                    and not strong.eap_username
                )
                check(
                    strong.remote_gateway is not None
                    or strong.eap_username
                    or psk_road_warrior,
                    "vpn.strongswan.remote_gateway is required when enabled "
                    "(or use eap_username / psk road-warrior mode)",
                )
                if strong.eap_username:
                    check(
                        isinstance(strong.eap_username, str)
                        and bool(re.fullmatch(r"[A-Za-z0-9_.@-]{1,64}", strong.eap_username)),
                        "vpn.strongswan.eap_username is invalid",
                    )
                    check(
                        strong.eap_password_file is not None,
                        "vpn.strongswan.eap_password_file is required with eap_username",
                    )
                    check(
                        strong.certificate_file is not None,
                        "vpn.strongswan.certificate_file is required in EAP mode "
                        "(the server authenticates with its certificate)",
                    )
                    try:
                        ipaddress.ip_network(strong.eap_pool, strict=False)
                    except (TypeError, ValueError):
                        errors.append("vpn.strongswan.eap_pool must be a valid CIDR")
                    check(
                        strong.xfrm_if_id is None
                        or (_is_int(strong.xfrm_if_id) and 1 <= strong.xfrm_if_id <= 2147483647),
                        "vpn.strongswan.xfrm_if_id must be an integer 1..2147483647 or null",
                    )
                    if strong.eap_password_file:
                        _check_secret_file(
                            errors,
                            "vpn.strongswan.eap_password_file",
                            strong.eap_password_file,
                        )
                else:
                    if not psk_road_warrior:
                        check(
                            bool(strong.local_ts) and bool(strong.remote_ts),
                            "vpn.strongswan.local_ts and remote_ts are required when enabled",
                        )
                    if strong.per_device_psk:
                        check(
                            not strong.private_key_file
                            and not (strong.psk_file or strong.psk_credential),
                            "vpn.strongswan.per_device_psk cannot be combined "
                            "with a global private key or PSK",
                        )
                    else:
                        check(
                            bool(strong.private_key_file)
                            ^ bool(strong.psk_file or strong.psk_credential),
                            "vpn.strongswan requires exactly one of "
                            "private_key_file or psk_file/psk_credential",
                        )
                    check(
                        strong.psk_credential is None
                        or (
                            isinstance(strong.psk_credential, str)
                            and bool(
                                re.fullmatch(
                                    r"[A-Za-z0-9_.-]{1,64}",
                                    strong.psk_credential,
                                )
                            )
                        ),
                        "vpn.strongswan.psk_credential must be a short "
                        "credential name or null",
                    )
                if strong.private_key_file:
                    _check_secret_file(
                        errors,
                        "vpn.strongswan.private_key_file",
                        strong.private_key_file,
                    )
                if strong.psk_file:
                    _check_secret_file(
                        errors,
                        "vpn.strongswan.psk_file",
                        strong.psk_file,
                    )
                for label, value in (
                    ("vpn.strongswan.certificate_file", strong.certificate_file),
                    ("vpn.strongswan.ca_file", strong.ca_file),
                ):
                    if value:
                        try:
                            st = os.lstat(value)
                        except OSError:
                            errors.append(f"{label} cannot be inspected")
                        else:
                            if not stat.S_ISREG(st.st_mode):
                                errors.append(f"{label} must be a regular file")

        hp = self.honeypot
        check(isinstance(hp.enabled, bool), "honeypot.enabled must be boolean")
        check(
            isinstance(hp.deployment_profile, str)
            and hp.deployment_profile in {"host", "netns"},
            "honeypot.deployment_profile must be host or netns",
        )
        check(
            isinstance(hp.host_deployment_confirmed, bool),
            "honeypot.host_deployment_confirmed must be boolean",
        )
        check(
            isinstance(hp.allowed_bind_addresses, list),
            "honeypot.allowed_bind_addresses must be a list",
        )
        check(
            isinstance(hp.allowed_ports, list),
            "honeypot.allowed_ports must be a list",
        )
        allowed_addrs: set[str] = set()
        if isinstance(hp.allowed_bind_addresses, list):
            for index, value in enumerate(hp.allowed_bind_addresses):
                label = f"honeypot.allowed_bind_addresses[{index}]"
                if not isinstance(value, str):
                    errors.append(f"{label} must be an IP address")
                    continue
                try:
                    address = ipaddress.ip_address(value)
                except ValueError:
                    errors.append(f"{label} must be an IP address")
                    continue
                if address.is_unspecified or address.is_multicast:
                    errors.append(f"{label} must be a concrete unicast address")
                    continue
                key = str(address)
                if key in allowed_addrs:
                    errors.append(f"{label} is duplicated")
                else:
                    allowed_addrs.add(key)
        allowed_ports: set[int] = set()
        if isinstance(hp.allowed_ports, list):
            for index, value in enumerate(hp.allowed_ports):
                label = f"honeypot.allowed_ports[{index}]"
                if not _is_int(value) or not 1 <= value <= 65535:
                    errors.append(f"{label} must be 1..65535")
                elif value in allowed_ports:
                    errors.append(f"{label} is duplicated")
                else:
                    allowed_ports.add(value)
        check(isinstance(hp.listeners, list), "honeypot.listeners must be a list")
        if hp.enabled:
            check(bool(hp.listeners), "honeypot.enabled requires at least one listener")
            check(
                bool(hp.allowed_bind_addresses),
                "honeypot.enabled requires honeypot.allowed_bind_addresses",
            )
            check(
                bool(hp.allowed_ports),
                "honeypot.enabled requires honeypot.allowed_ports",
            )
            if hp.deployment_profile == "host":
                check(
                    hp.host_deployment_confirmed,
                    "honeypot.enabled host profile requires "
                    "honeypot.host_deployment_confirmed=true "
                    "(use: wyrm honeypot enable --confirm-host)",
                )
        names: set[str] = set()
        endpoints: set[tuple[str, int, str]] = set()
        for index, listener in enumerate(hp.listeners):
            label = f"honeypot.listeners[{index}]"
            if not isinstance(listener, HoneypotListenerConfig):
                errors.append(f"{label} must be an object")
                continue
            if not isinstance(listener.name, str) or not re.fullmatch(
                r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}", listener.name
            ):
                errors.append(f"{label}.name is invalid")
            elif listener.name in names:
                errors.append(f"{label}.name is duplicated")
            else:
                names.add(listener.name)
            check(
                listener.service in {"ssh", "generic-tcp"},
                f"{label}.service must be ssh or generic-tcp",
            )
            try:
                address = ipaddress.ip_address(listener.bind)
            except (TypeError, ValueError):
                errors.append(f"{label}.bind must be an explicit IP address")
                address = None
            if address is not None:
                if address.is_unspecified or address.is_multicast:
                    errors.append(f"{label}.bind must be a concrete unicast address")
                elif allowed_addrs and str(address) not in allowed_addrs:
                    errors.append(
                        f"{label}.bind is not in honeypot.allowed_bind_addresses"
                    )
            check(
                _is_int(listener.port) and 1 <= listener.port <= 65535,
                f"{label}.port must be 1..65535",
            )
            if (
                allowed_ports
                and _is_int(listener.port)
                and listener.port not in allowed_ports
            ):
                errors.append(f"{label}.port is not in honeypot.allowed_ports")
            check(
                listener.protocol == "tcp",
                f"{label}.protocol must be tcp in M5.1",
            )
            check(
                _is_int(listener.read_timeout_s)
                and 1 <= listener.read_timeout_s <= 300,
                f"{label}.read_timeout_s must be 1..300",
            )
            check(
                _is_int(listener.max_connections)
                and 1 <= listener.max_connections <= 1024,
                f"{label}.max_connections must be 1..1024",
            )
            if isinstance(listener.bind, str) and _is_int(listener.port):
                endpoint = (listener.bind, listener.port, listener.protocol)
                if endpoint in endpoints:
                    errors.append(f"{label} duplicates another listener endpoint")
                else:
                    endpoints.add(endpoint)

        loc = self.location
        check(_is_int(loc.p0_dbm) and -120 <= loc.p0_dbm <= 0, "location.p0_dbm must be -120..0")
        check(
            _is_number(loc.path_loss_n) and 1.0 <= loc.path_loss_n <= 6.0,
            "location.path_loss_n must be 1..6",
        )
        check(isinstance(loc.sensors, list), "location.sensors must be a list")
        sensor_names: set[str] = set()
        for index, sensor in enumerate(loc.sensors):
            label = f"location.sensors[{index}]"
            if not isinstance(sensor, dict):
                errors.append(f"{label} must be an object")
                continue
            name = sensor.get("name")
            if not isinstance(name, str) or not name:
                errors.append(f"{label}.name must be a non-empty string")
            elif name in sensor_names:
                errors.append(f"{label}.name is duplicated")
            else:
                sensor_names.add(name)
            check(
                sensor.get("x") is None or _is_number(sensor.get("x")),
                f"{label}.x must be a number or null",
            )
            check(
                sensor.get("y") is None or _is_number(sensor.get("y")),
                f"{label}.y must be a number or null",
            )
            check(
                sensor.get("lat") is None or _is_number(sensor.get("lat")),
                f"{label}.lat must be a number or null",
            )
            check(
                sensor.get("lon") is None or _is_number(sensor.get("lon")),
                f"{label}.lon must be a number or null",
            )

        mirror = self.mirror
        check(isinstance(mirror.enabled, bool), "mirror.enabled must be boolean")
        check(
            isinstance(mirror.interface, str)
            and (mirror.interface == "" or valid_interface_name(mirror.interface)),
            f"mirror.interface must match {IFACE_PATTERN} or be empty",
        )
        if mirror.enabled:
            check(bool(mirror.interface), "mirror.enabled requires mirror.interface")
            radio_ifaces = {self.interface} | set(self.capture.interfaces)
            check(
                mirror.interface not in radio_ifaces,
                "mirror.interface must not be a radio capture interface",
            )
        check(isinstance(mirror.spool_dir, str) and bool(mirror.spool_dir), "mirror.spool_dir is required")
        check(
            _is_int(mirror.rotate_seconds) and 1 <= mirror.rotate_seconds <= 86400,
            "mirror.rotate_seconds must be 1..86400",
        )
        check(
            _is_int(mirror.settle_seconds) and 0 <= mirror.settle_seconds <= 3600,
            "mirror.settle_seconds must be 0..3600",
        )
        check(
            _is_int(mirror.snaplen) and 0 <= mirror.snaplen <= 65535,
            "mirror.snaplen must be 0..65535",
        )

        control = self.control
        check(isinstance(control.enabled, bool), "control.enabled must be boolean")
        bind_ok = False
        if isinstance(control.bind, str):
            try:
                address = ipaddress.ip_address(control.bind)
            except ValueError:
                address = None
            bind_ok = bool(
                address
                and (
                    address.is_loopback
                    or (
                        address.is_private
                        and not address.is_unspecified
                        and not address.is_multicast
                    )
                )
            )
        check(
            bind_ok,
            "control.bind must be a loopback or private address",
        )
        check(
            bool(control.tls_cert) == bool(control.tls_key),
            "control.tls_cert and control.tls_key must be set together",
        )
        for label, value in (
            ("control.tls_cert", control.tls_cert),
            ("control.tls_key", control.tls_key),
        ):
            check(
                value is None
                or (isinstance(value, str) and bool(value) and ".." not in Path(value).parts),
                f"{label} must be a path without '..'",
            )
        # The TLS private key is a secret. When it already exists, enforce the
        # same symlink / regular-file / mode / owner invariants as every other
        # secret file, so a key that is a symlink or group/world-readable is
        # rejected instead of silently accepted. (A not-yet-generated key keeps
        # the path-only check above; the cert is public and needs no more.)
        if isinstance(control.tls_key, str) and control.tls_key and os.path.lexists(control.tls_key):
            _check_secret_file(errors, "control.tls_key", control.tls_key)
        if address is not None and not address.is_loopback:
            check(
                bool(control.tls_cert) and bool(control.tls_key),
                "control TLS cert/key are required for a non-loopback bind",
            )
        check(
            _is_int(control.port) and 1 <= control.port <= 65535,
            "control.port must be 1..65535",
        )
        check(
            control.token is None
            or (isinstance(control.token, str) and len(control.token) >= 16),
            "control.token must be at least 16 characters",
        )
        check(
            control.token_file is None
            or (
                isinstance(control.token_file, str)
                and bool(control.token_file)
                and ".." not in Path(control.token_file).parts
            ),
            "control.token_file must be a path without '..'",
        )
        if control.enabled:
            has_inline = isinstance(control.token, str) and len(control.token) >= 16
            has_file = isinstance(control.token_file, str) and bool(control.token_file)
            check(
                has_inline or has_file,
                "control.token (>=16 chars) or control.token_file is required "
                "when control.enabled=true",
            )

        fleet = self.fleet
        check(isinstance(fleet.enabled, bool), "fleet.enabled must be boolean")
        check(
            _is_int(fleet.interval_seconds)
            and 10 <= fleet.interval_seconds <= 3600,
            "fleet.interval_seconds must be 10..3600",
        )
        check(
            _is_int(fleet.timeout_seconds) and 1 <= fleet.timeout_seconds <= 60,
            "fleet.timeout_seconds must be 1..60",
        )
        check(isinstance(fleet.verify_tls, bool), "fleet.verify_tls must be boolean")
        for label, value in (
            ("fleet.token_file", fleet.token_file),
            ("fleet.public_key_file", fleet.public_key_file),
            ("fleet.ca_file", fleet.ca_file),
        ):
            if value is not None:
                check(
                    isinstance(value, str)
                    and bool(value)
                    and ".." not in Path(value).parts,
                    f"{label} must be a path without '..'",
                )
        if fleet.token is not None:
            check(
                isinstance(fleet.token, str) and len(fleet.token) >= 16,
                "fleet.token must be at least 16 characters",
            )
        if fleet.sensor_id is not None:
            check(
                isinstance(fleet.sensor_id, str)
                and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", fleet.sensor_id)),
                "fleet.sensor_id must be a stable name, not an IP",
            )
        if fleet.enabled:
            check(
                fleet.manager_url is not None and _is_http_url(fleet.manager_url),
                "fleet.manager_url must be http(s) when fleet.enabled=true",
            )
            sensor = fleet.sensor_id or self.outputs.sensor_id
            check(
                isinstance(sensor, str)
                and bool(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", sensor)),
                "fleet.sensor_id or outputs.sensor_id is required when fleet.enabled=true",
            )
            check(
                bool(fleet.token or fleet.token_file),
                "fleet.token or fleet.token_file is required when fleet.enabled=true",
            )
            check(
                bool(fleet.public_key or fleet.public_key_file),
                "fleet.public_key or fleet.public_key_file is required when "
                "fleet.enabled=true",
            )

        resp = self.response
        check(isinstance(resp.enabled, bool), "response.enabled must be boolean")
        check(isinstance(resp.dry_run, bool), "response.dry_run must be boolean")
        check(
            resp.min_severity in {"info", "low", "medium", "high", "critical"},
            "response.min_severity must be info, low, medium, high or critical",
        )
        check(
            _is_int(resp.block_seconds) and 1 <= resp.block_seconds <= 7 * 86400,
            "response.block_seconds must be 1..604800",
        )
        check(
            _is_int(resp.max_actions_per_minute)
            and 1 <= resp.max_actions_per_minute <= 600,
            "response.max_actions_per_minute must be 1..600",
        )
        check(
            isinstance(resp.allowlist, list)
            and all(isinstance(item, str) and item for item in resp.allowlist),
            "response.allowlist must be a list of non-empty strings",
        )
        check(
            isinstance(resp.alert_types, list)
            and all(isinstance(item, str) and item for item in resp.alert_types),
            "response.alert_types must be a list of non-empty strings",
        )

        canary = self.canary
        check(isinstance(canary.enabled, bool), "canary.enabled must be boolean")
        check(
            isinstance(canary.allow_lan, bool),
            "canary.allow_lan must be boolean",
        )
        check(
            isinstance(canary.bind, str) and bool(canary.bind),
            "canary.bind must be a non-empty address",
        )
        address = None
        try:
            address = ipaddress.ip_address(canary.bind)
        except ValueError:
            check(
                canary.bind == "localhost",
                "canary.bind must be an IPv4 address or localhost",
            )
        if address is not None:
            check(
                address.version == 4,
                "canary.bind must be IPv4 (the listeners are AF_INET)",
            )
            check(
                not address.is_multicast and not address.is_unspecified,
                "canary.bind must be a concrete unicast address",
            )
            if not canary.allow_lan:
                check(
                    address.is_loopback,
                    "canary.bind must be loopback unless canary.allow_lan=true",
                )
        check(
            _is_int(canary.http_port) and 1 <= canary.http_port <= 65535,
            "canary.http_port must be 1..65535",
        )
        check(
            _is_int(canary.dns_port) and 1 <= canary.dns_port <= 65535,
            "canary.dns_port must be 1..65535",
        )
        check(
            canary.http_port != canary.dns_port,
            "canary.http_port and canary.dns_port must differ",
        )
        zone = str(canary.zone or "").rstrip(".")
        labels = zone.split(".") if zone else []
        check(
            bool(zone)
            and len(zone) <= 253
            and all(
                re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                for label in labels
            ),
            "canary.zone must be a DNS name",
        )
        check(
            _is_int(canary.rate_limit_per_minute)
            and 1 <= canary.rate_limit_per_minute <= 6000,
            "canary.rate_limit_per_minute must be 1..6000",
        )
        check(
            _is_int(canary.max_tokens) and 1 <= canary.max_tokens <= 100000,
            "canary.max_tokens must be 1..100000",
        )

        if errors:
            raise ValueError("invalid config: " + "; ".join(errors))

    @classmethod
    def load(cls, path: str | os.PathLike[str] = DEFAULT_CONFIG_PATH) -> "Config":
        p = Path(path)
        try:
            os.stat(p)
        except FileNotFoundError:
            raise FileNotFoundError(
                f"config not found: {p}\nRun: sudo wyrm init --interface wlan1 --channel 6"
            ) from None
        except PermissionError:
            # Path.exists() silently returns False on some Python versions and
            # raises on others; stat is the one consistent probe, and an
            # unreadable config must never fall back to defaults.
            raise PermissionError(f"cannot read config: {p}") from None
        with p.open("r", encoding="utf-8") as fh:
            try:
                data = json.load(fh)
            except ValueError as exc:
                raise ValueError(
                    f"cannot parse config {p}: {exc}\n"
                    "Run: sudo wyrm init --interface wlan1 --channel 6"
                ) from exc
        if not isinstance(data, dict):
            raise ValueError(f"config must be a JSON object: {p}")
        config = cls.from_dict(data)
        config.validate()
        return config

    def save(self, path: str | os.PathLike[str] = DEFAULT_CONFIG_PATH) -> Path:
        self.validate()
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        existing = p.stat() if p.exists() else None
        # Unique O_EXCL temp in the target directory: the config can carry the
        # console bearer token and the Elastic API key, so it must never exist
        # with default umask permissions, and a fixed name must not be raced.
        fd, tmp_name = tempfile.mkstemp(
            prefix=p.name + ".", suffix=".tmp", dir=p.parent
        )
        tmp = Path(tmp_name)
        try:
            mode = stat.S_IMODE(existing.st_mode) if existing is not None else 0o600
            os.fchmod(fd, mode)
            if existing is not None and hasattr(os, "geteuid") and os.geteuid() == 0:
                try:
                    os.fchown(fd, existing.st_uid, existing.st_gid)
                except PermissionError:
                    pass
            handle = os.fdopen(fd, "w", encoding="utf-8")
            fd = -1
            with handle:
                json.dump(asdict(self), handle, indent=2, sort_keys=True)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, p)
        except Exception:
            if fd >= 0:
                os.close(fd)
            try:
                tmp.unlink()
            except OSError:
                pass
            raise
        return p

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
