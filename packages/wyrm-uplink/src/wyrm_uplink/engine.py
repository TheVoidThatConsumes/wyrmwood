"""Uplink execution engine for WireGuard (kernel/userspace) and OpenVPN.

Applies the selected stored uplink profile to a dedicated interface with
WireGuard's improved rule-based routing (fwmark bypass + main specific-route
rule), or OpenVPN's equivalent host-route/main-suppress/full-table rules.
Records live state so teardown only removes what Wyrmwood created.
"""
from __future__ import annotations

import grp
import ipaddress
import json
import os
import pwd
import shutil
import signal
import socket
import stat
import subprocess
import time
from pathlib import Path

from wyrm.config import Config
from wyrm.contracts import public_key_fingerprint
from wyrm.util import now_iso, write_private_atomic
from wyrm.wireguard_runtime import (
    WireguardRuntimeError,
    ensure_openvpn,
    ensure_wireguard,
)

from .openvpn import OpenVpnStore
from .uplink import (
    UplinkError,
    UplinkStore,
    ensure_private_dir,
    render_config,
    validate_dns_servers,
)

LIVE_NAME = "live.json"
RESOLV_CONF = Path("/etc/resolv.conf")
RESOLV_BACKUP_NAME = "resolv.conf.orig"


def _euid() -> int:
    return os.geteuid()


def interface_state(name: str) -> tuple[bool, bool]:
    base = Path("/sys/class/net") / name
    try:
        if not base.exists():
            return False, False
        flags = int((base / "flags").read_text(encoding="ascii").strip(), 16)
    except OSError:
        return True, False
    return True, bool(flags & 1)


def _run(
    cmd: list[str],
    *,
    input_text: str | None = None,
    timeout: int = 30,
    ignore_error: bool = False,
) -> subprocess.CompletedProcess[str]:
    try:
        proc = subprocess.run(
            cmd,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise UplinkError(f"uplink command failed: {' '.join(cmd)}: {type(exc).__name__}") from exc
    if proc.returncode != 0 and not ignore_error:
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        tail = detail[-1][:200] if detail else f"exit {proc.returncode}"
        raise UplinkError(f"uplink command failed: {' '.join(cmd)}: {tail}")
    return proc


def _is_wireguard(interface: str) -> bool:
    ip = shutil.which("ip")
    if not ip:
        return False
    try:
        proc = _run([ip, "-d", "link", "show", "dev", interface], ignore_error=True)
    except UplinkError:
        return False
    return proc.returncode == 0 and "wireguard" in (proc.stdout or "").lower()


def _write_rp_filter(interface: str) -> None:
    try:
        Path(f"/proc/sys/net/ipv4/conf/{interface}/rp_filter").write_text("2\n", encoding="ascii")
    except OSError:
        pass


def _split_remote_spec(spec: str) -> tuple[str, int]:
    parts = str(spec).split()
    if len(parts) >= 2 and parts[-1].isdigit():
        return parts[0], int(parts[-1])
    host, _, port_text = str(spec).rpartition(":")
    if host and port_text.isdigit():
        return host, int(port_text)
    return str(spec).strip(), 1194


def _resolve_host(hostport: str) -> list[str]:
    host, port = _split_remote_spec(hostport)
    try:
        infos = socket.getaddrinfo(host, int(port), socket.AF_INET, socket.SOCK_DGRAM)
    except (OSError, ValueError):
        return []
    ips: list[str] = []
    for info in infos:
        addr = info[4][0]
        if addr not in ips:
            ips.append(addr)
    return ips


def _openvpn_privdrop() -> tuple[str, str | None]:
    """Pick an unprivileged user/group OpenVPN can drop to after tun setup."""
    for candidate in ("wyrm-openvpn", "openvpn", "nobody"):
        try:
            entry = pwd.getpwnam(candidate)
        except KeyError:
            continue
        if entry.pw_uid == 0:
            continue
        group_name: str | None = None
        for group_candidate in (candidate, "nogroup", "nobody"):
            try:
                grp.getgrnam(group_candidate)
            except KeyError:
                continue
            group_name = group_candidate
            break
        return candidate, group_name
    raise UplinkError("no unprivileged user available for OpenVPN privilege drop")


def _pid_is_openvpn(pid: int, config: str | None) -> bool:
    try:
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return False
    text = cmdline.replace(b"\x00", b" ").decode("utf-8", "replace")
    if "openvpn" not in text:
        return False
    if config and config not in text:
        return False
    return True


def _openvpn_pids(config: str | None) -> list[int]:
    """Find live OpenVPN processes bound to one managed config path."""
    if not config:
        return []
    pids: list[int] = []
    try:
        entries = Path("/proc").iterdir()
    except OSError:
        return []
    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid <= 1 or pid == os.getpid():
            continue
        if _pid_is_openvpn(pid, config):
            pids.append(pid)
    return sorted(pids)


def _stop_openvpn_pid(pid: int, config: str | None) -> None:
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        return
    alive = True
    for _ in range(50):
        try:
            os.kill(pid, 0)
        except OSError:
            alive = False
            break
        time.sleep(0.1)
    if alive and _pid_is_openvpn(pid, config):
        # Do not delete a TUN device underneath a still-live OpenVPN: that
        # makes it spin on a bad fd and flood the log. Escalate, then delete
        # only after it exits.
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
        for _ in range(20):
            try:
                os.kill(pid, 0)
            except OSError:
                break
            time.sleep(0.1)


def _is_tun_interface(interface: str) -> bool:
    ip = shutil.which("ip")
    if not ip:
        return False
    try:
        proc = _run([ip, "-d", "link", "show", "dev", interface], ignore_error=True)
    except UplinkError:
        return False
    text = (proc.stdout or "").lower()
    return proc.returncode == 0 and ("tun" in text or "tap" in text)


def _openvpn_status_fresh(statusfile: str | None, *, max_age: int = 60) -> bool:
    if not statusfile:
        return False
    try:
        info = os.stat(statusfile)
    except OSError:
        return False
    if not stat.S_ISREG(info.st_mode):
        return False
    return max(0.0, time.time() - info.st_mtime) <= max_age


def _local_cidrs() -> list[tuple[int, str]]:
    """Connected/link routes from the main table, used by kill-switch allows."""
    ip = shutil.which("ip")
    if not ip:
        return []
    import ipaddress

    result: list[tuple[int, str]] = []
    for family, flag in ((4, "-4"), (6, "-6")):
        try:
            proc = _run(
                [ip, flag, "route", "show", "table", "main", "scope", "link"],
                ignore_error=True,
            )
        except UplinkError:
            continue
        if proc.returncode != 0:
            continue
        for line in (proc.stdout or "").splitlines():
            parts = line.split()
            if not parts:
                continue
            token = parts[0]
            if token == "default":  # nosec B105 - route table keyword
                continue
            try:
                network = ipaddress.ip_network(token, strict=False)
            except ValueError:
                continue
            if network.version == family:
                result.append((family, str(network)))
    return result


def _resolved_active() -> bool:
    """Whether systemd-resolved is the active host resolver."""
    if not shutil.which("resolvectl") or not shutil.which("systemctl"):
        return False
    try:
        proc = _run(
            ["systemctl", "is-active", "--quiet", "systemd-resolved"],
            ignore_error=True,
        )
    except UplinkError:
        return False
    return proc.returncode == 0


def _read_resolv_file(
    path: Path | None = None,
) -> tuple[bytes | None, int, int | None, int | None]:
    target = path or RESOLV_CONF
    try:
        info = os.lstat(target)
    except FileNotFoundError:
        return None, 0o644, None, None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise UplinkError(
            f"{target} must be a regular file, not a symlink; enable "
            "systemd-resolved or manage DNS with the system resolver"
        )
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(target, flags)
    except OSError as exc:
        raise UplinkError(f"cannot read {target}: {exc}") from exc
    try:
        with os.fdopen(fd, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        raise UplinkError(f"cannot read {target}: {exc}") from exc
    return data, stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid


def _write_resolv_file(
    path: Path | None,
    data: bytes,
    *,
    mode: int = 0o644,
    uid: int | None = None,
    gid: int | None = None,
    create: bool = False,
) -> None:
    """Write the managed resolv.conf in place (unit only grants file access)."""
    target = path or RESOLV_CONF
    flags = os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    if create:
        flags |= os.O_CREAT
    try:
        fd = os.open(target, flags, mode)
    except OSError as exc:
        raise UplinkError(f"cannot write {target}: {exc}") from exc
    try:
        if os.geteuid() == 0:
            os.fchmod(fd, mode)
            if uid is not None and gid is not None:
                os.fchown(fd, uid, gid)
        else:
            try:
                os.fchmod(fd, mode)
            except OSError:
                pass
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
    except OSError as exc:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        raise UplinkError(f"cannot write {target}: {exc}") from exc


def _render_managed_resolv(servers: list[str], original: bytes | None) -> bytes:
    lines = [
        "# Managed by wyrm-uplink (dns_policy=tunnel); restored by `wyrm uplink down`"
    ]
    lines.extend(f"nameserver {server}" for server in servers)
    if original:
        preserved: list[str] = []
        for line in original.decode("utf-8", "replace").splitlines():
            stripped = line.strip()
            if stripped.startswith(("search ", "domain ", "options ")):
                preserved.append(line)
        if preserved:
            lines.append("")
            lines.extend(preserved)
    return ("\n".join(lines) + "\n").encode("utf-8")


class UplinkEngine:
    def __init__(self, config: Config) -> None:
        self.config = config
        self.store = UplinkStore(config)
        self.ovpn_store = OpenVpnStore(config)

    def _live_path(self) -> Path:
        return self.store.base / LIVE_NAME

    def _load_live(self) -> dict | None:
        try:
            data = json.loads(self._live_path().read_text(encoding="utf-8"))
        except PermissionError:
            raise
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def _public_status_path(self) -> Path:
        return Path(self.config.state_dir).parent / "uplink-status.json"

    def _write_public_status(self, data: dict) -> None:
        """Write non-secret, group-readable health snapshot for wyrm-health."""
        payload = {
            "version": 1,
            "enabled": bool(self.config.uplink.enabled),
            "kind": data.get("kind"),
            "name": data.get("name"),
            "interface": data.get("interface"),
            "state": data.get("state"),
            "handshake_age_s": data.get("handshake_age_s"),
            "rx_bytes": data.get("rx_bytes"),
            "tx_bytes": data.get("tx_bytes"),
            "kill_switch": bool(self.config.uplink.kill_switch),
            "dns_policy": (data.get("dns") or {}).get("policy", self.config.uplink.dns_policy)
            if isinstance(data.get("dns"), dict)
            else self.config.uplink.dns_policy,
            "dns_servers": (data.get("dns") or {}).get("servers", [])
            if isinstance(data.get("dns"), dict)
            else [],
            "updated_at": now_iso(),
        }
        try:
            write_private_atomic(
                self._public_status_path(),
                (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8"),
                mode=0o644,
            )
        except OSError:
            pass

    def _write_live(self, data: dict) -> None:
        ensure_private_dir(self.store.base)
        write_private_atomic(
            self._live_path(),
            (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        )

    def _clear_live(self) -> None:
        try:
            self._live_path().unlink()
        except FileNotFoundError:
            pass

    def _selected(self) -> tuple[str, str, dict]:
        ovpn = self.ovpn_store.selected()
        if ovpn is not None:
            return "openvpn", str(ovpn["name"]), ovpn
        wg = self.store.selected()
        if wg is not None:
            return "wireguard", str(wg["name"]), wg
        raise UplinkError("no uplink selected; import a profile or run `wyrm uplink up`")

    def _nft_create(
        self,
        iface: str,
        mark: int,
        *,
        kind: str = "wireguard",
        remote_ips: list[str] | None = None,
        remote_port: int | None = None,
        remote_endpoints: list[tuple[str, int]] | None = None,
        remote_proto: str = "udp",
        downstream_iface: str | None = None,
    ) -> None:
        nft = shutil.which("nft")
        dns_tunnel = self.config.uplink.dns_policy == "tunnel"
        if not nft:
            if self.config.uplink.kill_switch:
                raise UplinkError("uplink.kill_switch requires nftables (nft)")
            if dns_tunnel:
                raise UplinkError("uplink.dns_policy=tunnel requires nftables (nft)")
            return
        table = self.config.uplink.nft_table
        _run([nft, "delete", "table", "inet", table], ignore_error=True)
        lines = [
            f"add table inet {table}",
            f"add chain inet {table} premangle {{ type filter hook prerouting priority -150; policy accept; }}",
            f"add chain inet {table} postmangle {{ type filter hook postrouting priority -150; policy accept; }}",
            f"add rule inet {table} postmangle meta l4proto udp meta mark 0x{mark:x} ct mark set meta mark",
            f"add rule inet {table} premangle meta l4proto udp meta mark set ct mark",
        ]
        if self.config.uplink.kill_switch or dns_tunnel:
            output_policy = "drop" if self.config.uplink.kill_switch else "accept"
            lines.extend(
                [
                    f'add chain inet {table} output {{ type filter hook output priority 0; policy {output_policy}; }}',
                    f'add rule inet {table} output oifname "lo" accept',
                    f'add rule inet {table} output oifname "{iface}" accept',
                ]
            )
            if self.config.uplink.kill_switch:
                if kind == "wireguard":
                    lines.append(
                        f"add rule inet {table} output meta mark 0x{mark:x} accept"
                    )
                else:
                    proto = remote_proto if remote_proto in {"udp", "tcp"} else "udp"
                    endpoints = remote_endpoints
                    if endpoints is None:
                        endpoints = [
                            (addr, int(remote_port or 1194))
                            for addr in (remote_ips or [])
                        ]
                    for addr, port_no in endpoints:
                        family = "ip6" if ":" in addr else "ip"
                        lines.append(
                            f"add rule inet {table} output {family} daddr {addr} {proto} dport {int(port_no)} accept"
                        )
            if dns_tunnel:
                # Reject DNS/DoT that would otherwise leave via a physical
                # interface, even when the resolver or an app targets a LAN
                # server. Loopback and the tunnel interface were accepted above.
                lines.extend(
                    [
                        f"add rule inet {table} output udp dport {{ 53, 853 }} drop",
                        f"add rule inet {table} output tcp dport {{ 53, 853 }} drop",
                    ]
                )
            if self.config.uplink.kill_switch:
                for family, cidr in _local_cidrs():
                    lines.append(f"add rule inet {table} output ip daddr {cidr} accept" if family == 4 else f"add rule inet {table} output ip6 daddr {cidr} accept")
                if downstream_iface:
                    lines.extend(
                        [
                            f"add chain inet {table} forward {{ type filter hook forward priority 0; policy accept; }}",
                            f'add rule inet {table} forward iifname "{downstream_iface}" oifname != "{iface}" drop',
                        ]
                    )
        script = "\n".join(lines) + "\n"
        _run([nft, "-f", "-"], input_text=script)

    def _nft_delete(self) -> None:
        nft = shutil.which("nft")
        if not nft:
            return
        table = self.config.uplink.nft_table
        _run([nft, "delete", "table", "inet", table], ignore_error=True)

    def _add_family_routes_rules(self, iface: str, allowed_ips: list[str], mark: int) -> list[str]:
        ip = shutil.which("ip")
        if not ip:
            raise UplinkError("iproute2 (ip) is required")
        table = self.config.uplink.route_table
        prio = self.config.uplink.rule_priority
        families: list[str] = []
        if any(":" not in cidr for cidr in allowed_ips):
            families.append("4")
        if any(":" in cidr for cidr in allowed_ips):
            families.append("6")
        for family in families:
            flag = f"-{family}"
            for cidr in allowed_ips:
                if (":" in cidr) != (family == "6"):
                    continue
                _run([ip, flag, "route", "replace", cidr, "dev", iface, "table", str(table)])
            _run([ip, flag, "rule", "del", "table", "main", "suppress_prefixlength", "0", "priority", str(prio)], ignore_error=True)
            _run([ip, flag, "rule", "del", "not", "fwmark", str(mark), "lookup", str(table), "priority", str(prio + 1)], ignore_error=True)
            _run([ip, flag, "rule", "add", "table", "main", "suppress_prefixlength", "0", "priority", str(prio)])
            _run([ip, flag, "rule", "add", "not", "fwmark", str(mark), "lookup", str(table), "priority", str(prio + 1)])
        return families

    def _add_openvpn_routes_rules(self, iface: str, remote_ips: list[str]) -> None:
        ip = shutil.which("ip")
        if not ip:
            raise UplinkError("iproute2 (ip) is required")
        table = self.config.uplink.route_table
        prio = self.config.uplink.rule_priority
        _run([ip, "-4", "route", "replace", "0.0.0.0/0", "dev", iface, "table", str(table)])
        for addr in remote_ips:
            _run([ip, "-4", "rule", "del", "to", addr, "lookup", "main", "priority", str(prio)], ignore_error=True)
            _run([ip, "-4", "rule", "add", "to", addr, "lookup", "main", "priority", str(prio)])
        _run([ip, "-4", "rule", "del", "table", "main", "suppress_prefixlength", "0", "priority", str(prio + 1)], ignore_error=True)
        _run([ip, "-4", "rule", "add", "table", "main", "suppress_prefixlength", "0", "priority", str(prio + 1)])
        _run([ip, "-4", "rule", "del", "lookup", str(table), "priority", str(prio + 2)], ignore_error=True)
        _run([ip, "-4", "rule", "add", "lookup", str(table), "priority", str(prio + 2)])

    def _dns_servers(self, profile: dict) -> list[str]:
        cfg = self.config.uplink
        if cfg.dns_policy == "unchanged":
            return []
        raw = list(cfg.dns_servers) if cfg.dns_servers else list(profile.get("dns") or [])
        if not raw:
            raise UplinkError(
                "uplink.dns_policy=tunnel requires uplink.dns_servers or "
                "profile DNS IP metadata (WARP provides 1.1.1.1)"
            )
        servers = validate_dns_servers(raw, label="uplink DNS server")
        if not servers:
            raise UplinkError("uplink.dns_policy=tunnel requires at least one DNS server")
        return servers

    def _require_dns_via_uplink(self, server: str, iface: str) -> None:
        ip = shutil.which("ip")
        if not ip:
            raise UplinkError("iproute2 (ip) is required for uplink.dns_policy=tunnel")
        flag = "-6" if ":" in server else "-4"
        proc = _run([ip, flag, "route", "get", server], ignore_error=True)
        if proc.returncode != 0 or f"dev {iface}" not in (proc.stdout or ""):
            raise UplinkError(
                f"DNS server {server} is not routed through uplink interface "
                f"{iface}; choose a resolver reachable through the tunnel"
            )

    def _apply_dns(self, profile: dict, iface: str) -> dict:
        cfg = self.config.uplink
        if cfg.dns_policy == "unchanged":
            return {"policy": "unchanged", "servers": []}
        servers = self._dns_servers(profile)
        for server in servers:
            self._require_dns_via_uplink(server, iface)
        if _resolved_active():
            try:
                _run(["resolvectl", "dns", iface, *servers])
                _run(["resolvectl", "domain", iface, "~."])
            except Exception:
                _run(["resolvectl", "revert", iface], ignore_error=True)
                raise
            return {
                "policy": "tunnel",
                "servers": servers,
                "backend": "systemd-resolved",
                "interface": iface,
            }
        original, mode, uid, gid = _read_resolv_file(RESOLV_CONF)
        existed = original is not None
        ensure_private_dir(self.store.base)
        backup_path = self.store.base / RESOLV_BACKUP_NAME
        if existed:
            write_private_atomic(backup_path, original or b"")
        content = _render_managed_resolv(servers, original)
        try:
            _write_resolv_file(
                RESOLV_CONF,
                content,
                mode=mode,
                uid=uid,
                gid=gid,
                create=not existed,
            )
        except Exception:
            if existed:
                try:
                    _write_resolv_file(
                        RESOLV_CONF,
                        original or b"",
                        mode=mode,
                        uid=uid,
                        gid=gid,
                    )
                except UplinkError:
                    pass
            else:
                try:
                    Path(RESOLV_CONF).unlink()
                except OSError:
                    pass
            try:
                backup_path.unlink()
            except OSError:
                pass
            raise
        return {
            "policy": "tunnel",
            "servers": servers,
            "backend": "resolv.conf",
            "path": str(RESOLV_CONF),
            "backup": str(backup_path),
            "existed": existed,
            "mode": mode,
            "uid": uid,
            "gid": gid,
        }

    def _restore_dns(self, live: dict) -> None:
        dns = live.get("dns")
        if not isinstance(dns, dict) or dns.get("policy") != "tunnel":
            return
        backend = dns.get("backend")
        if backend == "systemd-resolved":
            iface = dns.get("interface") or live.get("interface")
            if iface:
                _run(["resolvectl", "revert", str(iface)], ignore_error=True)
            return
        if backend != "resolv.conf":
            return
        path = Path(str(dns.get("path") or RESOLV_CONF))
        backup = Path(str(dns.get("backup") or ""))
        if bool(dns.get("existed", True)):
            try:
                raw = backup.read_bytes()
            except OSError as exc:
                raise UplinkError(f"cannot restore resolver backup: {exc}") from exc
            _write_resolv_file(
                path,
                raw,
                mode=int(dns.get("mode") or 0o644),
                uid=dns.get("uid"),
                gid=dns.get("gid"),
            )
            try:
                backup.unlink()
            except OSError:
                pass
        else:
            try:
                path.unlink(missing_ok=True)
            except OSError as exc:
                raise UplinkError(f"cannot remove managed {path}: {exc}") from exc

    def _downstream_iface(self) -> str | None:
        vpn = self.config.vpn
        if not vpn.enabled:
            return None
        if vpn.provider == "strongswan":
            if vpn.strongswan.xfrm_if_id:
                return f"xfrmi{vpn.strongswan.xfrm_if_id}"
            return None
        return vpn.interface

    def _cleanup_live(self, live: dict) -> None:
        self._restore_dns(live)
        ip = shutil.which("ip")
        table = live.get("route_table")
        prio = live.get("rule_priority")
        families = live.get("families") or ["4"]
        if ip:
            for family in families:
                flag = f"-{family}"
                if live.get("kind") == "wireguard":
                    _run([ip, flag, "rule", "del", "table", "main", "suppress_prefixlength", "0", "priority", str(prio)], ignore_error=True)
                    _run([ip, flag, "rule", "del", "not", "fwmark", str(live.get("fwmark")), "lookup", str(table), "priority", str(prio + 1)], ignore_error=True)
                elif live.get("kind") == "openvpn" and family == "4":
                    for addr in live.get("remote_ips") or []:
                        _run([ip, "-4", "rule", "del", "to", addr, "lookup", "main", "priority", str(prio)], ignore_error=True)
                    _run([ip, "-4", "rule", "del", "table", "main", "suppress_prefixlength", "0", "priority", str(prio + 1)], ignore_error=True)
                    _run([ip, "-4", "rule", "del", "lookup", str(table), "priority", str(prio + 2)], ignore_error=True)
                _run([ip, flag, "route", "flush", "table", str(table)], ignore_error=True)
        if live.get("kind") in {"wireguard", "openvpn"}:
            self._nft_delete()
        if live.get("kind") == "openvpn":
            pids: set[int] = set()
            pidfile = live.get("pidfile")
            config = live.get("config")
            if pidfile:
                try:
                    pid = int(Path(pidfile).read_text().strip())
                    if pid > 1 and _pid_is_openvpn(pid, config):
                        pids.add(pid)
                except (OSError, ValueError):
                    pass
            # A daemon that has not written (or has overwritten) its pidfile
            # must still be stopped before its TUN is removed.
            pids.update(_openvpn_pids(config))
            for pid in sorted(pids):
                _stop_openvpn_pid(pid, config)
        iface = live.get("interface")
        if iface and ip:
            present, _ = interface_state(iface)
            if present:
                if live.get("kind") == "wireguard":
                    if _is_wireguard(iface):
                        _run([ip, "link", "del", "dev", iface], ignore_error=True)
                else:
                    if _is_tun_interface(iface):
                        _run([ip, "link", "del", "dev", iface], ignore_error=True)
        if live.get("kind") == "wireguard" and live.get("backend") == "userspace" and live.get("daemon_pid"):
            try:
                os.kill(int(live["daemon_pid"]), signal.SIGTERM)
            except (OSError, ValueError):
                pass

    def apply(self) -> dict:
        cfg = self.config.uplink
        if not cfg.enabled:
            raise UplinkError("uplink is disabled; set uplink.enabled=true first")
        if _euid() != 0:
            raise UplinkError("uplink apply requires root (CAP_NET_ADMIN)")
        kind, name, profile = self._selected()
        live = self._load_live()
        if live is not None:
            self._cleanup_live(live)
            previous_iface = live.get("interface")
            if previous_iface and interface_state(previous_iface)[0]:
                raise UplinkError(
                    "previous uplink cleanup is incomplete; keeping live state"
                )
            self._clear_live()
        iface = cfg.interface
        if interface_state(iface)[0]:
            raise UplinkError(f"refusing to use existing interface {iface} not owned by Wyrmwood")
        if kind == "wireguard":
            result = self._apply_wireguard(name, profile)
        else:
            result = self._apply_openvpn(name, profile)
        return result

    def _apply_wireguard(self, name: str, profile: dict) -> dict:
        cfg = self.config.uplink
        try:
            runtime = ensure_wireguard(install=True)
        except WireguardRuntimeError as exc:
            raise UplinkError(str(exc)) from exc
        iface = cfg.interface
        private_key, preshared_key = self.store.read_keys(name)
        mark = int(profile.get("fwmark") or cfg.fwmark)
        allowed = list(profile.get("allowed_ips") or [])
        addresses = list(profile.get("addresses") or [])
        created = False
        daemon_pid: int | None = None
        live: dict | None = None
        try:
            if runtime["backend"] == "kernel":
                _run([shutil.which("ip") or "ip", "link", "add", "dev", iface, "type", "wireguard"])
                created = True
            else:
                go = runtime.get("wireguard_go")
                if not go:
                    raise UplinkError("wireguard-go backend selected but binary missing")
                proc = subprocess.Popen([go, iface], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                daemon_pid = proc.pid
                for _ in range(50):
                    if interface_state(iface)[0]:
                        break
                    time.sleep(0.1)
                if not interface_state(iface)[0]:
                    raise UplinkError("wireguard-go did not create the interface")
                created = True
            ip = shutil.which("ip") or "ip"
            wg = shutil.which("wg") or "wg"
            for addr in addresses:
                _run([ip, "addr", "replace", addr, "dev", iface])
            if profile.get("mtu"):
                _run([ip, "link", "set", "dev", iface, "mtu", str(int(profile["mtu"]))])
            text = render_config(
                private_key=private_key,
                public_key=str(profile["public_key"]),
                endpoint=str(profile["endpoint"]),
                allowed_ips=allowed,
                fwmark=mark,
                listen_port=profile.get("listen_port"),
                persistent_keepalive=profile.get("persistent_keepalive"),
                preshared_key=preshared_key,
            )
            _run([wg, "setconf", iface, "/dev/stdin"], input_text=text)
            _run([ip, "link", "set", "dev", iface, "up"])
            families = self._add_family_routes_rules(iface, allowed, mark)
            if "4" in families:
                sysctl = shutil.which("sysctl")
                if sysctl:
                    _run([sysctl, "-w", "net.ipv4.conf.all.src_valid_mark=1"], ignore_error=True)
            self._nft_create(
                iface,
                mark,
                kind="wireguard",
                downstream_iface=self._downstream_iface(),
            )
            _write_rp_filter(iface)
            live = {
                "version": 1,
                "kind": "wireguard",
                "name": name,
                "interface": iface,
                "backend": runtime["backend"],
                "daemon_pid": daemon_pid,
                "fwmark": mark,
                "route_table": cfg.route_table,
                "rule_priority": cfg.rule_priority,
                "families": families,
                "addresses": addresses,
                "allowed_ips": allowed,
                "public_key": str(profile["public_key"]),
                "created_interface": created,
                "dns": {"policy": cfg.dns_policy, "servers": []},
                "applied_at": now_iso(),
            }
            live["dns"] = self._apply_dns(profile, iface)
            self._write_live(live)
            self._write_public_status({"state": "applied", **live})
            dns_state = live["dns"]
            return {
                "status": "applied",
                "kind": "wireguard",
                "name": name,
                "interface": iface,
                "fwmark": mark,
                "route_table": cfg.route_table,
                "rule_priority": cfg.rule_priority,
                "routes": allowed,
                "rules": families,
                "nft_table": cfg.nft_table,
                "kill_switch": bool(cfg.kill_switch),
                "dns_policy": dns_state.get("policy", "unchanged"),
                "dns_servers": dns_state.get("servers", []),
                "created_interface": created,
            }
        except Exception as exc:
            if live is not None:
                self._cleanup_live(live)
            else:
                cleanup = {
                    "version": 1,
                    "kind": "wireguard",
                    "interface": iface,
                    "fwmark": mark,
                    "route_table": cfg.route_table,
                    "rule_priority": cfg.rule_priority,
                    "families": ["4", "6"] if any(":" in c for c in allowed) else ["4"],
                    "created_interface": created,
                    "daemon_pid": daemon_pid,
                    "dns": {"policy": "unchanged", "servers": []},
                }
                self._cleanup_live(cleanup)
            self._clear_live()
            if isinstance(exc, UplinkError):
                raise
            raise UplinkError(str(exc)) from exc

    def _apply_openvpn(self, name: str, profile: dict) -> dict:
        cfg = self.config.uplink
        try:
            openvpn = ensure_openvpn(install=True)
        except WireguardRuntimeError as exc:
            raise UplinkError(str(exc)) from exc
        iface = cfg.interface
        config_path = self.ovpn_store.verify_config(profile)
        remote_specs = [
            str(item)
            for item in (profile.get("remotes") or [profile.get("remote")])
            if item
        ]
        remote_ips: list[str] = []
        remote_endpoints: list[tuple[str, int]] = []
        for remote_spec in remote_specs:
            _host, remote_port_spec = _split_remote_spec(remote_spec)
            for addr in _resolve_host(remote_spec):
                if addr not in remote_ips:
                    remote_ips.append(addr)
                pair = (addr, remote_port_spec)
                if pair not in remote_endpoints:
                    remote_endpoints.append(pair)
        pidfile = config_path.parent / "openvpn.pid"
        logfile = config_path.parent / "openvpn.log"
        statusfile = config_path.parent / "openvpn-status.txt"
        for stale in (pidfile, statusfile):
            try:
                stale.unlink()
            except OSError:
                pass
        user, group = _openvpn_privdrop()
        live = {
            "version": 1,
            "kind": "openvpn",
            "name": name,
            "interface": iface,
            "route_table": cfg.route_table,
            "rule_priority": cfg.rule_priority,
            "families": ["4"],
            "remote_ips": remote_ips,
            "pidfile": str(pidfile),
            "statusfile": str(statusfile),
            "config": str(config_path),
            "config_sha256": profile.get("config_sha256"),
            "created_interface": True,
            "dns": {"policy": cfg.dns_policy, "servers": []},
            "applied_at": now_iso(),
        }
        cmd = [
            openvpn,
            "--config",
            str(config_path),
            "--cd",
            str(config_path.parent),
            "--user",
            user,
            "--script-security",
            "0",
            "--daemon",
            "--writepid",
            str(pidfile),
            "--log",
            str(logfile),
            "--status",
            str(statusfile),
            "5",
            "--status-version",
            "2",
        ]
        if group:
            cmd[cmd.index("--script-security"):cmd.index("--script-security")] = ["--group", group]
        try:
            _run(cmd, timeout=30)
            for _ in range(300):
                if interface_state(iface)[0]:
                    break
                time.sleep(0.1)
            if not interface_state(iface)[0]:
                raise UplinkError("OpenVPN did not bring up its interface")
            _run([shutil.which("ip") or "ip", "link", "set", "dev", iface, "up"], ignore_error=True)
            self._add_openvpn_routes_rules(iface, remote_ips)
            remote_port = 1194
            remote_spec = remote_specs[0] if remote_specs else ""
            if remote_spec:
                _h, _, _p = remote_spec.rpartition(":")
                if _h and _p.isdigit():
                    remote_port = int(_p)
            self._nft_create(
                iface,
                cfg.fwmark,
                kind="openvpn",
                remote_ips=remote_ips,
                remote_endpoints=remote_endpoints,
                remote_proto=str(profile.get("proto") or "udp"),
                downstream_iface=self._downstream_iface(),
            )
            _write_rp_filter(iface)
            live["dns"] = self._apply_dns(profile, iface)
            self._write_live(live)
            self._write_public_status({"state": "applied", **live})
            dns_state = live["dns"]
            return {
                "status": "applied",
                "kind": "openvpn",
                "name": name,
                "interface": iface,
                "route_table": cfg.route_table,
                "rule_priority": cfg.rule_priority,
                "remote_ips": remote_ips,
                "kill_switch": bool(cfg.kill_switch),
                "dns_policy": dns_state.get("policy", "unchanged"),
                "dns_servers": dns_state.get("servers", []),
                "created_interface": True,
            }
        except Exception as exc:
            self._cleanup_live(live)
            self._clear_live()
            if isinstance(exc, UplinkError):
                raise
            raise UplinkError(str(exc)) from exc

    def down(self) -> dict:
        live = self._load_live()
        if live is None:
            return {"status": "absent"}
        if _euid() != 0:
            raise UplinkError("uplink down requires root (CAP_NET_ADMIN)")
        self._cleanup_live(live)
        iface = live.get("interface")
        if iface and interface_state(iface)[0]:
            raise UplinkError("uplink cleanup is incomplete; keeping live state")
        self._clear_live()
        self._write_public_status(
            {
                "kind": live.get("kind"),
                "name": live.get("name"),
                "interface": live.get("interface"),
                "state": "not-applied",
            }
        )
        return {"status": "down", "name": live.get("name"), "interface": live.get("interface")}

    def verify(self) -> dict:
        live = self._load_live()
        if live is None:
            return {
                "state": "not-applied",
                "kind": None,
                "name": None,
                "interface": None,
                "present": False,
                "up": False,
                "handshake_age_s": None,
                "rx_bytes": None,
                "tx_bytes": None,
                "peer_fingerprint": None,
                "dns_policy": self.config.uplink.dns_policy,
                "dns_servers": [],
            }
        iface = str(live.get("interface") or "")
        present, up = interface_state(iface)
        dns = live.get("dns") if isinstance(live.get("dns"), dict) else {}
        base = {
            "kind": live.get("kind"),
            "name": live.get("name"),
            "interface": iface,
            "present": present,
            "up": up,
            "handshake_age_s": None,
            "rx_bytes": None,
            "tx_bytes": None,
            "peer_fingerprint": None,
            "dns_policy": dns.get("policy", self.config.uplink.dns_policy),
            "dns_servers": dns.get("servers", []),
        }
        if not present:
            return {"state": "absent", **base}
        if not up:
            return {"state": "down", **base}
        if live.get("kind") == "openvpn":
            pidfile = live.get("pidfile")
            alive = False
            if pidfile:
                try:
                    pid = int(Path(pidfile).read_text().strip())
                    os.kill(pid, 0)
                    alive = _pid_is_openvpn(pid, live.get("config"))
                except (OSError, ValueError):
                    alive = False
            fresh = _openvpn_status_fresh(live.get("statusfile"))
            return {"state": "up" if alive and fresh else "degraded", **base}
        wg = shutil.which("wg")
        if not wg:
            return {"state": "degraded", **base}
        try:
            proc = _run([wg, "show", iface, "dump"], ignore_error=True)
        except UplinkError:
            return {"state": "degraded", **base}
        if proc.returncode != 0:
            return {"state": "degraded", **base}
        wanted = str(live.get("public_key") or "")
        if not wanted:
            selected = self.store.selected()
            wanted = str(selected.get("public_key")) if selected else ""
        now = int(time.time())
        for line in (proc.stdout or "").splitlines()[1:]:
            fields = line.split("\t")
            if len(fields) < 8:
                continue
            pub = fields[0]
            if wanted and pub != wanted:
                continue
            latest = int(fields[4] or 0)
            age = max(0, now - latest) if latest > 0 else None
            base.update(
                {
                    "handshake_age_s": age,
                    "rx_bytes": int(fields[5] or 0),
                    "tx_bytes": int(fields[6] or 0),
                    "peer_fingerprint": public_key_fingerprint(pub),
                }
            )
            state = "up" if age is not None and age <= self.config.uplink.handshake_timeout else "degraded"
            return {"state": state, **base}
        return {"state": "degraded", **base}

    def reconcile(self) -> dict:
        """Watcher entry point: verify and re-apply when enabled and unhealthy."""
        if not self.config.uplink.enabled:
            return {"status": "disabled"}
        state = self.verify()
        if state.get("state") == "up":
            self._write_public_status(state)
            return {"status": "ok", **state}
        if _euid() != 0:
            raise UplinkError("uplink reconcile requires root (CAP_NET_ADMIN)")
        result = self.apply()
        verified = self.verify()
        if verified.get("state") == "up":
            self._write_public_status(verified)
        else:
            self._write_public_status(verified)
        return {"status": "reconciled", "apply": result, "live": verified}

    def applied_result(self) -> dict:
        """Public apply result reconstructed from the service's live state."""
        live = self._load_live()
        if live is None:
            raise UplinkError("uplink service did not write live state")
        cfg = self.config.uplink
        dns = live.get("dns") if isinstance(live.get("dns"), dict) else {}
        result = {
            "status": "applied",
            "kind": live.get("kind"),
            "name": live.get("name"),
            "interface": live.get("interface"),
            "route_table": live.get("route_table"),
            "rule_priority": live.get("rule_priority"),
            "kill_switch": bool(cfg.kill_switch),
            "dns_policy": dns.get("policy", cfg.dns_policy),
            "dns_servers": dns.get("servers", []),
            "created_interface": bool(live.get("created_interface", True)),
        }
        if live.get("kind") == "wireguard":
            result.update(
                {
                    "fwmark": live.get("fwmark"),
                    "routes": live.get("allowed_ips") or [],
                    "rules": live.get("families") or [],
                }
            )
        elif live.get("kind") == "openvpn":
            result["remote_ips"] = live.get("remote_ips") or []
        return result

    def status(self) -> dict:
        store_status = self.store.status()
        ovpn = self.ovpn_store.list()
        live = self.verify()
        return {
            "store": store_status,
            "openvpn": {
                "profiles": ovpn,
                "selected": (self.ovpn_store.selected() or {}).get("name"),
            },
            "live": live,
        }
