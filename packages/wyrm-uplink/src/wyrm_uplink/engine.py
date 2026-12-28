"""Uplink execution engine for WireGuard (kernel/userspace) and OpenVPN.

Applies the selected stored uplink profile to a dedicated interface with
WireGuard's improved rule-based routing (fwmark bypass + main specific-route
rule), or OpenVPN's equivalent host-route/main-suppress/full-table rules.
Records live state so teardown only removes what Wyrmwood created.
"""
from __future__ import annotations

import grp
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
from .uplink import UplinkError, UplinkStore, ensure_private_dir, render_config

LIVE_NAME = "live.json"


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
        if not nft:
            if self.config.uplink.kill_switch:
                raise UplinkError("uplink.kill_switch requires nftables (nft)")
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
        if self.config.uplink.kill_switch:
            lines.extend(
                [
                    f'add chain inet {table} output {{ type filter hook output priority 0; policy drop; }}',
                    f'add rule inet {table} output oifname "lo" accept',
                    f'add rule inet {table} output oifname "{iface}" accept',
                ]
            )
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
                "applied_at": now_iso(),
            }
            self._write_live(live)
            self._write_public_status({"state": "applied", **live})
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
                "dns_policy": "unchanged",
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
            self._write_live(live)
            self._write_public_status({"state": "applied", **live})
            return {
                "status": "applied",
                "kind": "openvpn",
                "name": name,
                "interface": iface,
                "route_table": cfg.route_table,
                "rule_priority": cfg.rule_priority,
                "remote_ips": remote_ips,
                "kill_switch": bool(cfg.kill_switch),
                "dns_policy": "unchanged",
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
            }
        iface = str(live.get("interface") or "")
        present, up = interface_state(iface)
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
        result = {
            "status": "applied",
            "kind": live.get("kind"),
            "name": live.get("name"),
            "interface": live.get("interface"),
            "route_table": live.get("route_table"),
            "rule_priority": live.get("rule_priority"),
            "kill_switch": bool(cfg.kill_switch),
            "dns_policy": "unchanged",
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
