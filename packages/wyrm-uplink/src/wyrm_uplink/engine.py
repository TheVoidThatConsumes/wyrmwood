"""Uplink execution engine for WireGuard (kernel/userspace) and OpenVPN.

Applies the selected stored uplink profile to a dedicated interface with
WireGuard's improved rule-based routing (fwmark bypass + main specific-route
rule), or OpenVPN's equivalent host-route/main-suppress/full-table rules.
Records live state so teardown only removes what Wyrmwood created.
"""
from __future__ import annotations

import json
import os
import shutil
import signal
import socket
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
from .uplink import UplinkError, UplinkStore, render_config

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


def _resolve_host(hostport: str) -> list[str]:
    host, _, port = hostport.rpartition(":")
    if not host:
        host, port = hostport, "1194"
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


class UplinkEngine:
    def __init__(self, config: Config) -> None:
        self.config = config
        self.store = UplinkStore(config)
        self.ovpn_store = OpenVpnStore(config)

    def _live_path(self) -> Path:
        return Path(self.config.state_dir) / "uplink" / LIVE_NAME

    def _load_live(self) -> dict | None:
        try:
            data = json.loads(self._live_path().read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def _write_live(self, data: dict) -> None:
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

    def _nft_create(self, iface: str, mark: int) -> None:
        nft = shutil.which("nft")
        if not nft:
            return
        table = self.config.uplink.nft_table
        _run([nft, "delete", "table", "inet", table], ignore_error=True)
        script = "\n".join(
            [
                f"add table inet {table}",
                f"add chain inet {table} premangle {{ type filter hook prerouting priority -150; policy accept; }}",
                f"add chain inet {table} postmangle {{ type filter hook postrouting priority -150; policy accept; }}",
                f"add rule inet {table} postmangle meta l4proto udp meta mark 0x{mark:x} ct mark set meta mark",
                f"add rule inet {table} premangle meta l4proto udp meta mark set ct mark",
            ]
        ) + "\n"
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
        if live.get("kind") == "wireguard":
            self._nft_delete()
        if live.get("kind") == "openvpn" and live.get("pidfile"):
            try:
                pid = int(Path(live["pidfile"]).read_text().strip())
                os.kill(pid, signal.SIGTERM)
                for _ in range(20):
                    try:
                        os.kill(pid, 0)
                    except OSError:
                        break
                    time.sleep(0.1)
            except (OSError, ValueError):
                pass
        iface = live.get("interface")
        if iface and ip:
            present, _ = interface_state(iface)
            if present:
                if live.get("kind") == "wireguard":
                    if _is_wireguard(iface):
                        _run([ip, "link", "del", "dev", iface], ignore_error=True)
                else:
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
        private_key = self.store.read_private_key(name)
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
            )
            _run([wg, "setconf", iface, "/dev/stdin"], input_text=text)
            _run([ip, "link", "set", "dev", iface, "up"])
            families = self._add_family_routes_rules(iface, allowed, mark)
            if "4" in families:
                sysctl = shutil.which("sysctl")
                if sysctl:
                    _run([sysctl, "-w", "net.ipv4.conf.all.src_valid_mark=1"], ignore_error=True)
            self._nft_create(iface, mark)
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
        config_path = self.ovpn_store.config_path(profile)
        if not config_path.is_file():
            raise UplinkError(f"OpenVPN config missing for {name}")
        remote = str(profile.get("remote") or "")
        remote_ips = _resolve_host(remote) if remote else []
        pidfile = config_path.parent / "openvpn.pid"
        logfile = config_path.parent / "openvpn.log"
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
            "config": str(config_path),
            "created_interface": True,
            "applied_at": now_iso(),
        }
        try:
            _run(
                [
                    openvpn,
                    "--config",
                    str(config_path),
                    "--cd",
                    str(config_path.parent),
                    "--daemon",
                    "--writepid",
                    str(pidfile),
                    "--log",
                    str(logfile),
                ],
                timeout=30,
            )
            for _ in range(60):
                if interface_state(iface)[0]:
                    break
                time.sleep(0.1)
            if not interface_state(iface)[0]:
                raise UplinkError("OpenVPN did not bring up its interface")
            _run([shutil.which("ip") or "ip", "link", "set", "dev", iface, "up"], ignore_error=True)
            self._add_openvpn_routes_rules(iface, remote_ips)
            _write_rp_filter(iface)
            self._write_live(live)
            return {
                "status": "applied",
                "kind": "openvpn",
                "name": name,
                "interface": iface,
                "route_table": cfg.route_table,
                "rule_priority": cfg.rule_priority,
                "remote_ips": remote_ips,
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
        self._clear_live()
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
                    alive = True
                except (OSError, ValueError):
                    alive = False
            return {"state": "up" if alive else "degraded", **base}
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
