"""Terminal presentation helpers for the Wyrmwood CLI.

The dashboard is deliberately dependency-free and only renders on a TTY.
Pipes, CI, and ``--json`` keep the plain machine-readable output.
"""
from __future__ import annotations

import os
import re
import shutil
import sys

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
CYAN = "\033[36m"
MAGENTA = "\033[35m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
RED = "\033[31m"
BLUE = "\033[34m"

_ANSI_RE = re.compile(r"\033\[[0-9;]*m")


def ansi_enabled(stream=None) -> bool:
    stream = stream or sys.stdout
    if os.environ.get("NO_COLOR") is not None:
        return False
    if os.environ.get("TERM", "") == "dumb":
        return False
    try:
        return bool(stream.isatty())
    except AttributeError:
        return False


def paint(text: str, color: str = "", *, bold: bool = False, enabled: bool = True) -> str:
    if not enabled:
        return text
    prefix = (BOLD if bold else "") + color
    return f"{prefix}{text}{RESET}" if prefix else text


def _visible_len(text: str) -> int:
    return len(_ANSI_RE.sub("", text))


def _state_style(state: str) -> tuple[str, str]:
    state = (state or "").strip().lower()
    if state in {"ok", "active", "online", "running", "configured", "up", "listening"}:
        return "●", GREEN
    if state in {"degraded", "warning", "warn", "limited"}:
        return "▲", YELLOW
    if state in {"critical", "failed", "fail", "down", "inactive", "blocked"}:
        return "✖", RED
    return "○", DIM


def chip(state: str, *, enabled: bool = True, label: str | None = None) -> str:
    icon, color = _state_style(state)
    text = f"{icon} {(label or state).upper()}"
    return paint(text, color, bold=True, enabled=enabled)


def logo(enabled: bool = True, width: int | None = None) -> str:
    """Pixel wordmark; compact banner when the terminal is narrow."""
    from .banner import (
        BANNER_ANSI,
        BANNER_COMPACT_ANSI,
        BANNER_COMPACT_PLAIN,
        BANNER_PLAIN,
    )

    if width is not None and width < 64:
        return paint("WYRMWOOD", CYAN, bold=True, enabled=enabled)
    compact = width is not None and width < 95
    if enabled:
        return BANNER_COMPACT_ANSI if compact else BANNER_ANSI
    return BANNER_COMPACT_PLAIN if compact else BANNER_PLAIN


def _truncate_visible(text: str, limit: int) -> str:
    """Truncate to a visible width without cutting ANSI escape sequences."""
    if limit <= 0:
        return ""
    if _visible_len(text) <= limit:
        return text
    out: list[str] = []
    visible = 0
    pos = 0
    for match in _ANSI_RE.finditer(text):
        segment = text[pos : match.start()]
        take = min(len(segment), limit - 1 - visible)
        if take > 0:
            out.append(segment[:take])
            visible += take
        if visible >= limit - 1:
            break
        out.append(match.group(0))
        pos = match.end()
    else:
        segment = text[pos:]
        take = min(len(segment), limit - 1 - visible)
        if take > 0:
            out.append(segment[:take])
    suffix = "…" + (RESET if "\033[" in text else "")
    return "".join(out) + suffix


def _box_lines(title: str, lines: list[str], width: int, enabled: bool) -> list[str]:
    width = max(24, width)
    inner = width - 2
    head = f"┤ {title} ├"
    fill = max(0, inner - _visible_len(head))
    top = "┌" + head + "─" * fill + "┐"
    out = [paint(top, CYAN, enabled=enabled)]
    for line in lines:
        text = line
        visible = _visible_len(text)
        if visible > inner - 2:
            text = _truncate_visible(text, inner - 3)
            visible = _visible_len(text)
        out.append(
            paint("│ ", CYAN, enabled=enabled)
            + text
            + " " * max(0, inner - visible - 1)
            + paint("│", CYAN, enabled=enabled)
        )
    out.append(paint("└" + "─" * inner + "┘", CYAN, enabled=enabled))
    return out


def _side_by_side(
    left: tuple[str, list[str]],
    right: tuple[str, list[str]],
    width: int,
    enabled: bool,
) -> list[str]:
    if width < 60:
        return _box_lines(left[0], left[1], width, enabled) + _box_lines(
            right[0], right[1], width, enabled
        )
    gap = 1
    left_width = (width - gap) // 2
    right_width = width - gap - left_width
    left_box = _box_lines(left[0], left[1], left_width, enabled)
    right_box = _box_lines(right[0], right[1], right_width, enabled)
    height = max(len(left_box), len(right_box))
    left_box += [""] * (height - len(left_box))
    right_box += [""] * (height - len(right_box))
    out = []
    for lline, rline in zip(left_box, right_box):
        pad = max(0, left_width - _visible_len(lline))
        out.append(lline + " " * pad + " " * gap + rline)
    return out


def _human_int(value) -> str:
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return "-"


def _age(seconds) -> str:
    try:
        seconds = int(seconds)
    except (TypeError, ValueError):
        return "-"
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m"
    return f"{seconds // 3600}h"


def render_dashboard(
    status_data: dict,
    health_data: dict,
    *,
    version: str,
    host: str,
    enabled: bool = True,
    width: int | None = None,
) -> str:
    width = width or shutil.get_terminal_size((100, 30)).columns
    width = max(40, min(108, width))
    health = health_data.get("health", {})
    capture = health.get("capture", {})
    detector = health.get("detector", {})
    vpn = health.get("vpn", {})
    sink = health.get("sink", {})
    disk = health.get("disk", {})
    overall = health_data.get("status", "unknown")
    severity = health_data.get("severity", "")
    alerts = status_data.get("alerts", {})
    outbox = status_data.get("outbox", {})
    reasons = health.get("reasons") or []

    lines = [
        logo(enabled, width=width),
        paint("  WYRMWOOD", CYAN, bold=True, enabled=enabled)
        + paint("  //  802.11 SECURITY SENSOR", DIM, enabled=enabled),
        paint(f"  {host}  ·  v{version}", DIM, enabled=enabled),
        "",
        "  "
        + chip(overall, enabled=enabled, label=overall)
        + "  "
        + chip(capture.get("state", "unknown"), enabled=enabled, label="capture")
        + "  "
        + chip(detector.get("state", "unknown"), enabled=enabled, label="detector"),
    ]
    if severity and severity != overall:
        lines.append(
            paint(f"  severity  {severity}", YELLOW, enabled=enabled)
        )
    if reasons:
        lines.append(paint("  " + " · ".join(str(r) for r in reasons), YELLOW, enabled=enabled))
    lines.append("")

    sensor_lines = [
        f"capture    {chip(capture.get('state', 'unknown'), enabled=enabled)}",
        f"monitor    {capture.get('interface', '-')}  channel {capture.get('channel', '-')}",
        f"fresh      {_age(capture.get('last_pcap_age_s'))}  ·  drops "
        + paint(
            f"{capture.get('drop_pct', 0)}%",
            RED
            if float(capture.get("drop_pct", 0) or 0) >= float(capture.get("drop_budget_pct", 2) or 2)
            else YELLOW
            if float(capture.get("drop_pct", 0) or 0) >= float(capture.get("drop_warn_pct", 0.5) or 0.5)
            else GREEN,
            enabled=enabled,
        ),
        f"restarts   {capture.get('restarts', 0)}",
    ]
    detection_lines = [
        f"frames/h   {_human_int(detector.get('frames_processed_1h', 0))}",
        f"devices    {_human_int(detector.get('devices_tracked', 0))}",
        f"backlog    {detector.get('backlog_pcaps', 0)} pcap(s)",
        f"alerts     {_human_int(alerts.get('count', 0))} total",
    ]
    lines += _side_by_side(("SENSOR", sensor_lines), ("DETECTION", detection_lines), width, enabled)
    lines.append("")

    vpn_label = "configured" if vpn.get("applied") else vpn.get("state", "disabled")
    vpn_lines = [
        f"provider   {vpn.get('provider') or 'disabled'}",
        f"state      {chip(vpn_label, enabled=enabled)}",
        f"tunnel     {vpn.get('interface') or '-'}",
        f"suricata   {chip('active' if health.get('vpn_suricata', {}).get('suricata_active') else 'inactive', enabled=enabled)}",
    ]
    sink_lines = [
        f"ocelli     "
        + (
            "configured"
            if any(sink.get(key) for key in ("accepted", "pending", "blocked", "dead"))
            else "idle"
        ),
        f"outbox     {outbox.get('pending', 0)} pending  ·  "
        f"{outbox.get('inflight', 0)} inflight  ·  {outbox.get('accepted', 0)} accepted",
        f"dead       {sink.get('dead', 0)}  ·  blocked {sink.get('blocked', 0)}",
        f"disk       {disk.get('free_pct', 0)}% free  ·  {round(disk.get('free_bytes', 0) / 1024**3, 1)} GiB",
    ]
    lines += _side_by_side(("VPN", vpn_lines), ("SINKS / DISK", sink_lines), width, enabled)
    lines.append("")

    last = alerts.get("last") or {}
    if last:
        lines.append(
            paint("  last alert  ", DIM, enabled=enabled)
            + paint(
                f"{last.get('timestamp', '-')}  {last.get('type', '-')}  {last.get('severity', '-')}",
                MAGENTA,
                enabled=enabled,
            )
        )
    else:
        lines.append(paint("  last alert  none on record", DIM, enabled=enabled))
    footer = (
        "  doctor · alerts · status"
        if width < 60
        else "  doctor  ·  alerts  ·  report  ·  status --json"
    )
    lines += ["", paint(footer, DIM, enabled=enabled)]
    return "\n".join(lines)
