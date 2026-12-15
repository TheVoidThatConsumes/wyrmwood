"""Precomputed CLI artwork: pixel WYRMWOOD wordmark with a branch Y.

The Y is the second glyph (the branch with the descending tail); it is
tinted magenta in the ANSI version. Two sizes keep the banner inside
narrow terminals without wrapping.
"""

BANNER_LINES = [
    '                                                                                      █████',
    '                                                                                       ███',
    '████  ██  ████ █████ ███  ███████  █████████████  █████ ███ ████  ██████   ██████  ███████',
    ' ███  ███ ███   ███  ███  ███  ███  ███  ███ ███   ███  ███  ███ ███  ███ ███  ███ ██  ███',
    ' ███ ████ ███   ███  ███   ██       ███  ███ ███   ███  ███ ███  ███  ███ ███  ███ ██  ███',
    '  ██████████    ████████  ████     ████  ███ ████    █████████    ███████ ███████  ████████  █',
    '                   █████  █                  █                      ██       ██      ██',
    '                ███  ███',
    '                 ██████',
]
BANNER_COMPACT_LINES = [
    '                                                         ███',
    '██  █ ███ ██  ██ █████ ████████  ███ █  ██  ███   ███  ████',
    '██ ██  ██ ██ ██  ██  █ ██  ██ ██ ██  ██ ██ ██ ██ ██ ████  █',
    ' ███████  ██ ██  ██    ███ ██ ██  ███████  ██ ██ ██ ████ ███',
    '  █  ██    █ ██  ██    ██  █  ██   ██  █    ███   ██   ████  █',
    '           █ ██',
    '           ███',
]

BANNER_Y_COLS = (15, 24)
BANNER_COMPACT_Y_COLS = (9, 16)

BANNER_PLAIN = "\n".join(BANNER_LINES)
BANNER_COMPACT_PLAIN = "\n".join(BANNER_COMPACT_LINES)


def _render_ansi(lines: list[str], y_cols: tuple[int, int]) -> str:
    y0, y1 = y_cols
    rendered = []
    for line in lines:
        parts: list[str] = []
        current: str | None = None
        for col, ch in enumerate(line):
            color = "\033[1;35m" if y0 <= col <= y1 else "\033[1;36m"
            if color != current:
                parts.append(color)
                current = color
            parts.append(ch)
        parts.append("\033[0m")
        rendered.append("".join(parts))
    return "\n".join(rendered)


BANNER_ANSI = _render_ansi(BANNER_LINES, BANNER_Y_COLS)
BANNER_COMPACT_ANSI = _render_ansi(BANNER_COMPACT_LINES, BANNER_COMPACT_Y_COLS)
