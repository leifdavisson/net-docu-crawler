# Copyright (C) 2026 Leif Davisson <leifdavisson@gmail.com>
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

"""
Spindle the Spider — Kawaii Neon Synthwave & 90s Nostalgia CLI mascot,
waiting banners, and phase-aware crawling/knitting animations for
Net-Docu-Crawler.

Inspired by late-80s/90s ANSI BBS art, Winamp equalizers, Tamagotchi
pixel buddies, Lisa Frank neon palettes, and VHS/cassette synthwave.
Spindle works the IDF closet shift wearing oversized round glasses and
glowing headphones, listening to tunes while crawling patch cables,
tapping his tablet, and knitting tidy network reports.

All animations automatically disable themselves when stdout is not a TTY,
when ``NO_COLOR`` or ``NET_DOCU_NO_MASCOT`` is set, or when ``--no-mascot``
is passed so CI pipelines, redirected logs, and tests stay completely clean.
"""

from __future__ import annotations

import logging
import os
import re
import sys
import threading
from typing import TextIO

# Kawaii Neon / Synthwave / Lisa Frank 256-color ANSI palette
RESET = "\033[0m"
BOLD = "\033[1m"
PINK = "\033[38;5;213m"  # Bubblegum neon pink
MAGENTA = "\033[38;5;206m"  # Synthwave hot magenta
CYAN = "\033[38;5;51m"  # Electric cyan
LAVENDER = "\033[38;5;183m"  # Soft pastel lavender
MINT = "\033[38;5;121m"  # Cozy neon mint
SUNSET = "\033[38;5;221m"  # Warm 80s arcade gold/peach
DIM_INDIGO = "\033[38;5;61m"  # Deep plum/indigo border

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

# Module-level toggle controlled by CLI (--no-mascot) or env vars
_MASCOT_DISABLED: bool = False
_ACTIVE_LOCK = threading.Lock()
_ACTIVE_SPINNER: SpindleActivity | None = None
_ORIG_STREAM_EMIT = logging.StreamHandler.emit
_LOG_HOOK_INSTALLED: bool = False


def _spindle_safe_stream_emit(self: logging.StreamHandler, record: logging.LogRecord) -> None:
    """Clear any active Spindle spinner line before a logging StreamHandler writes."""
    with _ACTIVE_LOCK:
        active = _ACTIVE_SPINNER
    if active is not None and active.enabled:
        with active._lock:
            active._clear_line()
            _ORIG_STREAM_EMIT(self, record)
        return
    _ORIG_STREAM_EMIT(self, record)


def _install_log_hook() -> None:
    global _LOG_HOOK_INSTALLED
    if not _LOG_HOOK_INSTALLED:
        logging.StreamHandler.emit = _spindle_safe_stream_emit  # type: ignore[method-assign]
        _LOG_HOOK_INSTALLED = True


def _uninstall_log_hook() -> None:
    global _LOG_HOOK_INSTALLED
    if _LOG_HOOK_INSTALLED:
        logging.StreamHandler.emit = _ORIG_STREAM_EMIT  # type: ignore[method-assign]
        _LOG_HOOK_INSTALLED = False


def set_mascot_enabled(enabled: bool) -> None:
    """Explicitly enable or disable Spindle CLI banners and animations."""
    global _MASCOT_DISABLED
    _MASCOT_DISABLED = not enabled


def is_mascot_enabled(stream: TextIO | None = None, *, force: bool = False) -> bool:
    """Return True if Spindle banners/animations should render on *stream*."""
    if _MASCOT_DISABLED and not force:
        return False
    if os.environ.get("NET_DOCU_NO_MASCOT", "").strip().lower() in ("1", "true", "yes"):
        if not force:
            return False
    if os.environ.get("CI", "").strip().lower() in ("1", "true", "yes") and not force:
        return False
    if force:
        return True
    target = stream if stream is not None else sys.stdout
    try:
        return bool(target.isatty())
    except Exception:
        return False


def supports_color(stream: TextIO | None = None, *, force: bool = False) -> bool:
    """Return True if ANSI color codes are safe to emit on *stream*."""
    if os.environ.get("NO_COLOR") is not None and not force:
        return False
    if os.environ.get("TERM", "").lower() == "dumb" and not force:
        return False
    if force:
        return True
    target = stream if stream is not None else sys.stdout
    try:
        return bool(target.isatty())
    except Exception:
        return False


def supports_unicode(stream: TextIO | None = None) -> bool:
    """Return True if *stream* encoding can safely emit Unicode box/music glyphs."""
    target = stream if stream is not None else sys.stdout
    encoding = (getattr(target, "encoding", None) or "utf-8").lower()
    return "utf" in encoding


def _c(color: str, text: str, use_color: bool) -> str:
    return f"{color}{text}{RESET}" if use_color else text


def _visible_len(text: str) -> int:
    """Return display length of *text* after stripping ANSI SGR codes."""
    return len(_ANSI_RE.sub("", text))


def _box_line(content: str, inner_width: int, *, border_char: str, border_color: str, use_color: bool) -> str:
    """Pad *content* to exact *inner_width* and wrap with left/right box borders."""
    pad = max(0, inner_width - _visible_len(content))
    bar = _c(border_color, border_char, use_color)
    return f"{bar} {content}{' ' * pad} {bar}"


def spindle_emit(message: str, *, stream: TextIO | None = None) -> None:
    """
    Print *message* cleanly above any active Spindle animation line.

    When no animation is active (or in non-TTY / test environments), this
    behaves identically to ``print(message)``.
    """
    with _ACTIVE_LOCK:
        active = _ACTIVE_SPINNER
        if active is not None and active.enabled:
            active._write_above(message)
            return
    if stream is not None:
        print(message, file=stream)
    else:
        print(message)


def render_startup_banner(
    *,
    use_color: bool = True,
    use_unicode: bool = True,
    subtitle: str = "Zero-Blast-Radius Network Discovery & Documentation",
) -> str:
    """Return Spindle's 90s ANSI-BBS / Winamp kawaii neon startup banner."""
    inner_w = 70
    if use_unicode:
        top = _c(MAGENTA, "╔" + "═" * (inner_w + 2) + "╗", use_color)
        mid = _c(DIM_INDIGO, "╠" + "─" * (inner_w + 2) + "╣", use_color)
        bot = _c(CYAN, "╚" + "═" * (inner_w + 2) + "╝", use_color)

        legs = _c(PINK, "/|\\", use_color)
        rows = [
            (
                f"  {_c(CYAN, '♪', use_color)}  {_c(PINK, '╭───╮', use_color)}  {_c(MAGENTA, '♫', use_color)}   "
                f"{_c(BOLD + PINK, 'NET-DOCU-CRAWLER', use_color)} {_c(SUNSET, '✦', use_color)} "
                f"{_c(BOLD + CYAN, 'SPINDLE THE SPIDER', use_color)}"
            ),
            (
                f" {_c(CYAN, '((', use_color)}{_c(LAVENDER, '(◉_◉)', use_color)}{_c(CYAN, '))', use_color)}  "
                f"{_c(MINT, subtitle, use_color)}"
            ),
            (
                f"  {legs}{_c(CYAN, '[▪▫]', use_color)}{legs}  "
                f"{_c(LAVENDER, 'IDF Closet Shift: glasses on, tablet ready, labeling...', use_color)}"
            ),
            (
                f" {_c(DIM_INDIGO, '═╩═╩═╩═╩═', use_color)}  "
                f"{_c(SUNSET, 'NOW PLAYING:', use_color)} "
                f"{_c(CYAN, '▁▃▆█▅▇▃▁', use_color)} "
                f"{_c(PINK, '90s IDF Synthwave (Side A)', use_color)}"
            ),
        ]
        footer = (
            f"{_c(CYAN, '[', use_color)}{_c(MINT, 'READ-ONLY', use_color)}{_c(CYAN, ']', use_color)} "
            f"{_c(DIM_INDIGO, '·', use_color)} "
            f"{_c(SUNSET, '128kbps', use_color)} {_c(LAVENDER, 'STEREO', use_color)} "
            f"{_c(DIM_INDIGO, '·', use_color)} "
            f"{_c(PINK, 'pass --no-mascot for plain logs', use_color)}"
        )
        body_lines = [_box_line(r, inner_w, border_char="║", border_color=LAVENDER, use_color=use_color) for r in rows]
        foot_line = _box_line(footer, inner_w, border_char="║", border_color=CYAN, use_color=use_color)
        return "\n" + "\n".join([top, *body_lines, mid, foot_line, bot]) + "\n"

    top = "+" + "=" * (inner_w + 2) + "+"
    mid = "+" + "-" * (inner_w + 2) + "+"
    rows = [
        "  ~  (o_o)  ~   NET-DOCU-CRAWLER * SPINDLE THE SPIDER",
        f" /|\\[===]/|\\    {subtitle}",
        " ===^===^===    NOW PLAYING: |||=||= 90s IDF Synthwave (Side A)",
    ]
    footer = "[READ-ONLY] * 128kbps STEREO * pass --no-mascot for plain logs"
    body_lines = [_box_line(r, inner_w, border_char="|", border_color="", use_color=False) for r in rows]
    foot_line = _box_line(footer, inner_w, border_char="|", border_color="", use_color=False)
    return "\n" + "\n".join([top, *body_lines, mid, foot_line, top]) + "\n"


def render_completion_banner(
    runtime_str: str,
    *,
    device_count: int | None = None,
    use_color: bool = True,
    use_unicode: bool = True,
) -> str:
    """Return Spindle's retro arcade / Winamp 'STAGE CLEAR' completion banner."""
    summary = f"All cables labeled in {runtime_str}"
    if device_count is not None:
        summary = f"{device_count} device(s) mapped & labeled in {runtime_str}"
    inner_w = 70
    if use_unicode:
        spindle_legs = _c(PINK, "/\\", use_color)
        line1 = (
            f"{_c(SUNSET, '★', use_color)} {_c(CYAN, '♪ ♫', use_color)} "
            f"{spindle_legs}{_c(LAVENDER, '(✧◡✧)', use_color)}{spindle_legs} "
            f"{_c(BOLD + MINT, 'STAGE CLEAR — Spindle finished the IDF shift!', use_color)} "
            f"{_c(SUNSET, '★', use_color)}"
        )
        line2 = (
            f"  {_c(PINK, '✦', use_color)} {_c(LAVENDER, summary, use_color)} "
            f"{_c(DIM_INDIGO, '·', use_color)} {_c(CYAN, 'Be kind, rewind your configs!', use_color)}"
        )
        inner_w = max(inner_w, _visible_len(line1), _visible_len(line2))
        top = _c(CYAN, "╭" + "─" * (inner_w + 2) + "╮", use_color)
        bot = _c(PINK, "╰" + "─" * (inner_w + 2) + "╯", use_color)
        return (
            "\n"
            + "\n".join(
                [
                    top,
                    _box_line(line1, inner_w, border_char="│", border_color=LAVENDER, use_color=use_color),
                    _box_line(line2, inner_w, border_char="│", border_color=LAVENDER, use_color=use_color),
                    bot,
                ]
            )
            + "\n"
        )
    return f"\n* /\\(^_^)/\\ STAGE CLEAR - Spindle finished the IDF shift! * {summary}\n"


def print_startup_banner(
    stream: TextIO | None = None,
    *,
    subtitle: str = "Zero-Blast-Radius Network Discovery & Documentation",
    force: bool = False,
) -> bool:
    """Print Spindle's startup banner if mascot output is enabled. Returns True if printed."""
    target = stream if stream is not None else sys.stdout
    if not is_mascot_enabled(target, force=force):
        return False
    banner = render_startup_banner(
        use_color=supports_color(target, force=force),
        use_unicode=supports_unicode(target),
        subtitle=subtitle,
    )
    target.write(banner)
    target.flush()
    return True


def print_completion_banner(
    runtime_str: str,
    *,
    device_count: int | None = None,
    stream: TextIO | None = None,
    force: bool = False,
) -> bool:
    """Print Spindle's completion banner if mascot output is enabled. Returns True if printed."""
    target = stream if stream is not None else sys.stdout
    if not is_mascot_enabled(target, force=force):
        return False
    banner = render_completion_banner(
        runtime_str,
        device_count=device_count,
        use_color=supports_color(target, force=force),
        use_unicode=supports_unicode(target),
    )
    target.write(banner)
    target.flush()
    return True


# Dancing Winamp-style 4-band equalizer bars for interactive frames
_EQ_UNICODE = ["▁▅▂▇", "▃▇▅▂", "▆▂█▄", "▄█▃▆", "▂▄▇▃", "▅▂▆█"]
_EQ_ASCII = [".|=|", "|=|.", "||.|", ".||=", "|.||", "=||."]

# Bouncing retro 90s scanner bar (KITT / Win95 defrag style) for indeterminate waits
_SCAN_BAR_UNICODE = [
    "▓█▓░░░░░",
    "░▓█▓░░░░",
    "░░▓█▓░░░",
    "░░░▓█▓░░",
    "░░░░▓█▓░",
    "░░░░░▓█▓",
    "░░░░▓█▓░",
    "░░░▓█▓░░",
    "░░▓█▓░░░",
    "░▓█▓░░░░",
]
_SCAN_BAR_ASCII = [
    "#=#.....",
    ".#=#....",
    "..#=#...",
    "...#=#..",
    "....#=#.",
    ".....#=#",
    "....#=#.",
    "...#=#..",
    "..#=#...",
    ".#=#....",
]


def _render_progress_bar(done: int, total: int | None, idx: int, *, use_unicode: bool) -> str:
    """Return a Win95/arcade segmented progress bar or a bouncing scanner bar."""
    width = 8
    if total is not None and total > 0:
        ratio = max(0.0, min(1.0, done / total))
        filled = int(round(ratio * width))
        if use_unicode:
            bar = "█" * filled + "░" * (width - filled)
        else:
            bar = "#" * filled + "." * (width - filled)
        pct = int(round(ratio * 100))
        return f"[{bar}] {done}/{total} ({pct}%)"
    bars = _SCAN_BAR_UNICODE if use_unicode else _SCAN_BAR_ASCII
    return f"[{bars[idx % len(bars)]}]"


# Phase-specific frame sets (Unicode & ASCII fallback)
# Each frame depicts Spindle doing the exact IDF/network task underway.
PHASE_FRAMES_UNICODE: dict[str, tuple[str, list[str]]] = {
    "scan": (
        "Listening for SSH/Telnet handshakes (no 56k screech!)...",
        [
            "♪ /(◉_◉)\\  rack LEDs blinking",
            "♫ \\(◉_◉)/  rack LEDs blinking",
            "♪ /(◔_◔)\\  checking patch panel",
            "♫ \\(◔_◔)/  checking patch panel",
        ],
    ),
    "crawl": (
        "Crawling patch cables & reading live device state...",
        [
            "═/(◕◡◕)\\═══════",
            "══\\(◕◡◕)/══════",
            "═══/(◕◡◕)\\═════",
            "════\\(◕◡◕)/════",
            "═════/(◕◡◕)\\═══",
            "══════\\(◕◡◕)/══",
            "═══════/(◕◡◕)\\═",
            "══════\\(◕◡◕)/══",
            "═════/(◕◡◕)\\═══",
            "════\\(◕◡◕)/════",
            "═══/(◕◡◕)\\═════",
            "══\\(◕◡◕)/══════",
        ],
    ),
    "hop": (
        "Tracing CDP/LLDP uplinks to neighbor switches...",
        [
            "~* /(◔◡◔)\\ ~~~ ◈",
            "~~* \\(◔◡◔)/ ~~ ◈",
            "~~~* /(◔◡◔)\\ ~ ◈",
            "~~~~* \\(◔◡◔)/  ◈",
            "~~~* /(◔◡◔)\\ ~ ◈",
            "~~* \\(◔◡◔)/ ~~ ◈",
        ],
    ),
    "enrich": (
        "Tapping handheld tablet for HTTP/TLS & SNMP badges...",
        [
            "[▫▪▫] /(•◡•)\\",
            "[▪▫▪] \\(•◡•)/",
            "[▫▪▪] /(◕◡◕)\\",
            "[▪▪▫] \\(◕◡◕)/",
        ],
    ),
    "stitch": (
        "Weaving bidirectional L2/L3 topology web & trunk audit...",
        [
            "╲╱╲ /(^◡^)\\ ╱╲╱",
            "╱╲╱ \\(^◡^)/ ╲╱╲",
            "╲◈╲ /(✧◡✧)\\ ╱◈╱",
            "╱╲╱ \\(^◡^)/ ╲╱╲",
        ],
    ),
    "report": (
        "Knitting tidy Markdown reports, Mermaid diagrams & CSVs...",
        [
            "╲×╱ /(✧◡✧)\\ ~◯  knit one, purl one",
            "╱+╲ \\(◕◡◕)/ ~~◯ knit one, purl one",
            "╲×╱ /(✧◡✧)\\ ~~~◯ casting off CSVs",
            "╱✦╲ \\(✧◡✧)/ ~~◯  casting off CSVs",
        ],
    ),
    "reparse": (
        "Rewinding saved IDF session tapes on Spindle's deck...",
        [
            "◄◄ REW [▪▫▫] /(◕◡◕)\\",
            "◄◄ REW [▫▪▫] \\(◕◡◕)/",
            "◄◄ REW [▫▫▪] /(◕◡◕)\\",
            "◄◄ REW [▪▪▪] \\(✧◡✧)/",
        ],
    ),
}

PHASE_FRAMES_ASCII: dict[str, tuple[str, list[str]]] = {
    "scan": (
        "Listening for SSH/Telnet handshakes...",
        [
            "/(o_o)\\ rack LEDs",
            "\\(o_o)/ rack LEDs",
        ],
    ),
    "crawl": (
        "Crawling patch cables & reading live device state...",
        [
            "=/(o_o)\\=====",
            "==\\(o_o)/====",
            "===/(o_o)\\===",
            "====\\(o_o)/==",
            "=====/(o_o)\\=",
            "====\\(o_o)/==",
            "===/(o_o)\\===",
            "==\\(o_o)/====",
        ],
    ),
    "hop": (
        "Tracing CDP/LLDP uplinks to neighbor switches...",
        [
            "~ /(o_o)\\ ~~~",
            "~~ \\(o_o)/ ~~",
            "~~~ /(o_o)\\ ~",
            "~~ \\(o_o)/ ~~",
        ],
    ),
    "enrich": (
        "Tapping handheld tablet for HTTP/TLS & SNMP badges...",
        [
            "[.-.] /(o_o)\\",
            "[-.-] \\(o_o)/",
        ],
    ),
    "stitch": (
        "Weaving bidirectional L2/L3 topology web & trunk audit...",
        [
            "\\/\\ /(^_^)\\ /\\/",
            "/\\/ \\(^_^)/ \\/\\",
        ],
    ),
    "report": (
        "Knitting tidy Markdown reports, Mermaid diagrams & CSVs...",
        [
            "\\x/ /(^_^)\\ ~O  knit one, purl one",
            "/+\\ \\(o_o)/ ~~O knit one, purl one",
            "\\x/ /(^_^)\\ ~~~O casting off CSVs",
        ],
    ),
    "reparse": (
        "Rewinding saved IDF session tapes on Spindle's deck...",
        [
            "<< REW [.-.] /(o_o)\\",
            "<< REW [-.-] \\(o_o)/",
        ],
    ),
}


class SpindleActivity:
    """
    Context manager displaying a phase-appropriate Spindle waiting/crawling/knitting
    animation with a retro Winamp equalizer and segmented progress bar in
    interactive terminals.

    When stdout is not a TTY (or ``--no-mascot`` / ``NO_COLOR`` / ``CI`` is set),
    this becomes a zero-overhead no-op context manager with no background thread.
    """

    def __init__(
        self,
        phase: str = "crawl",
        message: str | None = None,
        *,
        total: int | None = None,
        stream: TextIO | None = None,
        interval: float = 0.14,
        force: bool = False,
    ) -> None:
        self.phase = phase if phase in PHASE_FRAMES_UNICODE else "crawl"
        self._stream = stream if stream is not None else sys.stdout
        self._interval = max(0.05, float(interval))
        self._enabled = is_mascot_enabled(self._stream, force=force)
        self._use_color = supports_color(self._stream, force=force)
        self._use_unicode = supports_unicode(self._stream)
        frame_map = PHASE_FRAMES_UNICODE if self._use_unicode else PHASE_FRAMES_ASCII
        default_msg, self._frames = frame_map[self.phase]
        self._message = message or default_msg
        self._total = total
        self._done = 0
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._frame_idx = 0

    @property
    def enabled(self) -> bool:
        return self._enabled

    def update(self, *, done: int | None = None, total: int | None = None, message: str | None = None) -> None:
        """Update live progress counts or status text while Spindle is animating."""
        with self._lock:
            if done is not None:
                self._done = done
            if total is not None:
                self._total = total
            if message is not None:
                self._message = message

    def format_frame(self, idx: int) -> str:
        """Format a single animation line for *idx* (useful for tests and rendering)."""
        frame = self._frames[idx % len(self._frames)]
        eq_list = _EQ_UNICODE if self._use_unicode else _EQ_ASCII
        eq = eq_list[idx % len(eq_list)]
        with self._lock:
            msg = self._message
            done = self._done
            total = self._total

        bar = _render_progress_bar(done, total, idx, use_unicode=self._use_unicode)
        if self._use_color:
            tag = f"{PINK}{BOLD}Spindle{RESET}"
            eq_s = f"{SUNSET}{eq}{RESET}"
            bar_s = f"{MINT}{bar}{RESET}"
            anim = f"{CYAN}{frame}{RESET}"
            body = f"{LAVENDER}{msg}{RESET}"
            return f"{tag} {eq_s} {bar_s} {anim}  {body}"
        return f"Spindle {eq} {bar} {frame}  {msg}"

    def _clear_line(self) -> None:
        try:
            self._stream.write("\r\033[2K" if self._use_color else "\r" + " " * 110 + "\r")
            self._stream.flush()
        except Exception:
            pass

    def _write_above(self, message: str) -> None:
        """Clear the spinner line, print *message*, and let the next tick redraw."""
        with self._lock:
            self._clear_line()
            try:
                self._stream.write(f"{message}\n")
                self._stream.flush()
            except Exception:
                pass

    def _run(self) -> None:
        while not self._stop_event.is_set():
            line = self.format_frame(self._frame_idx)
            self._frame_idx += 1
            with self._lock:
                try:
                    prefix = "\r\033[2K" if self._use_color else "\r"
                    self._stream.write(f"{prefix}{line}")
                    self._stream.flush()
                except Exception:
                    break
            self._stop_event.wait(self._interval)
        with self._lock:
            self._clear_line()

    def __enter__(self) -> SpindleActivity:
        global _ACTIVE_SPINNER
        if self._enabled:
            with _ACTIVE_LOCK:
                _ACTIVE_SPINNER = self
                _install_log_hook()
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._run,
                name=f"spindle-{self.phase}",
                daemon=True,
            )
            self._thread.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        global _ACTIVE_SPINNER
        if self._thread is not None:
            self._stop_event.set()
            self._thread.join(timeout=1.0)
            self._thread = None
            with self._lock:
                self._clear_line()
        with _ACTIVE_LOCK:
            if _ACTIVE_SPINNER is self:
                _ACTIVE_SPINNER = None
                _uninstall_log_hook()
