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

"""Unit tests for Spindle the Spider CLI mascot banners and phase animations."""

import io
import logging
import time

import pytest

from net_docu_crawler import crawler, mascot


class _FakeTTY(io.StringIO):
    """In-memory stream that reports itself as an interactive UTF-8 TTY."""

    def __init__(self, encoding: str = "utf-8") -> None:
        super().__init__()
        self._encoding = encoding

    @property
    def encoding(self) -> str:
        return self._encoding

    def isatty(self) -> bool:
        return True


def test_startup_and_completion_banners_unicode_and_ascii():
    uni = mascot.render_startup_banner(use_color=False, use_unicode=True)
    assert "NET-DOCU-CRAWLER" in uni
    assert "SPINDLE THE SPIDER" in uni
    assert "NOW PLAYING:" in uni
    assert "READ-ONLY" in uni
    # Every non-empty line in the ANSI-BBS box has identical visual width
    uni_lines = [line for line in uni.splitlines() if line.strip()]
    assert len({len(line) for line in uni_lines}) == 1

    asc = mascot.render_startup_banner(use_color=False, use_unicode=False)
    assert "SPINDLE THE SPIDER" in asc
    assert asc.isascii()

    done = mascot.render_completion_banner("12.4s", device_count=7, use_color=False, use_unicode=True)
    assert "STAGE CLEAR" in done
    assert "Spindle finished the IDF shift!" in done
    assert "7 device(s)" in done
    assert "12.4s" in done
    done_lines = [line for line in done.splitlines() if line.strip()]
    assert len({len(line) for line in done_lines}) == 1


def test_all_spindle_phases_and_knitting_report_frames():
    expected_phases = {"scan", "crawl", "hop", "enrich", "stitch", "report", "reparse"}
    assert expected_phases.issubset(set(mascot.PHASE_FRAMES_UNICODE))
    assert expected_phases.issubset(set(mascot.PHASE_FRAMES_ASCII))

    # Report phase specifically features Spindle knitting reports & diagrams
    report_msg, report_frames = mascot.PHASE_FRAMES_UNICODE["report"]
    assert "Knitting" in report_msg
    assert any("knit" in frame.lower() for frame in report_frames)

    # Progress bar + percentage formatting
    stream = _FakeTTY()
    act = mascot.SpindleActivity("crawl", "Crawling IDF switches...", total=5, stream=stream, force=True)
    act.update(done=3)
    rendered = act.format_frame(0)
    assert "Spindle" in rendered
    assert "3/5 (60%)" in rendered


def test_mascot_disabled_on_non_tty_and_env_flags(monkeypatch):
    buf = io.StringIO()
    assert not mascot.is_mascot_enabled(buf)
    assert not mascot.print_startup_banner(buf)
    assert buf.getvalue() == ""

    tty = _FakeTTY()
    monkeypatch.setenv("NET_DOCU_NO_MASCOT", "1")
    assert not mascot.is_mascot_enabled(tty)
    monkeypatch.delenv("NET_DOCU_NO_MASCOT")

    monkeypatch.setenv("CI", "true")
    assert not mascot.is_mascot_enabled(tty)
    monkeypatch.delenv("CI")

    try:
        mascot.set_mascot_enabled(False)
        assert not mascot.is_mascot_enabled(tty)
    finally:
        mascot.set_mascot_enabled(True)


def test_spindle_activity_forced_animation_and_emit():
    tty = _FakeTTY()
    with mascot.SpindleActivity("report", "Knitting deliverables...", stream=tty, interval=0.05, force=True):
        time.sleep(0.09)
        mascot.spindle_emit("[+] Generated L2_network_diagrams.md")
        time.sleep(0.06)

    output = tty.getvalue()
    assert "Spindle" in output
    assert "Knitting deliverables..." in output
    assert "[+] Generated L2_network_diagrams.md\n" in output


def test_spindle_activity_clears_line_before_logging_warnings():
    tty = _FakeTTY()
    test_logger = logging.getLogger("net_docu_crawler.test_mascot_warn")
    handler = logging.StreamHandler(tty)
    test_logger.addHandler(handler)
    test_logger.setLevel(logging.WARNING)
    test_logger.propagate = False
    try:
        with mascot.SpindleActivity("crawl", "Crawling devices...", stream=tty, interval=0.05, force=True):
            time.sleep(0.08)
            test_logger.warning("[192.168.1.253] Arista fallback warning")
            time.sleep(0.06)
    finally:
        test_logger.removeHandler(handler)

    output = tty.getvalue()
    # Warning must be preceded by a line-clear sequence (\r\033[2K) rather than glued onto Spindle's text
    assert "\r\033[2K[192.168.1.253] Arista fallback warning\n" in output
    # Hook must be cleanly restored after exiting SpindleActivity
    assert not mascot._LOG_HOOK_INSTALLED


def test_cli_parser_supports_no_mascot_flag():
    parser = crawler._build_arg_parser()
    args = parser.parse_args(["--no-mascot"])
    assert args.no_mascot is True

    default_args = parser.parse_args([])
    assert default_args.no_mascot is False


@pytest.mark.parametrize("phase", ["scan", "crawl", "hop", "enrich", "stitch", "report", "reparse"])
def test_spindle_activity_noop_when_non_tty(phase):
    buf = io.StringIO()
    with mascot.SpindleActivity(phase, stream=buf) as act:
        assert not act.enabled
        act.update(done=1, total=2)
    assert buf.getvalue() == ""
