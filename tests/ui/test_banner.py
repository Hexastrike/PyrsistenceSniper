"""Tests for the startup banner, shown only when stderr is a terminal."""

from __future__ import annotations

import io
import re
import sys

import pytest
from pyrsistencesniper import __version__
from pyrsistencesniper.ui.banner import print_banner

_COLUMNS_WIDER_THAN_THE_BANNER = 200
_COLUMNS_NARROWER_THAN_THE_TEXT_ROWS = 40
_ANSI_STYLE = re.compile(r"\x1b\[[0-9;]*m")


class _Terminal(io.StringIO):
    """A stream that claims to be an interactive terminal."""

    def isatty(self) -> bool:
        """Report the stream as a terminal, as a console window does."""
        return True


def _banner_rows(columns: int) -> list[str]:
    """Print the banner on a terminal of a given width and return its unstyled rows."""
    terminal = _Terminal()
    with pytest.MonkeyPatch.context() as patched:
        patched.setenv("COLUMNS", str(columns))
        patched.delenv("TERM", raising=False)
        patched.setattr(sys, "stderr", terminal)
        print_banner()
    return _ANSI_STYLE.sub("", terminal.getvalue()).splitlines()


def test_banner_names_the_tool_its_version_and_author_on_a_terminal(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """An analyst at a console sees what is running, on stderr; stdout stays empty."""
    rows = _banner_rows(_COLUMNS_WIDER_THAN_THE_BANNER)

    pills = ["PYRSISTENCESNIPER", f"v{__version__}", "WINDOWS", "LINUX"]
    assert rows[1].split() == pills
    assert rows[2].strip() == "Offline Windows and Linux Persistence Detection"
    assert rows[3].strip() == "by Maurice Fielenbach (Hexastrike Cybersecurity)"
    assert capsys.readouterr().out == ""


def test_rows_wider_than_the_terminal_wrap_with_all_their_words() -> None:
    """At 40 columns the pills, tagline and author wrap with every word shown."""
    rows = _banner_rows(_COLUMNS_NARROWER_THAN_THE_TEXT_ROWS)

    shown = " ".join(" ".join(rows).split())
    assert f"PYRSISTENCESNIPER v{__version__} WINDOWS LINUX" in shown
    assert "Offline Windows and Linux Persistence Detection" in shown
    assert "by Maurice Fielenbach (Hexastrike Cybersecurity)" in shown
    assert max(len(row) for row in rows) <= _COLUMNS_NARROWER_THAN_THE_TEXT_ROWS


def test_redirected_stderr_receives_no_banner(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A log file or a pipe receives no banner."""
    print_banner()

    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", "")


def test_process_without_stderr_gets_no_banner(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """With no stderr, as under pythonw or with fd 2 closed, the banner is skipped."""
    with pytest.MonkeyPatch.context() as patched:
        patched.setattr(sys, "stderr", None)
        print_banner()

    assert capsys.readouterr().out == ""
