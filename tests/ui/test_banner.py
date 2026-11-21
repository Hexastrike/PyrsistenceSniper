"""Tests for the startup banner: shown on a terminal and nowhere else."""

from __future__ import annotations

import io
import sys

import pytest
from pyrsistencesniper import __version__
from pyrsistencesniper.ui.banner import print_banner


class _Terminal(io.StringIO):
    """A stream that claims to be an interactive terminal."""

    def isatty(self) -> bool:
        """Answer as a console window does."""
        return True


def test_banner_names_the_tool_and_its_version_on_a_terminal(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """An analyst at a console sees what is running, on stderr; stdout stays empty."""
    terminal = _Terminal()
    monkeypatch.setattr(sys, "stderr", terminal)

    print_banner()

    shown = terminal.getvalue()
    assert "Offline Windows and Linux Persistence Detection" in shown
    assert f"Version {__version__} | by Maurice Fielenbach" in shown
    assert capsys.readouterr().out == ""


def test_banner_is_not_written_into_redirected_output(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A log file or a pipe receives no banner."""
    print_banner()

    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", "")
