"""Tests for setup_logging and escape_controls: what reaches stderr, in which form."""

from __future__ import annotations

import io
import logging
import re
import sys

import pytest
from pyrsistencesniper.core.log import escape_controls, setup_logging

pytestmark = pytest.mark.usefixtures("restored_package_logger")

_CHILD_LOGGER = "pyrsistencesniper.windows.registry"


def test_warning_goes_to_stderr_leaving_stdout_to_the_report(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Diagnostics on stderr leave stdout free for a report that is being piped."""
    setup_logging()

    logging.getLogger(_CHILD_LOGGER).warning("lost a hive")

    captured = capsys.readouterr()
    record = re.escape(f"WARNING  {_CHILD_LOGGER} - lost a hive\n")
    assert captured.out == ""
    assert re.fullmatch(rf"\d{{4}}-\d\d-\d\d \d\d:\d\d:\d\d {record}", captured.err)


@pytest.mark.parametrize(
    ("level", "expected"),
    [(logging.WARNING, ["lost a hive"]), (logging.DEBUG, ["traceback", "lost a hive"])],
    ids=["default", "verbose"],
)
def test_level_decides_whether_debug_detail_is_shown(
    capsys: pytest.CaptureFixture[str], level: int, expected: list[str]
) -> None:
    """Module loggers inherit the level, so -v alone surfaces the debug records."""
    setup_logging(level=level)

    logging.getLogger(_CHILD_LOGGER).debug("traceback")
    logging.getLogger(_CHILD_LOGGER).warning("lost a hive")

    lines = capsys.readouterr().err.splitlines()
    assert [line.rpartition(" - ")[2] for line in lines] == expected


def test_repeated_setup_still_writes_each_record_once(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A repeated call replaces the handler, so each record is written once."""
    setup_logging()
    setup_logging()
    setup_logging()

    logging.getLogger(_CHILD_LOGGER).warning("lost a hive")

    assert capsys.readouterr().err.count("lost a hive") == 1


def test_handler_follows_a_replaced_stderr(monkeypatch: pytest.MonkeyPatch) -> None:
    """A record goes to the sys.stderr of its moment, which the progress bar swaps."""
    setup_logging()
    replacement = io.StringIO()
    monkeypatch.setattr(sys, "stderr", replacement)

    logging.getLogger(_CHILD_LOGGER).warning("lost a hive")

    assert replacement.getvalue().endswith(f"{_CHILD_LOGGER} - lost a hive\n")


def test_escape_controls_keeps_tab_and_escapes_other_controls() -> None:
    """Tab stays, while ESC, newline and the C1 CSI byte become Python escapes."""
    assert escape_controls("a\tb\x1b[2Jc\nd\x9be") == "a\tb" + r"\x1b[2Jc\nd\x9be"


def test_logged_argument_reaches_stderr_with_its_controls_escaped(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A file name from the image with an ESC in it reaches stderr as its escape."""
    setup_logging()

    logging.getLogger(_CHILD_LOGGER).warning("failed to read %s", "evil\x1b[2J.lnk")

    assert capsys.readouterr().err.endswith(r" - failed to read evil\x1b[2J.lnk" + "\n")


def test_logged_traceback_keeps_its_line_breaks(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The message line is escaped while the traceback after it spans its lines."""
    setup_logging()

    try:
        raise ValueError("lost a hive")
    except ValueError:
        logging.getLogger(_CHILD_LOGGER).exception("line\nbreak")

    err = capsys.readouterr().err
    assert r" - line\nbreak" + "\nTraceback (most recent call last):\n" in err
    assert err.endswith("ValueError: lost a hive\n")


def test_logged_traceback_reaches_stderr_with_its_controls_escaped(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """An exception text from the image with an ESC in it reaches stderr escaped."""
    setup_logging(level=logging.DEBUG)

    try:
        raise ValueError("evil\x1b[2J")
    except ValueError:
        logging.getLogger(_CHILD_LOGGER).debug("check failed", exc_info=True)

    err = capsys.readouterr().err
    assert "\x1b" not in err
    assert " - check failed\nTraceback (most recent call last):\n  File " in err
    assert err.endswith(r"ValueError: evil\x1b[2J" + "\n")


def test_logged_stack_keeps_its_line_breaks(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A record logged with its stack shows each frame of the stack on its own line."""
    setup_logging()

    logging.getLogger(_CHILD_LOGGER).warning("lost a hive", stack_info=True)

    err = capsys.readouterr().err
    assert " - lost a hive\nStack (most recent call last):\n  File " in err
    assert err.count("\n  File ") > 1
