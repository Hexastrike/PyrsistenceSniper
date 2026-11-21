"""Tests for setup_logging: what reaches stderr, in which form, and how often."""

from __future__ import annotations

import io
import logging
import re
import sys

import pytest
from pyrsistencesniper.core.log import setup_logging

pytestmark = pytest.mark.usefixtures("restored_package_logger")

_CHILD = "pyrsistencesniper.windows.registry"


def test_warning_is_written_to_stderr_and_not_to_stdout(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Diagnostics on stderr leave stdout free for a report that is being piped."""
    setup_logging()

    logging.getLogger(_CHILD).warning("boom")

    captured = capsys.readouterr()
    assert captured.out == ""
    assert re.fullmatch(
        rf"\d{{4}}-\d\d-\d\d \d\d:\d\d:\d\d WARNING  {re.escape(_CHILD)} - boom\n",
        captured.err,
    )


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

    logging.getLogger(_CHILD).debug("traceback")
    logging.getLogger(_CHILD).warning("lost a hive")

    lines = capsys.readouterr().err.splitlines()
    assert [line.rpartition(" - ")[2] for line in lines] == expected


def test_repeated_setup_still_writes_each_record_once(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A repeated call replaces the handler, so each record is written once."""
    setup_logging()
    setup_logging()
    setup_logging()

    logging.getLogger(_CHILD).warning("boom")

    assert capsys.readouterr().err.count("boom") == 1


def test_handler_follows_a_replaced_stderr(monkeypatch: pytest.MonkeyPatch) -> None:
    """The progress bar swaps sys.stderr while it runs; the log must follow it."""
    # Binding the stream at setup time is what put a warning inside the Rich live
    # region and made the whole progress block render twice.
    setup_logging()
    replacement = io.StringIO()
    monkeypatch.setattr(sys, "stderr", replacement)

    logging.getLogger(_CHILD).warning("boom")

    assert replacement.getvalue().endswith(f"{_CHILD} - boom\n")
