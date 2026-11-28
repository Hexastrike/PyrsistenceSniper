"""Tests for the scan progress checklist: one row per pipeline stage."""

from __future__ import annotations

import sys

import pytest
from pyrsistencesniper.ui.progress import make_progress_bar
from rich.progress import ProgressColumn
from rich.text import Text


def _bars(*reports: tuple[str, int, int]) -> list[tuple[str, float, float | None]]:
    """Drive the callback and return each bar's stage, completed count and total."""
    progress_bar, on_progress = make_progress_bar()
    with progress_bar:
        for stage, current, total in reports:
            on_progress(stage, current, total)
    return [(bar.description, bar.completed, bar.total) for bar in progress_bar.tasks]


def test_each_stage_gets_its_own_bar_at_the_position_last_reported() -> None:
    """A change of stage starts a new bar; an update within one moves that bar."""
    bars = _bars(
        ("Running checks", 1, 3),
        ("Running checks", 2, 3),
        ("Running checks", 3, 3),
        ("Resolving findings", 1, 2),
    )

    assert bars == [("Running checks", 3, 3), ("Resolving findings", 1, 2)]


def test_stage_left_before_its_last_item_is_shown_complete() -> None:
    """The next stage starting means the previous one is done, whatever it reported."""
    bars = _bars(("Running checks", 1, 3), ("Resolving findings", 2, 2))

    assert bars == [("Running checks", 3, 3), ("Resolving findings", 2, 2)]


def test_bar_shows_the_total_its_stage_reported_last() -> None:
    """A stage whose item count changes is shown against the count it reported last."""
    bars = _bars(
        ("Running checks", 1, 3),
        ("Running checks", 2, 5),
        ("Resolving findings", 1, 1),
    )

    assert bars == [("Running checks", 5, 5), ("Resolving findings", 1, 1)]


def test_stage_with_an_empty_name_gets_its_own_bar() -> None:
    """An empty stage name is a stage like any other."""
    assert _bars(("", 1, 2)) == [("", 1, 2)]


def test_redirected_stderr_receives_no_progress_bar(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A log file or a pipe receives no progress bar."""
    _bars(("Running checks", 1, 1))

    captured = capsys.readouterr()
    assert (captured.out, captured.err) == ("", "")


def test_process_without_stderr_keeps_one_bar_per_stage(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """With no stderr, as under pythonw or with fd 2 closed, the bars advance unseen."""
    with pytest.MonkeyPatch.context() as patched:
        patched.setattr(sys, "stderr", None)
        bars = _bars(("Running checks", 1, 3), ("Resolving findings", 1, 2))

    assert bars == [("Running checks", 3, 3), ("Resolving findings", 1, 2)]
    assert capsys.readouterr().out == ""


def _drawn_rows(*reports: tuple[str, int, int]) -> list[tuple[str, list[str]]]:
    """Drive the callback and return each row's mark and the words beside it."""
    progress_bar, on_progress = make_progress_bar()
    for stage, current, total in reports:
        on_progress(stage, current, total)
    _, spinner, stage_column = progress_bar.columns
    assert isinstance(spinner, ProgressColumn)
    assert isinstance(stage_column, ProgressColumn)
    rows = []
    for bar in progress_bar.tasks:
        mark = spinner(bar)
        assert isinstance(mark, Text)
        words = stage_column(bar)
        assert isinstance(words, Text)
        rows.append((mark.plain, words.plain.split()))
    return rows


def test_finished_stage_is_checked_off_with_its_total() -> None:
    """A stage the scan has left shows a check mark, its name and its item count."""
    rows = _drawn_rows(("Running checks", 1, 3), ("Resolving findings", 1, 2))

    assert rows[0] == ("✓", ["Running", "checks", "3"])


def test_running_stage_shows_items_done_of_its_total() -> None:
    """The stage in progress shows how many of its items are done."""
    rows = _drawn_rows(("Running checks", 1, 3), ("Resolving findings", 1, 2))

    assert rows[1][1] == ["Resolving", "findings", "1/2"]
    assert rows[1][0] != "✓"
