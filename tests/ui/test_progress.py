"""Tests for the progress wiring: one bar per pipeline stage."""

from __future__ import annotations

from pyrsistencesniper.ui.progress import make_progress_bar


def _bars(*updates: tuple[str, int, int]) -> list[tuple[str, float, float | None]]:
    """Drive the callback and return each bar's stage, completed count and total."""
    progress_bar, on_progress = make_progress_bar()
    with progress_bar:
        for update in updates:
            on_progress(*update)
    return [
        (task.description, task.completed, task.total) for task in progress_bar.tasks
    ]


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
