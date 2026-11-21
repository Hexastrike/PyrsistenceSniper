"""Progress bar wiring for the scan pipeline stages."""

from __future__ import annotations

import sys
from collections.abc import Callable

from rich.console import Console
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TaskID,
    TextColumn,
)


class _StageProgress:
    """Shows one bar per pipeline stage, starting a new bar when the stage changes."""

    def __init__(self, progress_bar: Progress) -> None:
        self._bar = progress_bar
        self._stage = ""
        self._task: TaskID | None = None
        self._total = 0

    def update(self, stage: str, current: int, total: int) -> None:
        """Advance the current stage, completing the previous one on a change."""
        if stage != self._stage:
            if self._task is not None:
                self._bar.update(self._task, completed=self._total)
            self._task = self._bar.add_task(stage, total=total)
            self._stage = stage
        self._total = total
        if self._task is not None:
            self._bar.update(self._task, completed=current)


def make_progress_bar() -> tuple[Progress, Callable[[str, int, int], None]]:
    """Create a Rich progress bar and the callback that drives it."""
    progress_bar = Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        MofNCompleteColumn(),
        console=Console(stderr=True),
        disable=not sys.stderr.isatty(),
    )
    return progress_bar, _StageProgress(progress_bar).update
