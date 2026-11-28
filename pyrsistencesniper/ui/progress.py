"""The scan's progress as a checklist on stderr when it is a terminal."""

from __future__ import annotations

from collections.abc import Callable

from rich.console import Console
from rich.progress import (
    Progress,
    ProgressColumn,
    RenderableColumn,
    SpinnerColumn,
    Task,
)
from rich.text import Text

from pyrsistencesniper.ui import (
    BRAND_CORAL,
    BRAND_GOLD,
    BRAND_ROSE,
    INK,
    MUTED,
    stderr_is_terminal,
)

_STAGE_NAME_WIDTH = 20


class _StageColumn(ProgressColumn):
    """Draws a stage's name and count, bright while it runs and muted once done."""

    def render(self, task: Task) -> Text:
        """Return the stage name in a fixed column, then its items done of its total."""
        name = task.description.ljust(_STAGE_NAME_WIDTH)
        total = f"{task.total:.0f}" if task.total is not None else "?"
        if task.finished:
            return Text.assemble((name, MUTED), (f"{total:>5}", MUTED))
        return Text.assemble(
            (name, f"bold {INK}"),
            (f"{task.completed:>5.0f}", BRAND_ROSE),
            (f"/{total}", MUTED),
        )


def make_progress_bar() -> tuple[Progress, Callable[[str, int, int], None]]:
    """Create the stage checklist on stderr and a callback keeping one row per stage."""
    progress_bar = Progress(
        RenderableColumn(Text(" ")),
        SpinnerColumn(style=BRAND_GOLD, finished_text=Text("✓", BRAND_CORAL)),
        _StageColumn(),
        console=Console(stderr=True),
        disable=not stderr_is_terminal(),
    )

    def show_position(stage: str, current: int, total: int) -> None:
        """Move the stage's row to the item reported, completing the rows before it."""
        bars = progress_bar.tasks
        if bars and bars[-1].description == stage:
            bar_id = bars[-1].id
        else:
            for bar in bars:
                progress_bar.update(bar.id, completed=bar.total)
            bar_id = progress_bar.add_task(stage, total=total)
        progress_bar.update(bar_id, total=total, completed=current)

    return progress_bar, show_position
