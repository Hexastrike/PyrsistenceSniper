"""Terminal output on stderr: the startup banner and the scan's progress display."""

from __future__ import annotations

import sys

BRAND_PLUM = "#641478"
BRAND_ROSE = "#C8327E"
BRAND_CORAL = "#E65064"
BRAND_GOLD = "#D2AA3C"
PLUM_SHADOW = "#3A0F45"
INK = "#F6F8FE"
MUTED = "#6E6A80"


def stderr_is_terminal() -> bool:
    """Report whether the process has a stderr and that stderr is a terminal."""
    return sys.stderr is not None and sys.stderr.isatty()
