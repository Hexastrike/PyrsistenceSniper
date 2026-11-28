"""The startup banner, printed to stderr when stderr is a terminal."""

from __future__ import annotations

from rich.console import Console
from rich.text import Text

from pyrsistencesniper import __version__
from pyrsistencesniper.ui import (
    BRAND_CORAL,
    BRAND_GOLD,
    BRAND_PLUM,
    BRAND_ROSE,
    INK,
    MUTED,
    PLUM_SHADOW,
    stderr_is_terminal,
)

_INDENT = "  "


def _banner() -> Text:
    """Return the name, version and platform pills over the tagline and the author."""
    return Text.assemble(
        "\n",
        _INDENT,
        (" PYRSISTENCESNIPER ", f"bold {INK} on {BRAND_PLUM}"),
        (f" v{__version__} ", f"bold {INK} on {BRAND_ROSE}"),
        (" WINDOWS ", f"{PLUM_SHADOW} on {BRAND_CORAL}"),
        (" LINUX ", f"{PLUM_SHADOW} on {BRAND_GOLD}"),
        "\n",
        _INDENT,
        ("Offline Windows and Linux Persistence Detection", INK),
        "\n",
        _INDENT,
        ("by Maurice Fielenbach (Hexastrike Cybersecurity)", MUTED),
        "\n",
    )


def print_banner() -> None:
    """Print the banner when stderr is a terminal."""
    if stderr_is_terminal():
        Console(stderr=True, highlight=False).print(_banner())
