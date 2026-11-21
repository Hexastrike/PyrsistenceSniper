"""Report formats, and the one entry point that writes a report in any of them."""

from __future__ import annotations

import contextlib
import importlib
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

from pyrsistencesniper.core.models import ScanReport


@dataclass(frozen=True, slots=True)
class _Format:
    """How one report format is written: by which module, into what kind of file."""

    # Imported when the format is chosen, so a CSV report loads no spreadsheet
    # or template library
    module: str
    binary: bool = False
    # Passed to open(); the csv writer controls line endings itself
    newline: str | None = None


FORMATS: dict[str, _Format] = {
    "console": _Format("console_output"),
    "csv": _Format("csv_output", newline=""),
    "html": _Format("html_output"),
    "xlsx": _Format("xlsx_output", binary=True),
}


def requires_file(format_name: str) -> bool:
    """Report whether a format is bytes, which a console cannot show."""
    return FORMATS[format_name].binary


# Without the escape handler, one artifact named outside the legacy Windows
# console codepage raises UnicodeEncodeError mid-render and every finding after
# it is lost, so an unprintable name could hide the rest of the report.
def _console_stream() -> IO[str]:
    """Return stdout set to escape characters its codepage cannot encode."""
    stream = sys.stdout
    reconfigure = getattr(stream, "reconfigure", None)
    if reconfigure is not None:
        with contextlib.suppress(ValueError, OSError):
            reconfigure(errors="backslashreplace")
    return stream


def render(report: ScanReport, format_name: str, output: Path | None = None) -> None:
    """Write a report in the named format to a file, or to stdout without one."""
    chosen = FORMATS[format_name]
    write = importlib.import_module(f"{__name__}.{chosen.module}").write
    if output is None:
        if chosen.binary:
            raise ValueError(f"The {format_name} format requires an output file")
        write(report, _console_stream())
        return
    # The escape handler serves a file as it serves the console: a name the
    # image carries but UTF-8 cannot encode, a lone surrogate from a non-UTF-8
    # filename, would otherwise raise mid-write and take every later finding
    # in the report with it.
    stream: IO[Any] = (
        output.open("wb")
        if chosen.binary
        else output.open(
            "w", encoding="utf-8", errors="backslashreplace", newline=chosen.newline
        )
    )
    with stream:
        write(report, stream)
