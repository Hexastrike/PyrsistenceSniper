"""Report formats, and the one entry point that writes a report in any of them."""

from __future__ import annotations

import contextlib
import importlib
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import IO, Any

from pyrsistencesniper.core.filesystem import io_path
from pyrsistencesniper.core.models import ScanReport

_ESCAPE_UNENCODABLE = "backslashreplace"


@dataclass(frozen=True, slots=True)
class _Format:
    """A report format: its writer module, imported on use, file mode and newline."""

    module_name: str
    binary: bool = False
    newline: str | None = None


FORMATS: dict[str, _Format] = {
    "console": _Format("console_output"),
    "csv": _Format("csv_output", newline=""),
    "html": _Format("html_output"),
    "xlsx": _Format("xlsx_output", binary=True),
}


def requires_file(format_name: str) -> bool:
    """Report whether a format writes bytes, which need an output file."""
    return FORMATS[format_name].binary


def _stdout(newline: str | None) -> IO[str]:
    """Return stdout set to escape what its encoding lacks, with a format's newline."""
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if reconfigure is not None:
        with contextlib.suppress(ValueError, OSError):
            reconfigure(errors=_ESCAPE_UNENCODABLE)
            if newline is not None:
                reconfigure(newline=newline)
    return sys.stdout


def _open(output: Path, chosen: _Format) -> IO[Any]:
    """Open a report file as bytes, or as UTF-8 text with the format's newline."""
    report_file = io_path(output)
    if chosen.binary:
        return report_file.open("wb")
    return report_file.open(
        "w", encoding="utf-8", errors=_ESCAPE_UNENCODABLE, newline=chosen.newline
    )


def render(report: ScanReport, format_name: str, output: Path | None = None) -> None:
    """Write a report in the named format to a file, or to stdout without one."""
    chosen = FORMATS[format_name]
    if output is None and chosen.binary:
        raise ValueError(f"The {format_name} format requires an output file")
    write = importlib.import_module(f"{__name__}.{chosen.module_name}").write
    if output is None:
        write(report, _stdout(chosen.newline))
        return
    with _open(output, chosen) as stream:
        write(report, stream)
