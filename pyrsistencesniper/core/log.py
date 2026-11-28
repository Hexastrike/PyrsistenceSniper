"""Configure the package logger and escape terminal controls in text bound for it."""

from __future__ import annotations

import logging
import re
import sys
from typing import TextIO

_CONTROLS_BUT_TAB = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f]")


def escape_controls(text: str) -> str:
    """Return text with every control character except tab as its Python escape."""
    return _CONTROLS_BUT_TAB.sub(
        lambda control: control.group().encode("unicode_escape").decode("ascii"), text
    )


class _EscapingFormatter(logging.Formatter):
    """A formatter that escapes the message and the traceback lines, keeping breaks."""

    def formatMessage(self, record: logging.LogRecord) -> str:  # noqa: N802
        """Format the record's line with every control character but tab escaped."""
        return escape_controls(super().formatMessage(record))

    def formatException(self, ei: logging._SysExcInfoType) -> str:  # noqa: N802
        """Format the traceback with each of its lines escaped."""
        return _escape_lines(super().formatException(ei))

    def formatStack(self, stack_info: str) -> str:  # noqa: N802
        """Format the stack with each of its lines escaped."""
        return _escape_lines(super().formatStack(stack_info))


def _escape_lines(text: str) -> str:
    """Return text with the controls of each line escaped and its line breaks kept."""
    return "\n".join(escape_controls(line) for line in text.split("\n"))


class _CurrentStderrHandler(logging.StreamHandler[TextIO]):
    """A handler that follows sys.stderr, which the progress bar swaps for a proxy."""

    def emit(self, record: logging.LogRecord) -> None:
        """Write the record to whatever sys.stderr is at this moment."""
        self.stream = sys.stderr
        super().emit(record)


def setup_logging(level: int = logging.WARNING) -> None:
    """Send package records at this level and up to stderr, replacing any handler."""
    package_logger = logging.getLogger("pyrsistencesniper")
    package_logger.setLevel(level)
    for stale_handler in package_logger.handlers[:]:
        package_logger.removeHandler(stale_handler)
    handler = _CurrentStderrHandler()
    handler.setFormatter(
        _EscapingFormatter(
            "%(asctime)s %(levelname)-8s %(name)s - %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
    )
    package_logger.addHandler(handler)
