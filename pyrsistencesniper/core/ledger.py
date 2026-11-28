"""Scan ledger: what one scan failed to read, kept for its report."""

from __future__ import annotations

import errno
import logging
from pathlib import Path

from pyrsistencesniper.core.models import CheckFailure

logger = logging.getLogger(__name__)

_MAX_REASON_CHARS = 300
_ERROR_INVALID_NAME = 123
_ERROR_CANT_RESOLVE_FILENAME = 1921
_ABSENT_ERRNOS: frozenset[int] = frozenset({errno.ENOENT, errno.ENOTDIR, errno.ELOOP})
_ABSENT_WINERRORS: frozenset[int] = frozenset(
    {_ERROR_INVALID_NAME, _ERROR_CANT_RESOLVE_FILENAME}
)

_skipped_paths: dict[str, str] = {}
_check_failures: dict[str, CheckFailure] = {}
_partial_reads: dict[str, CheckFailure] = {}
_artifact_failures: dict[str, CheckFailure] = {}


def reset() -> None:
    """Forget everything an earlier scan recorded."""
    _skipped_paths.clear()
    _check_failures.clear()
    _partial_reads.clear()
    _artifact_failures.clear()


def is_absence(reason: BaseException | str) -> bool:
    """Report whether a failure says the image holds nothing at the path."""
    return isinstance(reason, OSError) and (
        reason.errno in _ABSENT_ERRNOS
        or getattr(reason, "winerror", None) in _ABSENT_WINERRORS
    )


def describe_failure(reason: BaseException | str) -> str:
    """Render a failure as the single bounded line a report can carry."""
    if isinstance(reason, BaseException):
        text = f"{type(reason).__name__}: {reason}"
    else:
        text = reason
    line = " ".join(text.splitlines())
    if len(line) <= _MAX_REASON_CHARS:
        return line
    return f"{line[:_MAX_REASON_CHARS]} ... ({len(line)} characters)"


def record_skip(path: Path, error: OSError) -> None:
    """Note a path the scan failed to read."""
    _skipped_paths[str(path)] = describe_failure(error)


def skipped_paths() -> dict[str, str]:
    """Return the paths this scan failed to read, mapped to the error each gave."""
    return dict(_skipped_paths)


def record_check_failure(check_id: str, reason: BaseException | str) -> None:
    """Note a check or plugin module that raised, warning once per id."""
    if check_id in _check_failures:
        return
    failure = CheckFailure(check_id=check_id, error=describe_failure(reason))
    _check_failures[check_id] = failure
    logger.warning(
        "Check %s failed and produced no findings: %s", check_id, failure.error
    )


def record_partial_read(source: str, reason: BaseException | str) -> None:
    """Note an evidence source that was read in part, warning once per source."""
    if source in _partial_reads:
        return
    failure = CheckFailure(artifact=source, error=describe_failure(reason))
    _partial_reads[source] = failure
    logger.warning("%s was read in part: %s", source, failure.error)


def record_artifact_failure(
    check_id: str, artifact: Path | str, reason: BaseException | str
) -> None:
    """Note an artifact a check failed to read or parse; an absent one is left out."""
    if is_absence(reason):
        return
    failure = CheckFailure(
        check_id=check_id, artifact=str(artifact), error=describe_failure(reason)
    )
    if failure.label in _artifact_failures:
        return
    _artifact_failures[failure.label] = failure
    logger.warning(
        "Check %s failed to read artifact %s: %s", check_id, artifact, failure.error
    )


def failures() -> tuple[CheckFailure, ...]:
    """Return checks in the order they failed, then sources and artifacts by name."""
    return (
        *_check_failures.values(),
        *(_partial_reads[source] for source in sorted(_partial_reads)),
        *(_artifact_failures[label] for label in sorted(_artifact_failures)),
    )
