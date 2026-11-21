"""Scan ledger: what one scan could not read, kept so its silence is reportable."""

from __future__ import annotations

import errno
import logging
from pathlib import Path

from pyrsistencesniper.core.models import CheckFailure

logger = logging.getLogger(__name__)

# One scan's lost coverage, so a report can tell "found nothing here" from
# "could not look here". Whoever starts a scan calls reset() first, and that
# call is what scopes the ledger to the scan: nothing an earlier one lost can
# leak into the next report.
_skipped: dict[str, str] = {}
_check_failures: dict[str, CheckFailure] = {}
_partial_reads: dict[str, CheckFailure] = {}
_artifact_failures: dict[str, CheckFailure] = {}

# A reason is shown on one report line, and an image can make it any length.
_MAX_REASON_CHARS = 300


def reset() -> None:
    """Forget everything an earlier scan recorded."""
    for records in (_skipped, _check_failures, _partial_reads, _artifact_failures):
        records.clear()


def describe_failure(reason: BaseException | str) -> str:
    """Render a failure as the single bounded line a report can carry."""
    if isinstance(reason, BaseException):
        text = f"{type(reason).__name__}: {reason}"
    else:
        text = str(reason)
    if len(text) <= _MAX_REASON_CHARS:
        return text
    return f"{text[:_MAX_REASON_CHARS]} ... ({len(text)} characters)"


def record_skip(path: Path, error: OSError) -> None:
    """Note a path the scan could not read."""
    _skipped[str(path)] = describe_failure(error)


def skipped_paths() -> dict[str, str]:
    """Return the paths this scan could not read, mapped to the error each gave."""
    return dict(_skipped)


def record_check_failure(check_id: str, reason: BaseException | str) -> None:
    """Note a check or plugin module that raised and so produced nothing."""
    _check_failures.setdefault(
        check_id, CheckFailure(check_id=check_id, error=describe_failure(reason))
    )


def record_partial_read(source: str, reason: BaseException | str) -> None:
    """Note a named evidence source that could only be read in part."""
    if source in _partial_reads:
        return
    failure = CheckFailure(artifact=source, error=describe_failure(reason))
    _partial_reads[source] = failure
    logger.warning("%s could only be read in part: %s", source, failure.error)


def record_artifact_failure(
    check_id: str, artifact: Path | str, reason: BaseException | str
) -> None:
    """Note an artifact that exists but would not parse, so its silence is reported."""
    # An artifact the image never held is a real negative and is left unrecorded.
    if isinstance(reason, OSError) and reason.errno in (errno.ENOENT, errno.ENOTDIR):
        return
    failure = CheckFailure(
        check_id=check_id, artifact=str(artifact), error=describe_failure(reason)
    )
    if failure.label in _artifact_failures:
        return
    _artifact_failures[failure.label] = failure
    logger.warning(
        "Check %s could not read artifact %s: %s", check_id, artifact, failure.error
    )


def failures() -> tuple[CheckFailure, ...]:
    """Return everything that produced nothing: checks, then sources, then artifacts."""
    return (
        *_check_failures.values(),
        *(_partial_reads[source] for source in sorted(_partial_reads)),
        *(_artifact_failures[label] for label in sorted(_artifact_failures)),
    )
