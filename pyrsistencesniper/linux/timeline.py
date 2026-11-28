"""Linux time sources: file times recorded in a bodyfile."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from pyrsistencesniper.core.models import FileWriteTime, Finding, TimeEvidence
from pyrsistencesniper.core.timeline import Precision, TimeCandidate, format_ts
from pyrsistencesniper.posix.filesystem import PosixImage

_BODYFILE_SOURCE = "bodyfile"
_BACKDATING_SLACK = timedelta(seconds=60)
_UNIX_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)


def _recorded_time(seconds: int) -> datetime | None:
    """Return epoch seconds as UTC, None when unset or past what a datetime holds."""
    if seconds <= 0:
        return None
    try:
        return _UNIX_EPOCH + timedelta(seconds=seconds)
    except OverflowError:
        return None


class LinuxEvidence:
    """A Linux image's time source, its bodyfile, as the timeline stage reads it."""

    tie_preference = (_BODYFILE_SOURCE,)

    def __init__(self, filesystem: PosixImage) -> None:
        self._filesystem = filesystem

    def fallback(self, finding: Finding) -> tuple[TimeEvidence, ...]:
        """Date a finding from the file it was read from, absent other evidence."""
        if not finding.path.startswith("/"):
            return ()
        return (FileWriteTime(path=finding.path),)

    def available(self, descriptor: TimeEvidence) -> bool:
        """Report whether a bodyfile was supplied to answer file evidence."""
        return (
            isinstance(descriptor, FileWriteTime)
            and self._filesystem.bodyfile is not None
        )

    def candidates(self, descriptor: TimeEvidence) -> list[TimeCandidate]:
        """Return the content-modification time recorded for a declared file."""
        if not isinstance(descriptor, FileWriteTime):
            return []
        entry = self._filesystem.metadata(descriptor.path)
        if entry is None:
            return []
        modified = _recorded_time(entry.modified)
        if modified is None:
            return []
        details = [f"modified time of {descriptor.path}"]
        changed = _recorded_time(entry.changed)
        if changed is not None:
            details.append(f"inode changed {format_ts(changed)}")
        born = _recorded_time(entry.born)
        if born is not None:
            details.append(f"created {format_ts(born)}")
            if modified < born - _BACKDATING_SLACK:
                details.append(
                    "backdating hint: content time predates creation, "
                    "so it was set back or carried over by a copy"
                )
        return [
            TimeCandidate(
                when=modified,
                source=_BODYFILE_SOURCE,
                detail="; ".join(details),
                precision=Precision.WEAK if descriptor.weak else Precision.EXACT,
            )
        ]
