"""Linux time sources: file times recorded in a bodyfile."""

from __future__ import annotations

from datetime import UTC, datetime

from pyrsistencesniper.core.models import FileWriteTime, Finding, TimeEvidence
from pyrsistencesniper.core.timeline import Precision, TimeCandidate, format_ts
from pyrsistencesniper.posix.filesystem import PosixImage

_SOURCE = "bodyfile"
# A file cannot be written before it exists. Content time earlier than the
# creation time by more than this means it was set back or carried over by a copy.
_BACKDATE_SLACK_SECONDS = 60


def _moment(epoch: int) -> datetime:
    """Convert recorded epoch seconds to aware UTC."""
    return datetime.fromtimestamp(epoch, tz=UTC)


# Only the bodyfile is consulted: it was written from the live inodes when the
# evidence was taken. The times of the collected copies are never used, because
# extraction and repacking replace them with times of their own.
class LinuxEvidence:
    """The time sources of a Linux image, as the timeline executor reads them."""

    tie_preference = (_SOURCE,)

    def __init__(self, filesystem: PosixImage) -> None:
        self._fs = filesystem

    def fallback(self, finding: Finding) -> tuple[TimeEvidence, ...]:
        """Date a finding from the file it was read from, absent other evidence."""
        if not finding.path.startswith("/"):
            return ()
        return (FileWriteTime(path=finding.path),)

    def available(self, descriptor: TimeEvidence) -> bool:
        """Report whether a bodyfile was supplied to answer file evidence."""
        return isinstance(descriptor, FileWriteTime) and self._fs.bodyfile is not None

    def candidates(self, descriptor: TimeEvidence) -> list[TimeCandidate]:
        """Return the content-modification time recorded for a declared file."""
        if not isinstance(descriptor, FileWriteTime):
            return []
        entry = self._fs.metadata(descriptor.path)
        if entry is None or entry.modified <= 0:
            return []
        detail = f"modified time of {descriptor.path}"
        if entry.changed > 0:
            detail += f"; inode changed {format_ts(_moment(entry.changed))}"
        if entry.born > 0:
            detail += f"; created {format_ts(_moment(entry.born))}"
            if entry.modified < entry.born - _BACKDATE_SLACK_SECONDS:
                detail += (
                    "; backdating hint: content time predates creation, "
                    "so it was set back or carried over by a copy"
                )
        return [
            TimeCandidate(
                when=_moment(entry.modified),
                source=_SOURCE,
                detail=detail,
                precision=Precision.WEAK if descriptor.weak else Precision.EXACT,
            )
        ]
