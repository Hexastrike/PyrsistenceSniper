"""Detect BITS jobs that carry a notification command line (T1197)."""

from __future__ import annotations

import re
import struct
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from typing import BinaryIO

from pyrsistencesniper.core.filesystem import io_path
from pyrsistencesniper.core.ledger import record_artifact_failure
from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckDefinition,
    FileWriteTime,
    Finding,
)
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin

_DOWNLOADER_DIRECTORY = r"ProgramData\Microsoft\Network\Downloader"
_STATE_FILES: tuple[str, ...] = (
    rf"{_DOWNLOADER_DIRECTORY}\qmgr.db",
    rf"{_DOWNLOADER_DIRECTORY}\qmgr0.dat",
    rf"{_DOWNLOADER_DIRECTORY}\qmgr1.dat",
)

# The queue manager serialises each job as a 16-byte job id followed by counted
# UTF-16 strings: display name, description, notification program, notification
# parameters, owner SID. The owner SID is the anchor, because BITS writes the
# same record shape into the ESE database of Windows 10 and later and into the
# legacy qmgr*.dat queues. The four fields before it are walked backwards.
_FIELDS_BEFORE_OWNER = 4
_JOB_ID_SIZE = 16
# The shortest field a record can hold: a four-byte length and a bare terminator.
_MIN_FIELD_BYTES = 6
_UTF16_TERMINATOR = b"\x00\x00"
_OWNER_SID_PATTERN = re.compile(rb"S\x00-\x001\x00-\x00")

# No BITS string approaches this, and staying below 65536 is what makes the
# backward walk unambiguous: the high half of a length field is always zero.
_MAX_STRING_CHARS = 8192

# The state file is read in overlapping windows, so a large one costs the scan
# time but not memory. The overlap exceeds the longest record a scan can read.
_WINDOW_BYTES = 4 * 1024 * 1024
_OVERLAP_BYTES = 256 * 1024
# A state file is a few megabytes. Anchors laid over filler cost seconds per
# hundred megabytes to refuse, so the scan of one file stops at this size.
_MAX_STATE_BYTES = 128 * 1024 * 1024
# Only jobs that carry a command count, so a queue padded with ordinary
# transfers cannot use the bound up before the one job that matters is reached.
_MAX_COMMAND_JOBS = 10_000

_SYSTEM_OWNER_SIDS = frozenset({"S-1-5-18", "S-1-5-19", "S-1-5-20"})


@dataclass(frozen=True, slots=True)
class _BitsJob:
    """One BITS job recovered from the queue manager's state file."""

    job_id: str
    program: str
    parameters: str
    owner: str


def _counted_string_at(data: bytes, length_offset: int) -> str | None:
    """Read the counted UTF-16 string whose length field starts at an offset."""
    if length_offset < 0 or length_offset + 4 > len(data):
        return None
    length: int = struct.unpack_from("<I", data, length_offset)[0]
    if length < 1 or length > _MAX_STRING_CHARS:
        return None
    end = length_offset + 4 + 2 * length
    if end > len(data):
        return None
    raw = data[length_offset + 4 : end]
    if raw[-2:] != _UTF16_TERMINATOR:
        return None
    text = raw[:-2].decode("utf-16-le", "replace")
    if "\x00" in text:
        return None
    return text


def _counted_string_before(data: bytes, end: int) -> tuple[str, int] | None:
    """Read the counted string ending at an offset, and where its length field is."""
    if end < _MIN_FIELD_BYTES or data[end - 2 : end] != _UTF16_TERMINATOR:
        return None
    position = end - 4
    limit = max(0, end - 2 * _MAX_STRING_CHARS)
    while position >= limit and data[position : position + 2] != _UTF16_TERMINATOR:
        position -= 2
    if position < limit:
        return None
    length_offset = position - 2
    text = _counted_string_at(data, length_offset)
    if text is None or len(text) + 1 != (end - length_offset - 4) // 2:
        return None
    return text, length_offset


def _job_before_owner(data: bytes, owner_start: int) -> _BitsJob | None:
    """Recover the job record whose owner SID string begins at an offset."""
    owner = _counted_string_at(data, owner_start - 4)
    if owner is None:
        return None
    fields: list[str] = []
    end = owner_start - 4
    for _ in range(_FIELDS_BEFORE_OWNER):
        recovered = _counted_string_before(data, end)
        if recovered is None:
            return None
        text, end = recovered
        fields.append(text)
    if end < _JOB_ID_SIZE:
        return None
    parameters, program, _description, _display_name = fields
    job_id = uuid.UUID(bytes_le=data[end - _JOB_ID_SIZE : end])
    return _BitsJob(
        job_id=f"{{{str(job_id).upper()}}}",
        program=program,
        parameters=parameters,
        owner=owner,
    )


def _state_windows(handle: BinaryIO) -> Iterator[bytes]:
    """Yield overlapping windows of a state file, up to the byte bound."""
    remaining = _MAX_STATE_BYTES
    window = b""
    while remaining > 0:
        block = handle.read(min(_WINDOW_BYTES, remaining))
        if not block:
            return
        remaining -= len(block)
        # The tail of the last window is kept so a record on a boundary is whole.
        window = window[-_OVERLAP_BYTES:] + block
        yield window


def _queued_jobs(handle: BinaryIO) -> Iterator[_BitsJob]:
    """Yield every job record whose owner SID and preceding fields validate."""
    for window in _state_windows(handle):
        for match in _OWNER_SID_PATTERN.finditer(window):
            job = _job_before_owner(window, match.start())
            if job is not None:
                yield job


def _notification_command(job: _BitsJob) -> str:
    """Render the command BITS runs for a job, or empty when it sets none."""
    program = job.program.strip()
    if not program:
        return ""
    parameters = job.parameters.strip()
    if not parameters or parameters.lower().startswith(program.lower()):
        return parameters or program
    return f"{program} {parameters}"


@register_plugin
class BitsNotifyCommand(WindowsPlugin):
    """Reports each BITS job whose queue record carries a notification command."""

    definition = CheckDefinition(
        id="bits_notify_command",
        technique="BITS Job Notification Command",
        mitre_id="T1197",
        description=(
            "A BITS job can carry a notification command line that the queue manager "
            "runs when the transfer completes or finally fails. The job survives "
            "reboots and lives in no registry key and no scheduled task."
        ),
    )

    def run(self) -> list[Finding]:
        """Report every BITS job whose record carries a notification command."""
        return [
            self.make_finding(
                path=f"{state_file}\\{job.job_id}",
                value=command,
                access=(
                    AccessLevel.SYSTEM
                    if job.owner in _SYSTEM_OWNER_SIDS
                    else AccessLevel.USER
                ),
                resolve_target=job.program,
                time_evidence=(FileWriteTime(path=state_file, weak=True),),
            )
            for state_file in _STATE_FILES
            for job, command in self._command_jobs(state_file)
        ]

    # The database keeps superseded copies of a page and the windows overlap, so
    # one job is met more than once and is reported once.
    def _command_jobs(self, state_file: str) -> Iterator[tuple[_BitsJob, str]]:
        """Yield each distinct job of a state file that runs a command, bounded."""
        host_path = self.filesystem.resolve(state_file)
        if host_path is None:
            return
        seen: set[tuple[str, str, str]] = set()
        try:
            with io_path(host_path).open("rb") as handle:
                for job in _queued_jobs(handle):
                    command = _notification_command(job)
                    identity = (job.job_id, job.program, job.parameters)
                    if not command or identity in seen:
                        continue
                    if len(seen) == _MAX_COMMAND_JOBS:
                        self._record_cut(
                            state_file,
                            f"stopped after {_MAX_COMMAND_JOBS} jobs that carry a "
                            "command",
                        )
                        return
                    seen.add(identity)
                    yield job, command
                if handle.read(1):
                    self._record_cut(
                        state_file, f"stopped after {_MAX_STATE_BYTES} bytes"
                    )
        except OSError as error:
            record_artifact_failure(self.definition.id, state_file, error)

    def _record_cut(self, state_file: str, reason: str) -> None:
        """Record that a bound ended the scan of a state file before its end."""
        record_artifact_failure(
            self.definition.id,
            state_file,
            f"{reason}; the rest of the queue was not examined",
        )
