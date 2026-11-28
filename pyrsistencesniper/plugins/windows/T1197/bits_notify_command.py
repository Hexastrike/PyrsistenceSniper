"""Detect BITS jobs that carry a notification command line (T1197)."""

from __future__ import annotations

import itertools
import re
import struct
import uuid
from collections.abc import Iterable, Iterator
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

_STRING_ENCODING = "utf-16-le"
_UTF16_UNIT_BYTES = 2
_NUL_UNIT = "\x00".encode(_STRING_ENCODING)
_LENGTH_FIELD = struct.Struct("<I")
# Below 65536, so a length's high half is the zero unit the backward walk stops at.
_MAX_STRING_UNITS = 8192
_MIN_COUNTED_STRING_BYTES = _LENGTH_FIELD.size + _UTF16_UNIT_BYTES
_MAX_COUNTED_STRING_BYTES = _LENGTH_FIELD.size + _UTF16_UNIT_BYTES * _MAX_STRING_UNITS
_SID_PREFIX = "S-1-"
_MAX_SUB_AUTHORITIES = 15
_LONGEST_SID = _SID_PREFIX + "0xFFFFFFFFFFFF" + "-4294967295" * _MAX_SUB_AUTHORITIES
_MAX_SID_UNITS = len(_LONGEST_SID + "\x00")
_OWNER_SID_PATTERN = re.compile(re.escape(_SID_PREFIX.encode(_STRING_ENCODING)))
_JOB_ID_SIZE = 16
_STRINGS_BEFORE_OWNER = 4
_MAX_RECORD_BYTES = (
    _JOB_ID_SIZE
    + _STRINGS_BEFORE_OWNER * _MAX_COUNTED_STRING_BYTES
    + _LENGTH_FIELD.size
    + _UTF16_UNIT_BYTES * _MAX_SID_UNITS
)

_WINDOW_BYTES = 4 * 1024 * 1024
_MAX_STATE_FILE_BYTES = 128 * 1024 * 1024
_MAX_COMMAND_JOBS = 10_000

_SERVICE_ACCOUNT_SIDS = frozenset({"S-1-5-18", "S-1-5-19", "S-1-5-20"})


@dataclass(frozen=True, slots=True)
class _BitsJob:
    """One BITS job recovered from the queue manager's state file."""

    job_id: str
    program: str
    parameters: str
    owner: str


def _counted_string_at(window: bytes, length_offset: int, max_units: int) -> str | None:
    """Read the counted UTF-16 string whose length field starts at an offset."""
    if length_offset < 0:
        return None
    units: int = _LENGTH_FIELD.unpack_from(window, length_offset)[0]
    if not 0 < units <= max_units:
        return None
    start = length_offset + _LENGTH_FIELD.size
    end = start + _UTF16_UNIT_BYTES * units
    if end > len(window) or window[end - _UTF16_UNIT_BYTES : end] != _NUL_UNIT:
        return None
    text = window[start : end - _UTF16_UNIT_BYTES].decode(_STRING_ENCODING, "replace")
    return None if "\x00" in text else text


def _counted_string_before(window: bytes, end: int) -> tuple[str, int] | None:
    """Read the counted string ending at an offset, with the offset of its length."""
    if (
        end < _MIN_COUNTED_STRING_BYTES
        or window[end - _UTF16_UNIT_BYTES : end] != _NUL_UNIT
    ):
        return None
    nearest = end - _MIN_COUNTED_STRING_BYTES + _UTF16_UNIT_BYTES
    farthest = max(0, end - _MAX_COUNTED_STRING_BYTES + _UTF16_UNIT_BYTES)
    for high_half in range(nearest, farthest - 1, -_UTF16_UNIT_BYTES):
        if window[high_half : high_half + _UTF16_UNIT_BYTES] == _NUL_UNIT:
            length_offset = high_half - _UTF16_UNIT_BYTES
            text = _counted_string_at(window, length_offset, _MAX_STRING_UNITS)
            return None if text is None else (text, length_offset)
    return None


def _job_before_owner(window: bytes, owner_start: int) -> _BitsJob | None:
    """Recover the job record whose owner SID string begins at an offset."""
    owner_length_offset = owner_start - _LENGTH_FIELD.size
    owner = _counted_string_at(window, owner_length_offset, _MAX_SID_UNITS)
    if owner is None:
        return None
    strings: list[str] = []
    end = owner_length_offset
    for _ in range(_STRINGS_BEFORE_OWNER):
        recovered = _counted_string_before(window, end)
        if recovered is None:
            return None
        text, end = recovered
        strings.append(text)
    if end < _JOB_ID_SIZE:
        return None
    parameters, program, _description, _display_name = strings
    job_id = uuid.UUID(bytes_le=window[end - _JOB_ID_SIZE : end])
    return _BitsJob(
        job_id=f"{{{str(job_id).upper()}}}",
        program=program,
        parameters=parameters,
        owner=owner,
    )


def _state_windows(handle: BinaryIO) -> Iterator[bytes]:
    """Yield bounded windows of a state file, overlapping by the longest record."""
    remaining = _MAX_STATE_FILE_BYTES
    window = b""
    while remaining > 0:
        block = handle.read(min(_WINDOW_BYTES, remaining))
        if not block:
            return
        remaining -= len(block)
        window = window[-_MAX_RECORD_BYTES:] + block
        yield window


def _queued_jobs(handle: BinaryIO) -> Iterator[_BitsJob]:
    """Yield every job record whose owner SID and the strings before it validate."""
    for window in _state_windows(handle):
        for match in _OWNER_SID_PATTERN.finditer(window):
            job = _job_before_owner(window, match.start())
            if job is not None:
                yield job


def _opens_with_program(parameters: str, program: str) -> bool:
    """Tell whether parameters begin with the program, bare or in double quotes."""
    if parameters.startswith('"'):
        quoted_head = parameters[1:].partition('"')[0]
        return quoted_head.lower() == program.lower()
    return parameters.lower().startswith(program.lower())


def _notification_command(job: _BitsJob) -> str:
    """Render the command BITS runs for a job, or empty when it sets none."""
    program = job.program.strip()
    if not program:
        return ""
    parameters = job.parameters.strip()
    if not parameters or _opens_with_program(parameters, program):
        return parameters or program
    return f"{program} {parameters}"


def _distinct_commands(jobs: Iterable[_BitsJob]) -> Iterator[tuple[_BitsJob, str]]:
    """Pair each command job with its command, once per id, program and parameters."""
    seen: set[tuple[str, str, str]] = set()
    for job in jobs:
        command = _notification_command(job)
        identity = (job.job_id, job.program, job.parameters)
        if command and identity not in seen:
            seen.add(identity)
            yield job, command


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
                    if job.owner in _SERVICE_ACCOUNT_SIDS
                    else AccessLevel.USER
                ),
                resolve_target=job.program,
                time_evidence=(FileWriteTime(path=state_file, weak=True),),
            )
            for state_file in _STATE_FILES
            for job, command in self._command_jobs(state_file)
        ]

    def _command_jobs(self, state_file: str) -> Iterator[tuple[_BitsJob, str]]:
        """Yield each distinct job of a state file that runs a command, bounded."""
        host_path = self.filesystem.resolve_file(state_file)
        if host_path is None:
            return
        try:
            with io_path(host_path).open("rb") as handle:
                commands = _distinct_commands(_queued_jobs(handle))
                yield from itertools.islice(commands, _MAX_COMMAND_JOBS)
                if next(commands, None) is not None:
                    self._record_cut(
                        state_file,
                        f"stopped after {_MAX_COMMAND_JOBS} jobs that carry a command",
                    )
                elif handle.read(1):
                    self._record_cut(
                        state_file, f"stopped after {_MAX_STATE_FILE_BYTES} bytes"
                    )
        except OSError as error:
            record_artifact_failure(self.definition.id, state_file, error)

    def _record_cut(self, state_file: str, reason: str) -> None:
        """Record that a bound ended the scan of a state file before its end."""
        record_artifact_failure(
            self.definition.id,
            state_file,
            f"{reason}, and the rest of the queue was left unread",
        )
