"""Tests for the bits_notify_command check: BITS job notification commands (T1197)."""

from __future__ import annotations

import errno
import hashlib
import os
import struct
from pathlib import Path
from typing import NoReturn

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckFailure,
    FileWriteTime,
    Finding,
)
from pyrsistencesniper.plugins.windows.T1197 import bits_notify_command
from pyrsistencesniper.plugins.windows.T1197.bits_notify_command import (
    BitsNotifyCommand,
)
from pyrsistencesniper.windows.resolver import WindowsResolver

from ...conftest import link_directory
from .conftest import make_plugin, setup_filesystem

_DOWNLOADER_FOLDER = r"ProgramData\Microsoft\Network\Downloader"
_QMGR_NAME = "qmgr.db"
_QMGR_FILE = rf"{_DOWNLOADER_FOLDER}\{_QMGR_NAME}"
_JOB_ID = "{8EC53D81-27B3-4AD2-98C2-842F0026396E}"
_STORED_JOB_ID = struct.pack("<IHH", 0x8EC53D81, 0x27B3, 0x4AD2) + bytes.fromhex(
    "98C2842F0026396E"
)
_DISPLAY_NAME = "updater"
_USER_SID = "S-1-5-21-3576990506-1140035765-2682855383-1001"
_LONGEST_SID = "S-1-0xFFFFFFFFFFFF" + "-4294967295" * 15
_PAYLOAD = r"C:\Temp\payload.exe"
_PAYLOAD_COMMAND = rf"{_PAYLOAD} -stage2"
_EMOJI = "\U0001f600"
_EMOJI_PROGRAM = rf"C:\Temp\{_EMOJI}.exe"
_EMOJI_COMMAND = f"{_PAYLOAD} {_EMOJI}"
_FILLER_BYTE = b"\xab"
_FILLER = _FILLER_BYTE * 64
_ENCODING = "utf-16-le"
_UTF16_UNIT_BYTES = 2
_MAX_STRING_UNITS = bits_notify_command._MAX_STRING_UNITS
_WINDOW_BYTES = bits_notify_command._WINDOW_BYTES
_JOB_BOUND = 2
_BYTE_BOUND = 4096


def _terminated(text: str) -> bytes:
    """Encode a string's UTF-16 units and its NUL, as they follow its length field."""
    return f"{text}\x00".encode(_ENCODING)


def _length(units: int) -> bytes:
    """Encode the length field of a counted string declaring this many UTF-16 units."""
    return struct.pack("<I", units)


def _counted(text: str) -> bytes:
    """Encode one counted, NUL-terminated UTF-16 string as the queue stores it."""
    terminated = _terminated(text)
    return _length(len(terminated) // _UTF16_UNIT_BYTES) + terminated


def _job_record(
    *,
    display_name: str = _DISPLAY_NAME,
    description: str = "",
    program: str = "",
    parameters: str = "",
    owner: str = _USER_SID,
) -> bytes:
    """Build one serialised BITS job record."""
    return (
        _STORED_JOB_ID
        + _counted(display_name)
        + _counted(description)
        + _counted(program)
        + _counted(parameters)
        + _counted(owner)
    )


def _queue(*records: bytes) -> bytes:
    """Embed job records in filler, as they sit inside a real state file."""
    return _FILLER + _FILLER.join(records) + _FILLER


def _queue_with_raw_tail(parameters: bytes, owner: bytes) -> bytes:
    """Embed one command job in filler, its last two strings given as raw bytes."""
    head = _STORED_JOB_ID + _counted(_DISPLAY_NAME) + _counted("") + _counted(_PAYLOAD)
    return _FILLER + head + parameters + owner + _FILLER


def _image_path(image_root: Path, windows_path: str) -> Path:
    """Return the host path that a path of the image names below its root."""
    return image_root.joinpath(*windows_path.split("\\"))


def _scan(image_root: Path, files: dict[str, bytes | str]) -> list[Finding]:
    """Run the check over an image holding the given files."""
    plugin = make_plugin(BitsNotifyCommand, image_root)
    setup_filesystem(plugin, files)
    return plugin.run()


class _LockedFile:
    """Stands in for a state file another process holds open without read sharing."""

    def open(self, mode: str) -> NoReturn:
        """Refuse the open as Windows refuses a file locked against reading."""
        raise PermissionError(errno.EACCES, os.strerror(errno.EACCES))


def test_job_with_notification_command_is_reported(tmp_path: Path) -> None:
    """A job carrying a notification command line is persistence and is reported."""
    record = _job_record(program=_PAYLOAD, parameters=_PAYLOAD_COMMAND)

    (finding,) = _scan(tmp_path, {_QMGR_FILE: _queue(record)})

    assert finding.path == rf"{_QMGR_FILE}\{_JOB_ID}"
    assert finding.value == _PAYLOAD_COMMAND
    assert finding.access_gained is AccessLevel.USER
    assert finding.resolve_target == _PAYLOAD
    assert finding.time_evidence == (FileWriteTime(path=_QMGR_FILE, weak=True),)
    assert ledger.failures() == ()


def test_ordinary_transfer_job_stays_quiet(tmp_path: Path) -> None:
    """A job with no notification command is a plain download and stays quiet."""
    record = _job_record(display_name="Edge Component Updater")

    assert _scan(tmp_path, {_QMGR_FILE: _queue(record)}) == []


def test_program_without_parameters_is_reported_alone(tmp_path: Path) -> None:
    """A notification program set with no parameters is the whole command it runs."""
    findings = _scan(tmp_path, {_QMGR_FILE: _queue(_job_record(program=_PAYLOAD))})

    assert [finding.value for finding in findings] == [_PAYLOAD]


def test_parameters_that_omit_the_program_follow_it(tmp_path: Path) -> None:
    """Parameters that leave the program out follow it, as BITS runs both together."""
    program = r"C:\Windows\System32\cmd.exe"
    parameters = "/c whoami"
    record = _job_record(program=program, parameters=parameters)

    findings = _scan(tmp_path, {_QMGR_FILE: _queue(record)})

    assert [finding.value for finding in findings] == [f"{program} {parameters}"]


def test_parameters_that_open_with_the_quoted_program_are_the_command(
    tmp_path: Path,
) -> None:
    """Parameters that open with the program in quotes are the whole command line."""
    program = r"C:\Program Files\App\app.exe"
    parameters = r'"C:\Program Files\App\app.exe" /update'
    record = _job_record(program=program, parameters=parameters)

    findings = _scan(tmp_path, {_QMGR_FILE: _queue(record)})

    assert [finding.value for finding in findings] == [parameters]


def test_parameters_that_quote_another_program_follow_the_program(
    tmp_path: Path,
) -> None:
    """Parameters that open with another quoted program follow the program."""
    program = r"C:\Windows\System32\cmd.exe"
    parameters = r'"C:\Temp\other.exe" /c'
    record = _job_record(program=program, parameters=parameters)

    findings = _scan(tmp_path, {_QMGR_FILE: _queue(record)})

    assert [finding.value for finding in findings] == [f"{program} {parameters}"]


def test_resolution_hashes_the_notification_program(tmp_path: Path) -> None:
    """Resolution hashes the program BITS runs, so the digest is the payload's own."""
    plugin = make_plugin(BitsNotifyCommand, tmp_path)
    record = _job_record(program=_PAYLOAD, parameters=_PAYLOAD_COMMAND)
    setup_filesystem(
        plugin, {_QMGR_FILE: _queue(record), r"Temp\payload.exe": b"MZ payload"}
    )

    (finding,) = plugin.run()
    resolved = WindowsResolver(plugin.filesystem).resolve(finding)

    assert resolved.exists is True
    assert resolved.sha256 == hashlib.sha256(b"MZ payload").hexdigest()


@pytest.mark.parametrize(
    "owner",
    ["S-1-5-18", "S-1-5-19", "S-1-5-20"],
    ids=["LocalSystem", "LocalService", "NetworkService"],
)
def test_job_owned_by_a_service_account_reports_system_access(
    tmp_path: Path, owner: str
) -> None:
    """A job owned by a built-in service account reports SYSTEM access."""
    record = _job_record(program=_PAYLOAD, owner=owner)

    (finding,) = _scan(tmp_path, {_QMGR_FILE: _queue(record)})

    assert finding.access_gained is AccessLevel.SYSTEM


@pytest.mark.parametrize(
    ("strings", "command"),
    [
        ({"display_name": f"{_DISPLAY_NAME} {_EMOJI}"}, _PAYLOAD),
        ({"description": f"{_EMOJI} sync"}, _PAYLOAD),
        ({"program": _EMOJI_PROGRAM}, _EMOJI_PROGRAM),
        ({"parameters": _EMOJI_COMMAND}, _EMOJI_COMMAND),
    ],
    ids=["display_name", "description", "program", "parameters"],
)
def test_string_holding_a_surrogate_pair_keeps_its_job(
    tmp_path: Path, strings: dict[str, str], command: str
) -> None:
    """A character beyond the BMP counts as two UTF-16 units, so its job is read."""
    fields = {"program": _PAYLOAD, **strings}

    findings = _scan(tmp_path, {_QMGR_FILE: _queue(_job_record(**fields))})

    assert [finding.value for finding in findings] == [command]


def test_repeated_record_copies_are_reported_once(tmp_path: Path) -> None:
    """The database keeps superseded page copies, so each job is reported once."""
    record = _job_record(program=_PAYLOAD)

    findings = _scan(tmp_path, {_QMGR_FILE: _queue(record, record, record)})

    assert [finding.value for finding in findings] == [_PAYLOAD]


def test_legacy_queue_file_is_read(tmp_path: Path) -> None:
    """Pre-Windows 10 hosts keep the queue in qmgr0.dat, which is read the same way."""
    legacy_file = rf"{_DOWNLOADER_FOLDER}\qmgr0.dat"

    findings = _scan(tmp_path, {legacy_file: _queue(_job_record(program=_PAYLOAD))})

    assert [finding.path for finding in findings] == [rf"{legacy_file}\{_JOB_ID}"]


def test_absent_queue_reports_nothing(tmp_path: Path) -> None:
    """An image without a BITS state file produces no finding and records nothing."""
    assert make_plugin(BitsNotifyCommand, tmp_path).run() == []
    assert ledger.failures() == ()


def test_truncated_record_is_ignored(tmp_path: Path) -> None:
    """A record cut short by a damaged image yields no half-read finding."""
    record = _job_record(program=_PAYLOAD)

    assert _scan(tmp_path, {_QMGR_FILE: _FILLER + record[: len(record) // 2]}) == []


@pytest.mark.parametrize(
    "state",
    [
        pytest.param(_terminated(_USER_SID) + _FILLER, id="owner_at_the_file_start"),
        pytest.param(_counted(_USER_SID) + _FILLER, id="owner_alone_after_its_length"),
        pytest.param(
            _queue_with_raw_tail(_counted(""), _counted(_USER_SID))[
                len(_FILLER) + len(_STORED_JOB_ID) // 2 :
            ],
            id="job_id_cut_by_the_file_start",
        ),
        pytest.param(
            _queue_with_raw_tail(_counted(""), _length(0) + _terminated(_USER_SID)),
            id="owner_declared_empty",
        ),
        pytest.param(
            _queue_with_raw_tail(_counted(""), _counted(f"{_LONGEST_SID}5")),
            id="owner_longer_than_any_sid",
        ),
        pytest.param(
            _queue_with_raw_tail(_counted(""), _length(1000) + _terminated(_USER_SID)),
            id="owner_running_past_the_file_end",
        ),
        pytest.param(
            _queue_with_raw_tail(
                _counted(""), _length(len(_USER_SID)) + _terminated(_USER_SID)
            ),
            id="owner_ending_on_a_character",
        ),
        pytest.param(
            _queue_with_raw_tail(
                _counted(""), _counted(f"{_USER_SID[:9]}\x00{_USER_SID[9:]}")
            ),
            id="owner_holding_a_nul",
        ),
        pytest.param(
            _queue_with_raw_tail(
                _length(4) + "abcd".encode(_ENCODING), _counted(_USER_SID)
            ),
            id="parameters_unterminated",
        ),
        pytest.param(
            _queue_with_raw_tail(_length(2) + _terminated("abc"), _counted(_USER_SID)),
            id="parameters_declared_shorter_than_their_text",
        ),
        pytest.param(
            _queue_with_raw_tail(
                _counted("x" * _MAX_STRING_UNITS), _counted(_USER_SID)
            ),
            id="parameters_past_the_bound",
        ),
    ],
)
def test_damaged_record_yields_no_row(tmp_path: Path, state: bytes) -> None:
    """A record cut short or with a malformed string yields no row and no failure."""
    assert _scan(tmp_path, {_QMGR_FILE: state}) == []
    assert ledger.failures() == ()


def test_record_on_a_read_window_boundary_is_still_found(tmp_path: Path) -> None:
    """A large queue is read in overlapping windows, so no record falls between them."""
    record = _job_record(program=_PAYLOAD)
    lead = _WINDOW_BYTES - len(record) // 2

    findings = _scan(tmp_path, {_QMGR_FILE: _FILLER_BYTE * lead + record + _FILLER})

    assert [finding.value for finding in findings] == [_PAYLOAD]


def test_longest_readable_record_is_found_across_a_window_boundary(
    tmp_path: Path,
) -> None:
    """A record with every string at its bound, ending a byte past a window, is read."""
    text = "x" * (_MAX_STRING_UNITS - 1)
    record = _job_record(
        display_name=text,
        description=text,
        program=text,
        parameters=text,
        owner=_LONGEST_SID,
    )
    lead = _WINDOW_BYTES + 1 - len(record)

    findings = _scan(tmp_path, {_QMGR_FILE: _FILLER_BYTE * lead + record + _FILLER})

    assert [finding.path for finding in findings] == [rf"{_QMGR_FILE}\{_JOB_ID}"]


def test_only_jobs_with_a_command_count_toward_the_job_bound(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A queue padded with plain transfers still yields the job that runs a command."""
    monkeypatch.setattr(bits_notify_command, "_MAX_COMMAND_JOBS", _JOB_BOUND)
    padding = [_job_record(display_name=f"transfer {index}") for index in range(5)]

    findings = _scan(
        tmp_path, {_QMGR_FILE: _queue(*padding, _job_record(program=_PAYLOAD))}
    )

    assert [finding.value for finding in findings] == [_PAYLOAD]
    assert ledger.failures() == ()


def test_command_jobs_past_the_job_bound_are_cut_and_the_cut_is_recorded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The bound stops the scan of one file, and the ledger says where it stopped."""
    monkeypatch.setattr(bits_notify_command, "_MAX_COMMAND_JOBS", _JOB_BOUND)
    programs = [rf"C:\Temp\{name}.exe" for name in "abc"]
    records = [_job_record(program=program) for program in programs]

    findings = _scan(tmp_path, {_QMGR_FILE: _queue(*records)})

    assert [finding.value for finding in findings] == programs[:_JOB_BOUND]
    assert ledger.failures() == (
        CheckFailure(
            check_id="bits_notify_command",
            artifact=_QMGR_FILE,
            error=(
                f"stopped after {_JOB_BOUND} jobs that carry a command, "
                "and the rest of the queue was left unread"
            ),
        ),
    )


def test_state_file_past_the_byte_bound_is_cut_and_the_cut_is_recorded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only the bounded head of a state file is carved, and the ledger says so."""
    monkeypatch.setattr(bits_notify_command, "_MAX_STATE_FILE_BYTES", _BYTE_BOUND)
    head_program = r"C:\Temp\head.exe"
    head = _queue(_job_record(program=head_program))
    tail = _queue(_job_record(program=r"C:\Temp\tail.exe"))
    padding = _FILLER_BYTE * (_BYTE_BOUND - len(head))

    findings = _scan(tmp_path, {_QMGR_FILE: head + padding + tail})

    assert [finding.value for finding in findings] == [head_program]
    assert ledger.failures() == (
        CheckFailure(
            check_id="bits_notify_command",
            artifact=_QMGR_FILE,
            error=(
                f"stopped after {_BYTE_BOUND} bytes, "
                "and the rest of the queue was left unread"
            ),
        ),
    )


def test_state_file_the_host_refuses_to_open_is_recorded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A state file the host refuses to open costs that file, and that is recorded."""
    plugin = make_plugin(BitsNotifyCommand, tmp_path)
    setup_filesystem(plugin, {_QMGR_FILE: _queue(_job_record(program=_PAYLOAD))})
    monkeypatch.setattr(bits_notify_command, "io_path", lambda path: _LockedFile())

    assert plugin.run() == []
    assert ledger.failures() == (
        CheckFailure(
            check_id="bits_notify_command",
            artifact=_QMGR_FILE,
            error="PermissionError: [Errno 13] Permission denied",
        ),
    )


def test_folder_in_place_of_a_state_file_is_left_unopened(tmp_path: Path) -> None:
    """A folder in place of a state file is left unopened and records nothing."""
    _image_path(tmp_path, _QMGR_FILE).mkdir(parents=True)

    assert make_plugin(BitsNotifyCommand, tmp_path).run() == []
    assert ledger.failures() == ()


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="this host makes no FIFO")
def test_fifo_in_place_of_a_state_file_is_left_unopened(tmp_path: Path) -> None:
    """A FIFO planted as a state file stays unopened, so the scan goes on at once."""
    fifo = _image_path(tmp_path, _QMGR_FILE)
    fifo.parent.mkdir(parents=True)
    os.mkfifo(fifo)

    assert make_plugin(BitsNotifyCommand, tmp_path).run() == []
    assert ledger.failures() == ()


def test_downloader_folder_linked_out_of_the_image_is_left_unread(
    tmp_path: Path,
) -> None:
    """A state file reached through a link out of the image resolves to nothing."""
    image = tmp_path / "image"
    downloader = _image_path(image, _DOWNLOADER_FOLDER)
    downloader.parent.mkdir(parents=True)
    host_folder = tmp_path / "host"
    host_folder.mkdir()
    (host_folder / _QMGR_NAME).write_bytes(_queue(_job_record(program=_PAYLOAD)))
    link_directory(downloader, host_folder)

    assert make_plugin(BitsNotifyCommand, image).run() == []
