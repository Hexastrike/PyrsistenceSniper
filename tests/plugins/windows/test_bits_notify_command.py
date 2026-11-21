"""Tests for the bits_notify_command check: BITS job notification commands (T1197)."""

from __future__ import annotations

import struct
from pathlib import Path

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

from ...windows.conftest import link_directory
from .conftest import make_plugin, setup_filesystem

_QMGR_FILE = r"ProgramData\Microsoft\Network\Downloader\qmgr.db"
_LEGACY_FILE = r"ProgramData\Microsoft\Network\Downloader\qmgr0.dat"
_JOB_ID = "{8EC53D81-27B3-4AD2-98C2-842F0026396E}"
_USER_SID = "S-1-5-21-3576990506-1140035765-2682855383-1001"
_PAYLOAD = r"C:\Temp\payload.exe"
_FILLER = b"\xab" * 64


def _job_id_bytes() -> bytes:
    """Build the 16 raw bytes the queue manager writes ahead of a job record."""
    return struct.pack("<IHH", 0x8EC53D81, 0x27B3, 0x4AD2) + bytes.fromhex(
        "98C2842F0026396E"
    )


def _counted(text: str) -> bytes:
    """Encode one counted, NUL-terminated UTF-16 string as the queue stores it."""
    return struct.pack("<I", len(text) + 1) + (text + "\x00").encode("utf-16-le")


def _job_record(
    *,
    display_name: str = "updater",
    description: str = "",
    program: str = "",
    parameters: str = "",
    owner: str = _USER_SID,
) -> bytes:
    """Build one serialised BITS job record."""
    return (
        _job_id_bytes()
        + _counted(display_name)
        + _counted(description)
        + _counted(program)
        + _counted(parameters)
        + _counted(owner)
    )


def _queue(*records: bytes) -> bytes:
    """Embed job records in filler, as they sit inside a real state file."""
    return _FILLER + _FILLER.join(records) + _FILLER


def _scan(image_root: Path, files: dict[str, bytes | str]) -> list[Finding]:
    """Run the check over an image holding the given files."""
    plugin = make_plugin(BitsNotifyCommand, image_root)
    setup_filesystem(plugin, files)
    return plugin.run()


def test_job_with_notification_command_is_reported(tmp_path: Path) -> None:
    """A job carrying a notification command line is persistence and is reported."""
    record = _job_record(program=_PAYLOAD, parameters=rf"{_PAYLOAD} -stage2")

    (finding,) = _scan(tmp_path, {_QMGR_FILE: _queue(record)})

    assert finding.path == rf"{_QMGR_FILE}\{_JOB_ID}"
    assert finding.value == rf"{_PAYLOAD} -stage2"
    assert finding.access_gained is AccessLevel.USER
    assert finding.resolve_target == _PAYLOAD
    assert finding.time_evidence == (FileWriteTime(path=_QMGR_FILE, weak=True),)
    assert ledger.failures() == ()


def test_ordinary_transfer_job_stays_quiet(tmp_path: Path) -> None:
    """A job with no notification command is a plain download and stays quiet."""
    record = _job_record(display_name="Edge Component Updater")

    assert _scan(tmp_path, {_QMGR_FILE: _queue(record)}) == []


def test_program_without_parameters_is_reported_alone(tmp_path: Path) -> None:
    """A notification program set with no parameters is still the command it runs."""
    findings = _scan(tmp_path, {_QMGR_FILE: _queue(_job_record(program=_PAYLOAD))})

    assert [finding.value for finding in findings] == [_PAYLOAD]


def test_parameters_that_omit_the_program_keep_both(tmp_path: Path) -> None:
    """BITS runs the program with its parameters, so a report must carry both."""
    record = _job_record(program=r"C:\Windows\System32\cmd.exe", parameters="/c whoami")

    findings = _scan(tmp_path, {_QMGR_FILE: _queue(record)})

    assert [finding.value for finding in findings] == [
        r"C:\Windows\System32\cmd.exe /c whoami"
    ]


def test_notification_program_is_hashed_not_the_queue_file(tmp_path: Path) -> None:
    """Resolution inspects the program BITS runs, so it is hash- and signer-checked."""
    plugin = make_plugin(BitsNotifyCommand, tmp_path)
    record = _job_record(program=_PAYLOAD, parameters=rf"{_PAYLOAD} -stage2")
    setup_filesystem(
        plugin, {_QMGR_FILE: _queue(record), r"Temp\payload.exe": b"MZ payload"}
    )

    (finding,) = plugin.run()
    resolved = WindowsResolver(plugin.filesystem).resolve(finding)

    assert resolved.exists is True
    assert len(resolved.sha256) == 64


def test_job_owned_by_the_system_account_reports_system_access(
    tmp_path: Path,
) -> None:
    """A job the SYSTEM account owns runs its notification command as SYSTEM."""
    record = _job_record(program=_PAYLOAD, owner="S-1-5-18")

    (finding,) = _scan(tmp_path, {_QMGR_FILE: _queue(record)})

    assert finding.access_gained is AccessLevel.SYSTEM


def test_repeated_record_copies_are_reported_once(tmp_path: Path) -> None:
    """The database keeps superseded page copies, so each job is reported once."""
    record = _job_record(program=_PAYLOAD)

    findings = _scan(tmp_path, {_QMGR_FILE: _queue(record, record, record)})

    assert [finding.value for finding in findings] == [_PAYLOAD]


def test_legacy_queue_file_is_read(tmp_path: Path) -> None:
    """Pre-Windows 10 hosts keep the queue in qmgr0.dat, which is read the same way."""
    findings = _scan(tmp_path, {_LEGACY_FILE: _queue(_job_record(program=_PAYLOAD))})

    assert [finding.path for finding in findings] == [rf"{_LEGACY_FILE}\{_JOB_ID}"]


def test_absent_queue_reports_nothing(tmp_path: Path) -> None:
    """An image without a BITS state file produces no finding and records nothing."""
    assert make_plugin(BitsNotifyCommand, tmp_path).run() == []
    assert ledger.failures() == ()


def test_truncated_record_is_ignored(tmp_path: Path) -> None:
    """A record cut short by a damaged image yields no half-read finding."""
    record = _job_record(program=_PAYLOAD)

    assert _scan(tmp_path, {_QMGR_FILE: _FILLER + record[: len(record) // 2]}) == []


def test_record_on_a_read_window_boundary_is_still_found(tmp_path: Path) -> None:
    """A large queue is read in overlapping windows, so no record falls between them."""
    record = _job_record(program=_PAYLOAD)
    lead = bits_notify_command._WINDOW_BYTES - len(record) // 2

    findings = _scan(tmp_path, {_QMGR_FILE: b"\xab" * lead + record + _FILLER})

    assert [finding.value for finding in findings] == [_PAYLOAD]


def test_jobs_without_a_command_do_not_use_up_the_job_bound(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A queue padded with plain transfers still yields the job that runs a command."""
    monkeypatch.setattr(bits_notify_command, "_MAX_COMMAND_JOBS", 2)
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
    monkeypatch.setattr(bits_notify_command, "_MAX_COMMAND_JOBS", 2)
    records = [_job_record(program=rf"C:\Temp\{name}.exe") for name in "abc"]

    findings = _scan(tmp_path, {_QMGR_FILE: _queue(*records)})

    assert [finding.value for finding in findings] == [
        r"C:\Temp\a.exe",
        r"C:\Temp\b.exe",
    ]
    assert ledger.failures() == (
        CheckFailure(
            check_id="bits_notify_command",
            artifact=_QMGR_FILE,
            error=(
                "stopped after 2 jobs that carry a command; "
                "the rest of the queue was not examined"
            ),
        ),
    )


def test_state_file_past_the_byte_bound_is_cut_and_the_cut_is_recorded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only the bounded head of a state file is carved, and the ledger says so."""
    monkeypatch.setattr(bits_notify_command, "_MAX_STATE_BYTES", 4096)
    head = _queue(_job_record(program=r"C:\Temp\head.exe"))
    tail = _queue(_job_record(program=r"C:\Temp\tail.exe"))

    findings = _scan(tmp_path, {_QMGR_FILE: head + b"\xab" * (4096 - len(head)) + tail})

    assert [finding.value for finding in findings] == [r"C:\Temp\head.exe"]
    assert ledger.failures() == (
        CheckFailure(
            check_id="bits_notify_command",
            artifact=_QMGR_FILE,
            error="stopped after 4096 bytes; the rest of the queue was not examined",
        ),
    )


def test_state_file_that_will_not_open_is_recorded(tmp_path: Path) -> None:
    """A state file the host refuses to open costs that file, and that is recorded."""
    (
        tmp_path / "ProgramData" / "Microsoft" / "Network" / "Downloader" / "qmgr.db"
    ).mkdir(parents=True)

    assert make_plugin(BitsNotifyCommand, tmp_path).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == ("bits_notify_command", _QMGR_FILE)


def test_downloader_directory_linking_out_of_the_image_is_not_read(
    tmp_path: Path,
) -> None:
    """A state file reached through a link out of the image resolves to nothing."""
    image = tmp_path / "image"
    (image / "ProgramData" / "Microsoft" / "Network").mkdir(parents=True)
    host_folder = tmp_path / "host"
    host_folder.mkdir()
    (host_folder / "qmgr.db").write_bytes(_queue(_job_record(program=_PAYLOAD)))
    link_directory(
        image / "ProgramData" / "Microsoft" / "Network" / "Downloader", host_folder
    )

    assert make_plugin(BitsNotifyCommand, image).run() == []
