"""Tests for the Windows time sources: Sysmon spellings, $MFT and event logs."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pyrsistencesniper.core.models import (
    ChangeEvidence,
    FileWriteTime,
    Finding,
    TimeEvidence,
)
from pyrsistencesniper.core.timeline import Precision, TimeCandidate, timestamp
from pyrsistencesniper.windows.filesystem import WindowsImage
from pyrsistencesniper.windows.timeline import (
    EventLogTime,
    WindowsEvidence,
    sysmon_target_spellings,
)

from .conftest import EventLogs, FakeEventRecord
from .test_mft import SI_MODIFIED_DT, SI_MODIFIED_FT, build_file_record, file_name

_ROOT_DIRECTORY_RECORD = 5
_SID = "S-1-5-21-7-8-9-1001"
_ADMIN_SID = "S-1-5-21-1-2-3-1005"
_SIDS = {"alice": _SID, "s-1-admin": _ADMIN_SID}
_SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
_SYSMON_LOG = "Microsoft-Windows-Sysmon%4Operational.evtx"
_RECORD_TIME = datetime(2026, 7, 21, 12, 0, 0, tzinfo=UTC)
_WRITE_TIME = datetime(2024, 3, 5, 9, 30, 0, tzinfo=UTC)
_RUN_VALUE = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Evil"
_ACCESSIBILITY_CONFIGURATION = (
    r"HKU\.DEFAULT\Software\Microsoft\Windows NT\CurrentVersion\Accessibility"
    r"\Configuration"
)
_INPROC_SERVER = r"CLSID\{00000000-0000-0000-0000-000000000001}\InprocServer32"
_MACHINE_INPROC_SERVER = rf"HKLM\SOFTWARE\Classes\{_INPROC_SERVER}"
_HKCR_INPROC_SERVER = rf"HKCR\{_INPROC_SERVER}"
_IMAGE_PATH_IN_SET_002 = r"HKLM\SYSTEM\ControlSet002\Services\Evil\ImagePath"
_IMAGE_PATH_IN_CURRENT_SET = r"HKLM\SYSTEM\CurrentControlSet\Services\Evil\ImagePath"
_ARABIC_INDIC_123 = "\u0661\u0662\u0663"
_TICKS_PER_SECOND = 10_000_000
_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)


def _filetime(when: datetime) -> int:
    """Return an aware datetime as the FILETIME an $MFT record stores."""
    return int((when - _FILETIME_EPOCH).total_seconds()) * _TICKS_PER_SECOND


def _sysmon_value_set(match_value: str) -> EventLogTime:
    """Return the descriptor of a Sysmon value-set record for one target path."""
    return EventLogTime(
        channel=_SYSMON_CHANNEL,
        event_ids=(13,),
        match_field="TargetObject",
        match_value=match_value,
    )


def _evidence(
    image_root: Path,
    mft_records: bytes | None = None,
) -> WindowsEvidence:
    """Build the time sources of an image, with an $MFT when records are given."""
    mft_path = None
    if mft_records is not None:
        mft_path = image_root.parent / "collected.mft"
        mft_path.write_bytes(mft_records)
    return WindowsEvidence(WindowsImage(image_root), _SIDS, mft_path)


@pytest.mark.parametrize(
    ("finding_path", "expected"),
    [
        pytest.param(
            _RUN_VALUE,
            (_RUN_VALUE, rf"{_RUN_VALUE}\(Default)"),
            id="machine_path",
        ),
        pytest.param(
            r"HKU\alice\Software\Run\Evil",
            (
                rf"HKU\{_SID}\Software\Run\Evil",
                rf"HKU\{_SID}\Software\Run\Evil\(Default)",
            ),
            id="user_path_onto_the_sid",
        ),
        pytest.param(
            r"HKU\ALICE\Software\Run",
            (rf"HKU\{_SID}\Software\Run", rf"HKU\{_SID}\Software\Run\(Default)"),
            id="user_in_another_case",
        ),
        pytest.param(r"HKU\ghost\Software\Run", (), id="user_without_a_sid"),
        pytest.param(
            r"HKU\S-1-admin\Software\Run\Evil",
            (
                rf"HKU\{_ADMIN_SID}\Software\Run\Evil",
                rf"HKU\{_ADMIN_SID}\Software\Run\Evil\(Default)",
            ),
            id="profile_folder_named_like_a_sid",
        ),
        pytest.param(
            rf"HKU\{_SID}\Software\Run",
            (rf"HKU\{_SID}\Software\Run", rf"HKU\{_SID}\Software\Run\(Default)"),
            id="path_already_carrying_a_sid",
        ),
        pytest.param(
            _ACCESSIBILITY_CONFIGURATION,
            (
                _ACCESSIBILITY_CONFIGURATION,
                rf"{_ACCESSIBILITY_CONFIGURATION}\(Default)",
            ),
            id="default_hive_under_its_own_name",
        ),
        pytest.param(
            rf"HKU\alice\SOFTWARE\Classes\{_INPROC_SERVER}",
            (
                rf"HKU\{_SID}_Classes\{_INPROC_SERVER}",
                rf"HKU\{_SID}_Classes\{_INPROC_SERVER}\(Default)",
            ),
            id="user_com_server_key_onto_the_classes_hive",
        ),
        pytest.param(
            r"HKU\alice\SOFTWARE\CLASSES",
            (rf"HKU\{_SID}_Classes", rf"HKU\{_SID}_Classes\(Default)"),
            id="user_classes_key_itself",
        ),
        pytest.param(
            r"HKU\alice\Software\ClassesBackup\Evil",
            (
                rf"HKU\{_SID}\Software\ClassesBackup\Evil",
                rf"HKU\{_SID}\Software\ClassesBackup\Evil\(Default)",
            ),
            id="key_named_like_the_classes_key",
        ),
        pytest.param(
            _MACHINE_INPROC_SERVER,
            (
                _MACHINE_INPROC_SERVER,
                rf"{_MACHINE_INPROC_SERVER}\(Default)",
                _HKCR_INPROC_SERVER,
                rf"{_HKCR_INPROC_SERVER}\(Default)",
            ),
            id="machine_com_server_key_also_under_hkcr",
        ),
        pytest.param(
            r"HKLM\SOFTWARE\Classes",
            (
                r"HKLM\SOFTWARE\Classes",
                r"HKLM\SOFTWARE\Classes\(Default)",
                "HKCR",
                r"HKCR\(Default)",
            ),
            id="machine_classes_key_itself",
        ),
        pytest.param(
            r"hklm\software\CLASSES\txtfile\shell\open\command",
            (
                r"hklm\software\CLASSES\txtfile\shell\open\command",
                r"hklm\software\CLASSES\txtfile\shell\open\command\(Default)",
                r"HKCR\txtfile\shell\open\command",
                r"HKCR\txtfile\shell\open\command\(Default)",
            ),
            id="machine_classes_key_in_another_case",
        ),
        pytest.param(
            r"HKLM\SOFTWARE\ClassesBackup\Evil",
            (
                r"HKLM\SOFTWARE\ClassesBackup\Evil",
                r"HKLM\SOFTWARE\ClassesBackup\Evil\(Default)",
            ),
            id="key_named_like_the_machine_classes_key",
        ),
        pytest.param(
            r"HKLM\SOFTWARE\Vendor\Classes\Evil",
            (
                r"HKLM\SOFTWARE\Vendor\Classes\Evil",
                r"HKLM\SOFTWARE\Vendor\Classes\Evil\(Default)",
            ),
            id="classes_key_below_another_machine_key",
        ),
        pytest.param(
            _IMAGE_PATH_IN_SET_002,
            (
                _IMAGE_PATH_IN_SET_002,
                rf"{_IMAGE_PATH_IN_SET_002}\(Default)",
                _IMAGE_PATH_IN_CURRENT_SET,
                rf"{_IMAGE_PATH_IN_CURRENT_SET}\(Default)",
            ),
            id="numbered_set_also_as_current",
        ),
        pytest.param(
            r"HKLM\SYSTEM\ControlSet001",
            (
                r"HKLM\SYSTEM\ControlSet001",
                r"HKLM\SYSTEM\ControlSet001\(Default)",
                r"HKLM\SYSTEM\CurrentControlSet",
                r"HKLM\SYSTEM\CurrentControlSet\(Default)",
            ),
            id="control_set_key_itself",
        ),
        pytest.param(
            r"HKLM\SYSTEM\ControlSet001\Control\ControlSet002\Driver",
            (
                r"HKLM\SYSTEM\ControlSet001\Control\ControlSet002\Driver",
                r"HKLM\SYSTEM\ControlSet001\Control\ControlSet002\Driver\(Default)",
                r"HKLM\SYSTEM\CurrentControlSet\Control\ControlSet002\Driver",
                r"HKLM\SYSTEM\CurrentControlSet\Control\ControlSet002\Driver\(Default)",
            ),
            id="key_named_like_a_control_set_below_the_set",
        ),
        pytest.param(
            r"HKLM\SOFTWARE\Vendor\ControlSet001\Run",
            (
                r"HKLM\SOFTWARE\Vendor\ControlSet001\Run",
                r"HKLM\SOFTWARE\Vendor\ControlSet001\Run\(Default)",
            ),
            id="control_set_name_outside_the_system_hive",
        ),
        pytest.param(
            r"HKU\alice\ControlSet001\Evil",
            (
                rf"HKU\{_SID}\ControlSet001\Evil",
                rf"HKU\{_SID}\ControlSet001\Evil\(Default)",
            ),
            id="numbered_control_set_name_in_a_user_hive",
        ),
        pytest.param(
            rf"HKU\{_SID}\CurrentControlSet\Evil",
            (
                rf"HKU\{_SID}\CurrentControlSet\Evil",
                rf"HKU\{_SID}\CurrentControlSet\Evil\(Default)",
            ),
            id="current_control_set_name_in_a_user_hive",
        ),
        pytest.param(
            r"HKLM\SYSTEM\ControlSet001Backup\Evil",
            (
                r"HKLM\SYSTEM\ControlSet001Backup\Evil",
                r"HKLM\SYSTEM\ControlSet001Backup\Evil\(Default)",
            ),
            id="key_named_like_a_control_set",
        ),
        pytest.param(
            rf"HKLM\SYSTEM\ControlSet{_ARABIC_INDIC_123}\Services\Evil",
            (
                rf"HKLM\SYSTEM\ControlSet{_ARABIC_INDIC_123}\Services\Evil",
                rf"HKLM\SYSTEM\ControlSet{_ARABIC_INDIC_123}\Services\Evil\(Default)",
            ),
            id="control_set_numbered_in_other_digits",
        ),
        pytest.param(
            r"HKLM\SOFTWARE\Custom\evil.exe\(Default)",
            (r"HKLM\SOFTWARE\Custom\evil.exe\(Default)",),
            id="path_naming_an_unnamed_value",
        ),
        pytest.param(
            r"HKLM\SOFTWARE\Run\HKLM\SOFTWARE\Classes\CLSID",
            (
                r"HKLM\SOFTWARE\Run\HKLM\SOFTWARE\Classes\CLSID",
                r"HKLM\SOFTWARE\Run\HKLM\SOFTWARE\Classes\CLSID\(Default)",
            ),
            id="value_name_spelling_a_machine_classes_key",
        ),
        pytest.param(
            r"HKLM\SOFTWARE\Run\HKLM\SYSTEM\ControlSet001",
            (
                r"HKLM\SOFTWARE\Run\HKLM\SYSTEM\ControlSet001",
                r"HKLM\SOFTWARE\Run\HKLM\SYSTEM\ControlSet001\(Default)",
            ),
            id="value_name_spelling_a_control_set",
        ),
        pytest.param(
            r"HKU\alice\Software\Run\Software\Classes\X",
            (
                rf"HKU\{_SID}\Software\Run\Software\Classes\X",
                rf"HKU\{_SID}\Software\Run\Software\Classes\X\(Default)",
            ),
            id="value_name_spelling_a_user_classes_key",
        ),
    ],
)
def test_finding_path_is_offered_in_each_spelling_a_sysmon_record_carries(
    finding_path: str, expected: tuple[str, ...]
) -> None:
    """A finding path is offered in every spelling a Sysmon record could carry."""
    assert sysmon_target_spellings(finding_path, _SIDS) == expected


@pytest.mark.parametrize(
    ("finding", "expected"),
    [
        pytest.param(
            Finding(path=_RUN_VALUE),
            (
                _sysmon_value_set(_RUN_VALUE),
                _sysmon_value_set(rf"{_RUN_VALUE}\(Default)"),
            ),
            id="machine_key",
        ),
        pytest.param(
            Finding(path=r"hklm\software\Run\Evil"),
            (
                _sysmon_value_set(r"hklm\software\Run\Evil"),
                _sysmon_value_set(r"hklm\software\Run\Evil\(Default)"),
            ),
            id="machine_key_in_lower_case",
        ),
        pytest.param(
            Finding(path=r"HKU\alice\Software\Run\Evil"),
            (
                _sysmon_value_set(rf"HKU\{_SID}\Software\Run\Evil"),
                _sysmon_value_set(rf"HKU\{_SID}\Software\Run\Evil\(Default)"),
            ),
            id="user_key_onto_the_sid",
        ),
        pytest.param(
            Finding(path=r"HKU\ghost\Software\Run"), (), id="user_without_a_sid"
        ),
        pytest.param(
            Finding(path=_ACCESSIBILITY_CONFIGURATION),
            (
                _sysmon_value_set(_ACCESSIBILITY_CONFIGURATION),
                _sysmon_value_set(rf"{_ACCESSIBILITY_CONFIGURATION}\(Default)"),
            ),
            id="default_hive_key",
        ),
        pytest.param(
            Finding(path=rf"HKU\alice\Software\Classes\{_INPROC_SERVER}"),
            (
                _sysmon_value_set(rf"HKU\{_SID}_Classes\{_INPROC_SERVER}"),
                _sysmon_value_set(rf"HKU\{_SID}_Classes\{_INPROC_SERVER}\(Default)"),
            ),
            id="user_classes_key",
        ),
        pytest.param(
            Finding(path=_MACHINE_INPROC_SERVER),
            (
                _sysmon_value_set(_MACHINE_INPROC_SERVER),
                _sysmon_value_set(rf"{_MACHINE_INPROC_SERVER}\(Default)"),
                _sysmon_value_set(_HKCR_INPROC_SERVER),
                _sysmon_value_set(rf"{_HKCR_INPROC_SERVER}\(Default)"),
            ),
            id="machine_classes_key_in_both_spellings",
        ),
        pytest.param(
            Finding(path=_IMAGE_PATH_IN_SET_002),
            (
                _sysmon_value_set(_IMAGE_PATH_IN_SET_002),
                _sysmon_value_set(rf"{_IMAGE_PATH_IN_SET_002}\(Default)"),
                _sysmon_value_set(_IMAGE_PATH_IN_CURRENT_SET),
                _sysmon_value_set(rf"{_IMAGE_PATH_IN_CURRENT_SET}\(Default)"),
            ),
            id="control_set_in_both_spellings",
        ),
        pytest.param(
            Finding(path=r"Windows\System32\Tasks\Evil"),
            (FileWriteTime(path=r"Windows\System32\Tasks\Evil"),),
            id="file_finding",
        ),
        pytest.param(
            Finding(
                path=r"Users\alice\Startup\a.lnk", resolve_target=r"Users\alice\e.exe"
            ),
            (FileWriteTime(path=r"Users\alice\Startup\a.lnk"),),
            id="shortcut_by_its_own_record_over_its_target",
        ),
    ],
)
def test_undeclared_finding_is_dated_from_sysmon_or_its_own_mft_record(
    image_root: Path, finding: Finding, expected: tuple[TimeEvidence, ...]
) -> None:
    """A registry finding is dated from Sysmon, a file finding from its $MFT record."""
    evidence = _evidence(image_root)

    assert evidence.fallback(finding) == expected


def test_event_log_descriptor_is_frozen() -> None:
    """Setting a field of a declared descriptor raises AttributeError."""
    descriptor = _sysmon_value_set(_RUN_VALUE)

    with pytest.raises(AttributeError):
        descriptor.channel = "System"


@pytest.mark.parametrize(
    ("weak", "precision"),
    [
        pytest.param(False, Precision.EXACT, id="exact"),
        pytest.param(True, Precision.WEAK, id="weak"),
    ],
)
def test_file_candidate_is_the_si_modified_time_of_the_mft_record(
    image_root: Path, weak: bool, precision: Precision
) -> None:
    """The $SI write time dates a file, graded as its descriptor asks."""
    records = build_file_record(0, parent=1, name="Evil")
    records += build_file_record(1, parent=_ROOT_DIRECTORY_RECORD, name="Tasks")
    evidence = _evidence(image_root, records)
    descriptor = FileWriteTime(path=r"C:\Tasks\Evil", weak=weak)

    assert evidence.available(descriptor) is True
    assert evidence.candidates(descriptor) == [
        TimeCandidate(
            when=SI_MODIFIED_DT,
            source="$MFT",
            detail=r"$MFT $SI Modified of C:\Tasks\Evil (record 0)",
            precision=precision,
        )
    ]


def test_file_without_an_mft_record_yields_no_candidate(image_root: Path) -> None:
    """A file missing from a read $MFT yields no candidate; the $MFT stays available."""
    evidence = _evidence(
        image_root, build_file_record(0, _ROOT_DIRECTORY_RECORD, "other.exe")
    )
    descriptor = FileWriteTime(path="evil.exe")

    assert evidence.candidates(descriptor) == []
    assert evidence.available(descriptor) is True


def test_mft_record_without_standard_information_yields_no_candidate(
    image_root: Path,
) -> None:
    """A record that states no $SI write time yields no candidate."""
    record = build_file_record(
        0,
        _ROOT_DIRECTORY_RECORD,
        "",
        attributes=(file_name(_ROOT_DIRECTORY_RECORD, "evil.exe"),),
    )
    evidence = _evidence(image_root, record)

    assert evidence.candidates(FileWriteTime(path="evil.exe")) == []


def test_image_without_an_mft_has_no_file_evidence(image_root: Path) -> None:
    """Without an $MFT a file descriptor names a missing artifact."""
    evidence = _evidence(image_root)
    descriptor = FileWriteTime(path="evil.exe")

    assert evidence.available(descriptor) is False
    assert evidence.candidates(descriptor) == []


@pytest.mark.parametrize(
    ("fn_ahead_seconds", "hint"),
    [
        pytest.param(
            7200,
            "; timestomping hint: $SI predates $FN by 2:00:00 "
            "($FN Modified 2026-07-22 01:25:25)",
            id="si_two_hours_before_fn",
        ),
        pytest.param(
            61,
            "; timestomping hint: $SI predates $FN by 0:01:01 "
            "($FN Modified 2026-07-21 23:26:26)",
            id="one_second_past_the_slack",
        ),
        pytest.param(60, "", id="at_the_slack"),
        pytest.param(-3600, "", id="si_after_fn"),
    ],
)
def test_timestomping_hint_when_si_predates_fn_beyond_the_slack(
    image_root: Path, fn_ahead_seconds: int, hint: str
) -> None:
    """$SI well before $FN is called out, as only $SI is settable from user mode."""
    record = build_file_record(
        0,
        _ROOT_DIRECTORY_RECORD,
        "evil.exe",
        si_modified_filetime=SI_MODIFIED_FT,
        fn_modified_filetime=SI_MODIFIED_FT + fn_ahead_seconds * _TICKS_PER_SECOND,
    )
    evidence = _evidence(image_root, record)

    [candidate] = evidence.candidates(FileWriteTime(path="evil.exe"))

    assert candidate.when == SI_MODIFIED_DT
    assert candidate.detail == f"$MFT $SI Modified of evil.exe (record 0){hint}"


def test_event_log_candidate_cites_the_channel_event_and_record(
    image_root: Path, event_logs: EventLogs
) -> None:
    """Each matching record is a candidate that names where it was found."""
    event_logs.seed(
        _SYSMON_LOG,
        FakeEventRecord(13, "TargetObject", _RUN_VALUE, 2),
        FakeEventRecord(13, "TargetObject", r"HKLM\SOFTWARE\Other", 3),
        FakeEventRecord(12, "TargetObject", _RUN_VALUE, 4),
    )
    evidence = _evidence(image_root)
    descriptor = _sysmon_value_set(_RUN_VALUE)

    assert evidence.available(descriptor) is True
    assert evidence.candidates(descriptor) == [
        TimeCandidate(
            when=_RECORD_TIME,
            source="event log",
            detail=(
                f"{_SYSMON_CHANNEL} event 13 (record 2) "
                f"matched TargetObject={_RUN_VALUE}"
            ),
            precision=Precision.EXACT,
        )
    ]


@pytest.mark.parametrize(
    ("finding_path", "target"),
    [
        pytest.param(
            rf"HKU\alice\SOFTWARE\Classes\{_INPROC_SERVER}",
            rf"HKU\{_SID}_Classes\{_INPROC_SERVER}\(Default)",
            id="user_com_server_key_in_its_classes_hive",
        ),
        pytest.param(
            _MACHINE_INPROC_SERVER,
            rf"{_HKCR_INPROC_SERVER}\(Default)",
            id="machine_com_server_key_under_hkcr",
        ),
    ],
)
def test_key_finding_is_dated_by_the_write_of_its_unnamed_value(
    image_root: Path, event_logs: EventLogs, finding_path: str, target: str
) -> None:
    """A finding at a key path is dated by the record Sysmon logs for its (Default)."""
    event_logs.seed(
        _SYSMON_LOG,
        FakeEventRecord(
            13, "TargetObject", target, 5, when=_WRITE_TIME.replace(tzinfo=None)
        ),
    )
    evidence = _evidence(image_root)
    finding = Finding(path=finding_path)

    dated = timestamp(finding, evidence)

    assert dated.change_evidence is ChangeEvidence.RESOLVED
    assert dated.last_change == "2024-03-05 09:30:00"
    assert dated.change_candidates == (
        f"2024-03-05 09:30:00 - event log - {_SYSMON_CHANNEL} event 13 (record 5) "
        f"matched TargetObject={target}",
    )


def test_missing_event_log_is_an_unavailable_artifact(image_root: Path) -> None:
    """A channel absent from the image gives no candidate and is named missing."""
    evidence = _evidence(image_root)
    descriptor = _sysmon_value_set(_RUN_VALUE)

    assert evidence.available(descriptor) is False
    assert evidence.candidates(descriptor) == []


def test_descriptor_of_another_kind_reads_no_artifact(image_root: Path) -> None:
    """Evidence of another kind yields no candidate, even with an $MFT at hand."""
    evidence = _evidence(
        image_root, build_file_record(0, _ROOT_DIRECTORY_RECORD, "evil.exe")
    )

    assert evidence.candidates(TimeEvidence()) == []
    assert evidence.available(TimeEvidence()) is False


def test_mft_wins_a_tie_with_the_event_log(
    image_root: Path, event_logs: EventLogs
) -> None:
    """A Sysmon record one second after the $MFT record loses the tie to the $MFT."""
    logged = _WRITE_TIME + timedelta(seconds=1)
    event_logs.seed(
        _SYSMON_LOG,
        FakeEventRecord(
            11, "TargetFilename", r"C:\evil.exe", 7, when=logged.replace(tzinfo=None)
        ),
    )
    write_filetime = _filetime(_WRITE_TIME)
    record = build_file_record(
        0, _ROOT_DIRECTORY_RECORD, "evil.exe", write_filetime, write_filetime
    )
    evidence = _evidence(image_root, record)
    finding = Finding(
        path="evil.exe",
        time_evidence=(
            FileWriteTime(path="evil.exe"),
            EventLogTime(_SYSMON_CHANNEL, (11,), "TargetFilename", r"C:\evil.exe"),
        ),
    )

    dated = timestamp(finding, evidence)

    assert dated.change_evidence is ChangeEvidence.RESOLVED
    assert dated.change_source == "$MFT"
    assert dated.last_change == "2024-03-05 09:30:00"
    assert dated.change_candidates == (
        f"2024-03-05 09:30:01 - event log - {_SYSMON_CHANNEL} event 11 (record 7) "
        r"matched TargetFilename=C:\evil.exe",
        "2024-03-05 09:30:00 - $MFT - $MFT $SI Modified of evil.exe (record 0)",
    )
