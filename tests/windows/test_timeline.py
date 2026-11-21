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
    sysmon_target_candidates,
)

from .conftest import EventLogs, FakeEventRecord
from .test_mft import SI_MODIFIED_DT, SI_MODIFIED_FT, build_file_record, file_name

_ROOT_RECORD = 5
_SID = "S-1-5-21-7-8-9-1001"
_SIDS = {"alice": _SID}
_SYSMON = "Microsoft-Windows-Sysmon/Operational"
_SYSMON_LOG = "Microsoft-Windows-Sysmon%4Operational.evtx"
_RUN_VALUE = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Evil"
_TICKS_PER_SECOND = 10_000_000
_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)


def _filetime(when: datetime) -> int:
    """Return an aware datetime as the FILETIME an $MFT record stores."""
    return int((when - _FILETIME_EPOCH).total_seconds()) * _TICKS_PER_SECOND


def _sysmon(match_value: str) -> EventLogTime:
    """Return the descriptor of a Sysmon registry-set record for one key path."""
    return EventLogTime(
        channel=_SYSMON,
        event_ids=(13,),
        match_field="TargetObject",
        match_value=match_value,
    )


def _evidence(
    image_root: Path,
    mft_records: bytes | None = None,
    controlset: str = "ControlSet001",
) -> WindowsEvidence:
    """Build the time sources of an image, with an $MFT when records are given."""
    mft_path = None
    if mft_records is not None:
        mft_path = image_root.parent / "collected.mft"
        mft_path.write_bytes(mft_records)
    return WindowsEvidence(WindowsImage(image_root), _SIDS, controlset, mft_path)


@pytest.mark.parametrize(
    ("finding_path", "controlset", "expected"),
    [
        pytest.param(_RUN_VALUE, "ControlSet001", (_RUN_VALUE,), id="machine_path"),
        pytest.param(
            r"HKU\alice\Software\Run\Evil",
            "ControlSet001",
            (rf"HKU\{_SID}\Software\Run\Evil",),
            id="user_path_onto_the_sid",
        ),
        pytest.param(
            r"HKU\ALICE\Software\Run",
            "ControlSet001",
            (rf"HKU\{_SID}\Software\Run",),
            id="user_in_another_case",
        ),
        pytest.param(
            r"HKU\ghost\Software\Run", "ControlSet001", (), id="user_without_a_sid"
        ),
        pytest.param(
            r"HKU\S-1-5-18\Software\Run",
            "ControlSet001",
            (r"HKU\S-1-5-18\Software\Run",),
            id="path_already_carrying_a_sid",
        ),
        pytest.param(
            r"HKLM\SYSTEM\ControlSet002\Services\Evil\ImagePath",
            "ControlSet002",
            (
                r"HKLM\SYSTEM\ControlSet002\Services\Evil\ImagePath",
                r"HKLM\SYSTEM\CurrentControlSet\Services\Evil\ImagePath",
            ),
            id="numbered_set_also_as_current",
        ),
        pytest.param(
            r"HKLM\SYSTEM\CurrentControlSet\Services\Evil\ImagePath",
            "ControlSet002",
            (
                r"HKLM\SYSTEM\CurrentControlSet\Services\Evil\ImagePath",
                r"HKLM\SYSTEM\ControlSet002\Services\Evil\ImagePath",
            ),
            id="current_also_as_the_active_set",
        ),
        pytest.param(
            r"hklm\system\currentcontrolset\Services\Evil",
            "ControlSet003",
            (
                r"hklm\system\currentcontrolset\Services\Evil",
                r"hklm\system\ControlSet003\Services\Evil",
            ),
            id="current_in_another_case",
        ),
        pytest.param(
            r"HKU\alice\ControlSet001\Evil",
            "ControlSet001",
            (
                rf"HKU\{_SID}\ControlSet001\Evil",
                rf"HKU\{_SID}\CurrentControlSet\Evil",
            ),
            id="user_path_gets_both_rewrites",
        ),
        pytest.param(
            r"HKLM\SOFTWARE\ControlSet001Backup\Evil",
            "ControlSet001",
            (r"HKLM\SOFTWARE\ControlSet001Backup\Evil",),
            id="key_merely_named_like_a_control_set",
        ),
    ],
)
def test_sysmon_target_candidates(
    finding_path: str, controlset: str, expected: tuple[str, ...]
) -> None:
    """A finding path is offered in every spelling a Sysmon record could carry."""
    assert sysmon_target_candidates(finding_path, _SIDS, controlset) == expected


@pytest.mark.parametrize(
    ("finding", "expected"),
    [
        pytest.param(
            Finding(path=_RUN_VALUE), (_sysmon(_RUN_VALUE),), id="machine_key"
        ),
        pytest.param(
            Finding(path=r"hklm\software\Run\Evil"),
            (_sysmon(r"hklm\software\Run\Evil"),),
            id="machine_key_in_lower_case",
        ),
        pytest.param(
            Finding(path=r"HKU\alice\Software\Run\Evil"),
            (_sysmon(rf"HKU\{_SID}\Software\Run\Evil"),),
            id="user_key_onto_the_sid",
        ),
        pytest.param(
            Finding(path=r"HKU\ghost\Software\Run"), (), id="user_without_sid"
        ),
        pytest.param(
            Finding(path=r"HKLM\SYSTEM\ControlSet002\Services\Evil\ImagePath"),
            (
                _sysmon(r"HKLM\SYSTEM\ControlSet002\Services\Evil\ImagePath"),
                _sysmon(r"HKLM\SYSTEM\CurrentControlSet\Services\Evil\ImagePath"),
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
            (FileWriteTime(path=r"Users\alice\e.exe"),),
            id="file_finding_prefers_the_resolve_target",
        ),
    ],
)
def test_fallback_evidence(
    image_root: Path, finding: Finding, expected: tuple[TimeEvidence, ...]
) -> None:
    """A registry finding is dated from Sysmon, a file finding from its $MFT record."""
    evidence = _evidence(image_root, controlset="ControlSet002")

    assert evidence.fallback(finding) == expected


def test_event_log_descriptor_is_frozen() -> None:
    """Declared evidence stays as declared; no later stage can rewrite it."""
    descriptor = _sysmon(_RUN_VALUE)

    with pytest.raises(AttributeError):
        descriptor.channel = "System"  # type: ignore[misc]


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
    records += build_file_record(1, parent=_ROOT_RECORD, name="Tasks")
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
    """A file the $MFT does not hold is unmatched, in an artifact that was read."""
    evidence = _evidence(image_root, build_file_record(0, _ROOT_RECORD, "other.exe"))
    descriptor = FileWriteTime(path="evil.exe")

    assert evidence.candidates(descriptor) == []
    assert evidence.available(descriptor) is True


def test_mft_record_without_standard_information_yields_no_candidate(
    image_root: Path,
) -> None:
    """A record that states no $SI write time yields no candidate."""
    record = build_file_record(
        0, _ROOT_RECORD, "", attributes=(file_name(_ROOT_RECORD, "evil.exe"),)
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
            id="just_past_the_slack",
        ),
        pytest.param(60, "", id="at_the_slack"),
        pytest.param(-3600, "", id="si_after_fn"),
    ],
)
def test_timestomping_hint_when_si_predates_fn_beyond_the_slack(
    image_root: Path, fn_ahead_seconds: int, hint: str
) -> None:
    """$SI is user-settable and $FN is not, so $SI well before $FN is called out."""
    record = build_file_record(
        0,
        _ROOT_RECORD,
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
    descriptor = _sysmon(_RUN_VALUE)

    assert evidence.available(descriptor) is True
    assert evidence.candidates(descriptor) == [
        TimeCandidate(
            when=datetime(2026, 7, 21, 12, 0, 0, tzinfo=UTC),
            source="event log",
            detail=f"{_SYSMON} event 13 (record 2) matched TargetObject={_RUN_VALUE}",
            precision=Precision.EXACT,
        )
    ]


def test_missing_event_log_is_an_unavailable_artifact(image_root: Path) -> None:
    """A channel the image never held gives no candidate and is named missing."""
    evidence = _evidence(image_root)
    descriptor = _sysmon(_RUN_VALUE)

    assert evidence.available(descriptor) is False
    assert evidence.candidates(descriptor) == []


def test_descriptor_of_another_platform_yields_no_candidate(image_root: Path) -> None:
    """Evidence this platform cannot read contributes nothing, and raises nothing."""
    assert _evidence(image_root).candidates(TimeEvidence()) == []


# The $MFT record and the Sysmon record are one second apart, which is one
# write seen twice. The dates lie well in the past of any clock a test runs on.
def test_mft_wins_a_tie_with_the_event_log(
    image_root: Path, event_logs: EventLogs
) -> None:
    """Two records of one write are settled in favour of the $MFT."""
    written = datetime(2024, 3, 5, 9, 30, 0, tzinfo=UTC)
    logged = written + timedelta(seconds=1)
    event_logs.seed(
        _SYSMON_LOG,
        FakeEventRecord(
            11, "TargetFilename", r"C:\evil.exe", 7, when=logged.replace(tzinfo=None)
        ),
    )
    record = build_file_record(
        0, _ROOT_RECORD, "evil.exe", _filetime(written), _filetime(written)
    )
    evidence = _evidence(image_root, record)
    finding = Finding(
        path="evil.exe",
        time_evidence=(
            FileWriteTime(path="evil.exe"),
            EventLogTime(_SYSMON, (11,), "TargetFilename", r"C:\evil.exe"),
        ),
    )

    dated = timestamp(finding, evidence)

    assert dated.change_evidence is ChangeEvidence.RESOLVED
    assert dated.change_source == "$MFT"
    assert dated.last_change == "2024-03-05 09:30:00"
    assert dated.change_candidates == (
        f"2024-03-05 09:30:01 - event log - {_SYSMON} event 11 (record 7) "
        r"matched TargetFilename=C:\evil.exe",
        "2024-03-05 09:30:00 - $MFT - $MFT $SI Modified of evil.exe (record 0)",
    )
