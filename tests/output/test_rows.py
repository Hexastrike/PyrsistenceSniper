"""Tests for the row shaping every report format shares: cells, flags and gaps."""

from __future__ import annotations

from typing import Any

import pytest
from pyrsistencesniper.core.models import (
    AccessLevel,
    ChangeEvidence,
    CheckFailure,
    Finding,
    ScanReport,
    Severity,
    SourceRecord,
    SourceStatus,
)
from pyrsistencesniper.output.rows import (
    COLUMNS,
    finding_row,
    flags,
    integrity_rows,
    report_rows,
    sanitize_cell,
)

_REPLACEMENT = "\ufffd"

# A non-UTF-8 filename in the image reaches a finding as a lone surrogate via
# surrogateescape, which is routine when a Windows image is mounted on Linux.
_LONE_SURROGATE = chr(0xDCFF)


def _gap_rows(
    inventory: tuple[SourceRecord, ...] = (),
    failures: tuple[CheckFailure, ...] = (),
    hostname: str = "",
) -> list[dict[str, Any]]:
    """Build the rows a renderer would emit for what one scan lost."""
    return integrity_rows(
        ScanReport(inventory=inventory, failures=failures, hostname=hostname)
    )


def test_change_columns_follow_severity() -> None:
    """Reports place change time beside severity, so column order is a contract."""
    fields = list(COLUMNS)
    after_severity = fields[fields.index("severity") + 1 :][:3]

    assert [(field, COLUMNS[field]) for field in after_severity] == [
        ("last_change", "Last Change"),
        ("change_source", "Change Source"),
        ("change_evidence", "Change Evidence"),
    ]


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("=CMD()", "'=CMD()"),
        ("+1+2", "'+1+2"),
        ("-1-2", "'-1-2"),
        ("@SUM(A1)", "'@SUM(A1)"),
        ("\t=CMD()", "'\t=CMD()"),
        ("\r=CMD()", "'\r=CMD()"),
        ("\n=CMD()", "'\n=CMD()"),
        (" =CMD()", "' =CMD()"),
        ("explorer.exe", "explorer.exe"),
        ("a=b", "a=b"),
        ("", ""),
        (42, "42"),
        (False, "False"),
        ("C:\\evil\x01.exe", f"C:\\evil{_REPLACEMENT}.exe"),
        (f"evil{_LONE_SURROGATE}.exe", f"evil{_REPLACEMENT}.exe"),
        (f"\x00={_LONE_SURROGATE}", f"{_REPLACEMENT}={_REPLACEMENT}"),
    ],
)
def test_sanitize_cell_quotes_formulas_and_replaces_rejected_characters(
    raw: object, expected: str
) -> None:
    """A leading formula trigger is quoted; what a workbook rejects is replaced."""
    assert sanitize_cell(raw) == expected


@pytest.mark.parametrize(
    ("field", "value", "cell"),
    [
        pytest.param("access_gained", AccessLevel.USER, "USER", id="enum by value"),
        pytest.param("severity", Severity.HIGH, "HIGH", id="severity by value"),
        pytest.param(
            "change_evidence", ChangeEvidence.NO_MATCH, "NO_MATCH", id="evidence"
        ),
        pytest.param("references", ("ref1", "ref2"), "ref1 | ref2", id="tuple joined"),
        pytest.param("references", (), "", id="empty tuple"),
        pytest.param("is_lolbin", None, "", id="unresolved stays empty"),
        pytest.param("is_lolbin", False, False, id="resolved false stays false"),
        pytest.param("exists", True, True, id="resolved true stays true"),
        pytest.param("value", "test.exe", "test.exe", id="text unchanged"),
    ],
)
def test_finding_row_flattens_each_field_into_one_cell(
    field: str, value: Any, cell: object
) -> None:
    """An unresolved field renders empty and a resolved False stays False."""
    assert finding_row(Finding(**{field: value}))[field] == cell


def test_finding_row_holds_exactly_the_report_columns() -> None:
    """Fields a report does not show, such as the command line, stay out of the row."""
    row = finding_row(Finding(command="cmd.exe /c evil", resolve_target="evil.exe"))

    assert list(row) == list(COLUMNS)


@pytest.mark.parametrize(
    ("resolved", "expected"),
    [
        pytest.param({}, "", id="nothing resolved"),
        pytest.param({"exists": False}, "NOT_FOUND", id="resolution came back empty"),
        pytest.param({"exists": True, "is_lolbin": True}, "LOLBin", id="one flag"),
        pytest.param(
            {
                "is_lolbin": False,
                "is_builtin": False,
                "is_in_os_directory": False,
                "exists": True,
            },
            "",
            id="present, plain binary",
        ),
        pytest.param(
            {
                "is_lolbin": True,
                "is_builtin": True,
                "is_in_os_directory": True,
                "exists": False,
            },
            "LOLBin, Builtin, OS_DIR, NOT_FOUND",
            id="every flag, in column order",
        ),
    ],
)
def test_flags_name_what_resolution_established(
    resolved: dict[str, bool], expected: str
) -> None:
    """NOT_FOUND is claimed only for a target that was looked for and is missing."""
    assert flags(Finding(**resolved)) == expected


def test_integrity_rows_are_empty_for_a_clean_scan() -> None:
    """A scan that read everything adds no row about itself."""
    inventory = (
        SourceRecord(name="SOFTWARE", status=SourceStatus.OPENED),
        SourceRecord(name="SAM", status=SourceStatus.NOT_COLLECTED),
    )

    assert _gap_rows(inventory) == []


def test_failed_check_row_fills_only_what_a_gap_can_know() -> None:
    """A gap row has the findings' columns and claims no access, target or flag."""
    (row,) = _gap_rows(
        failures=(CheckFailure(check_id="run_keys", error="OSError: bad cell"),),
        hostname="HOST",
    )

    expected = dict.fromkeys(COLUMNS, "")
    expected.update(
        severity="ERROR",
        hostname="HOST",
        check_id="run_keys",
        value="OSError: bad cell",
        change_evidence="NOT_APPLICABLE",
        description="Check failed and produced nothing, so its findings are missing.",
    )
    assert row == expected
    assert list(row) == list(COLUMNS)


def test_lost_artifact_row_splits_the_artifact_from_its_check() -> None:
    """The check and the file it lost land in their own columns."""
    (row,) = _gap_rows(
        failures=(
            CheckFailure(
                check_id="scheduled_tasks", artifact=r"C:\Tasks\Bad", error="boom"
            ),
        ),
    )

    assert (row["check_id"], row["path"], row["value"], row["description"]) == (
        "scheduled_tasks",
        r"C:\Tasks\Bad",
        "boom",
        "Could not be read in full, so findings from it may be missing.",
    )


def test_lost_source_row_names_the_owner_and_says_what_was_lost() -> None:
    """The row of a lost user source names its owner and states what was lost."""
    source = SourceRecord(
        name="NTUSER.DAT",
        owner="alice",
        status=SourceStatus.OPEN_FAILED,
        error="OSError: bad hive",
        loss="Checks reading this hive produced nothing.",
    )

    (row,) = _gap_rows((source,))

    assert (row["severity"], row["path"], row["value"], row["description"]) == (
        "ERROR",
        "NTUSER.DAT [alice]",
        "OPEN_FAILED: OSError: bad hive",
        "Checks reading this hive produced nothing.",
    )


def test_uncollected_essential_source_row_states_the_status_alone() -> None:
    """A source the image never held has no error text to invent."""
    source = SourceRecord(
        name="SYSTEM", status=SourceStatus.NOT_COLLECTED, essential=True
    )

    (row,) = _gap_rows((source,))

    assert (row["path"], row["value"]) == ("SYSTEM", "NOT_COLLECTED")


def test_caveat_of_a_source_that_was_read_gets_its_own_row() -> None:
    """A weakened source is named with its caveat and why the caveat matters."""
    source = SourceRecord(
        name="SOFTWARE",
        status=SourceStatus.REPAIRED,
        caveat="Uncommitted transactions",
        caveat_detail="Recent writes may be missing.",
    )

    (row,) = _gap_rows((source,))

    assert (row["severity"], row["path"], row["value"], row["description"]) == (
        "ERROR",
        "SOFTWARE",
        "Uncommitted transactions",
        "Recent writes may be missing.",
    )


def test_caveat_of_a_source_that_never_opened_is_not_reported_twice() -> None:
    """An unread source is reported once, as lost; its caveat adds no row."""
    source = SourceRecord(
        name="SYSTEM",
        status=SourceStatus.OPEN_FAILED,
        caveat="Uncommitted transactions",
    )

    assert [row["value"] for row in _gap_rows((source,))] == ["OPEN_FAILED"]


def test_integrity_rows_put_lost_coverage_before_caveats() -> None:
    """What the scan could not read leads the table, ahead of the softer caveat."""
    inventory = (
        SourceRecord(
            name="SOFTWARE",
            status=SourceStatus.OPENED,
            caveat="Uncommitted transactions",
        ),
        SourceRecord(name="SYSTEM", status=SourceStatus.OPEN_FAILED),
    )
    failures = (CheckFailure(check_id="run_keys", error="boom"),)

    values = [row["value"] for row in _gap_rows(inventory, failures)]

    assert values == ["OPEN_FAILED", "boom", "Uncommitted transactions"]


def test_report_rows_lead_with_the_gaps_then_list_the_findings() -> None:
    """One table carries both, so a reader meets what was lost before what was found."""
    report = ScanReport(
        findings=(Finding(path="HKLM\\Run", value="a.exe"), Finding(path="b")),
        failures=(CheckFailure(check_id="run_keys", error="boom"),),
    )

    assert [(row["severity"], row["path"]) for row in report_rows(report)] == [
        ("ERROR", ""),
        ("MEDIUM", "HKLM\\Run"),
        ("MEDIUM", "b"),
    ]
