"""Tests for the row shaping every report format shares: cells and gaps."""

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
    gap_rows,
    report_rows,
    sanitize_cell,
)

_REPLACEMENT = "\ufffd"
_SURROGATE_ESCAPED_BYTE = b"\xff".decode("utf-8", "surrogateescape")


def _gap_rows_of(
    inventory: tuple[SourceRecord, ...] = (),
    failures: tuple[CheckFailure, ...] = (),
    hostname: str = "",
) -> list[dict[str, Any]]:
    """Build the rows a renderer would emit for one scan's gaps."""
    return gap_rows(
        ScanReport(inventory=inventory, failures=failures, hostname=hostname)
    )


def test_change_columns_follow_severity() -> None:
    """The three change columns follow Severity, in this order."""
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
        ("\tcalc.exe", "\tcalc.exe"),
        ("explorer.exe", "explorer.exe"),
        ("a=b", "a=b"),
        ("", ""),
        (42, "42"),
        (False, "False"),
        ("C:\\evil\x01.exe", f"C:\\evil{_REPLACEMENT}.exe"),
        (f"evil{_SURROGATE_ESCAPED_BYTE}.exe", f"evil{_REPLACEMENT}.exe"),
        (f"\x00={_SURROGATE_ESCAPED_BYTE}", f"{_REPLACEMENT}={_REPLACEMENT}"),
        (f"evil{chr(0xFFFE)}.exe", f"evil{_REPLACEMENT}.exe"),
        (f"evil{chr(0xFFFF)}.exe", f"evil{_REPLACEMENT}.exe"),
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
    """The row holds the report columns alone, command line and target left out."""
    row = finding_row(Finding(command="cmd.exe /c evil", resolve_target="evil.exe"))

    assert list(row) == list(COLUMNS)


def test_gap_rows_are_empty_for_a_clean_scan() -> None:
    """A scan that lost no source it needs adds no row about itself."""
    inventory = (
        SourceRecord(name="SOFTWARE", status=SourceStatus.OPENED),
        SourceRecord(name="SAM", status=SourceStatus.NOT_COLLECTED),
    )

    assert _gap_rows_of(inventory) == []


def test_failed_check_row_fills_only_what_a_gap_can_know() -> None:
    """A gap row has the findings' columns and claims no access, target or flag."""
    (row,) = _gap_rows_of(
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
    (row,) = _gap_rows_of(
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

    (row,) = _gap_rows_of((source,))

    assert (row["severity"], row["path"], row["value"], row["description"]) == (
        "ERROR",
        "NTUSER.DAT [alice]",
        "OPEN_FAILED: OSError: bad hive",
        "Checks reading this hive produced nothing.",
    )


def test_uncollected_essential_source_row_states_the_status_alone() -> None:
    """A source missing from the image shows its status with no error text."""
    source = SourceRecord(
        name="SYSTEM", status=SourceStatus.NOT_COLLECTED, essential=True
    )

    (row,) = _gap_rows_of((source,))

    assert (row["path"], row["value"]) == ("SYSTEM", "NOT_COLLECTED")


def test_caveat_of_a_source_that_was_read_gets_its_own_row() -> None:
    """A weakened source is named with its caveat and why the caveat matters."""
    source = SourceRecord(
        name="SOFTWARE",
        status=SourceStatus.REPAIRED,
        caveat="Uncommitted transactions",
        caveat_detail="Recent writes may be missing.",
    )

    (row,) = _gap_rows_of((source,))

    assert (row["severity"], row["path"], row["value"], row["description"]) == (
        "ERROR",
        "SOFTWARE",
        "Uncommitted transactions",
        "Recent writes may be missing.",
    )


def test_caveat_of_a_source_that_failed_to_open_adds_no_row() -> None:
    """An unread source is reported once, as lost; its caveat adds no row."""
    source = SourceRecord(
        name="SYSTEM",
        status=SourceStatus.OPEN_FAILED,
        caveat="Uncommitted transactions",
    )

    assert [row["value"] for row in _gap_rows_of((source,))] == ["OPEN_FAILED"]


def test_gap_rows_put_lost_coverage_before_caveats() -> None:
    """Lost sources lead, then failed checks, then the caveats of sources read."""
    inventory = (
        SourceRecord(
            name="SOFTWARE",
            status=SourceStatus.OPENED,
            caveat="Uncommitted transactions",
        ),
        SourceRecord(name="SYSTEM", status=SourceStatus.OPEN_FAILED),
    )
    failures = (CheckFailure(check_id="run_keys", error="boom"),)

    values = [row["value"] for row in _gap_rows_of(inventory, failures)]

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
