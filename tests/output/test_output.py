"""Tests for the console, CSV, HTML and XLSX writers and the render entry point."""

from __future__ import annotations

import csv
import io
import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from openpyxl import Workbook, load_workbook
from pyrsistencesniper.core.filesystem import io_path
from pyrsistencesniper.core.models import (
    AccessLevel,
    ChangeEvidence,
    CheckFailure,
    Finding,
    ScanReport,
    SourceRecord,
    SourceStatus,
)
from pyrsistencesniper.output import (
    console_output,
    csv_output,
    html_output,
    render,
    requires_file,
    xlsx_output,
)
from pyrsistencesniper.output.rows import COLUMNS

from ..conftest import remove_over_length_tree

_RULE_WIDTH = 60
_INCOMPLETE_RULE = "!" * _RULE_WIDTH
_GROUP_RULE = "=" * _RULE_WIDTH
_LINES_THROUGH_CHECK_ID = 11

_COLUMN_PADDING = 2
_MAX_COLUMN_WIDTH = 60

_FAILED_CHECK = CheckFailure(check_id="run_keys", error="OSError: bad cell")
_LOST_SOURCE = SourceRecord(
    name="SYSTEM", status=SourceStatus.OPEN_FAILED, error="OSError: bad hive"
)
_READ_SOURCE = SourceRecord(name="SOFTWARE", status=SourceStatus.OPENED)
_SURROGATE_ESCAPED_BYTE = b"\xff".decode("utf-8", "surrogateescape")


def _finding(
    path: str = "HKLM\\Run", value: str = "test.exe", **fields: Any
) -> Finding:
    """Build one finding with every always-shown field set."""
    return Finding(
        path=path,
        value=value,
        technique="Test",
        mitre_id="T0000",
        description="Test description",
        access_gained=AccessLevel.SYSTEM,
        hostname="HOST",
        check_id="test_check",
        **fields,
    )


def _report(*findings: Finding, **fields: Any) -> ScanReport:
    """Build a report over the given findings and scan gaps."""
    return ScanReport(findings=findings, **fields)


def _console(report: ScanReport) -> str:
    """Write the console report and return the text an analyst reads."""
    out = io.StringIO()
    console_output.write(report, out)
    return out.getvalue()


def _csv_rows(report: ScanReport) -> list[dict[str, str]]:
    """Write the CSV report and return its data rows keyed by column heading."""
    out = io.StringIO(newline="")
    csv_output.write(report, out)
    return list(csv.DictReader(io.StringIO(out.getvalue(), newline="")))


def _html(report: ScanReport) -> str:
    """Write the HTML report and return the page text."""
    out = io.StringIO()
    html_output.write(report, out)
    return out.getvalue()


def _payload(page: str, variable: str) -> Any:
    """Return one of the JSON payloads the script of an HTML report holds."""
    payload = re.search(rf"^var {variable}=(.*);$", page, re.MULTILINE)
    assert payload is not None
    return json.loads(payload.group(1))


def _html_data(report: ScanReport, variable: str = "ROWS") -> Any:
    """Write the HTML report and return one of its JSON payloads."""
    return _payload(_html(report), variable)


def _workbook(report: ScanReport) -> Workbook:
    """Write the workbook into memory and load it back."""
    out = io.BytesIO()
    xlsx_output.write(report, out)
    out.seek(0)
    return load_workbook(out)


def _sheet_rows(workbook: Workbook, title: str) -> list[tuple[Any, ...]]:
    """Return every row of one sheet as plain cell values."""
    return list(workbook[title].iter_rows(values_only=True))


def _findings_rows(report: ScanReport) -> list[dict[str, Any]]:
    """Write the workbook and return its findings rows keyed by column heading."""
    header, *rows = _sheet_rows(_workbook(report), "Findings")
    return [dict(zip(header, row, strict=True)) for row in rows]


def test_console_of_a_clean_scan_without_findings_is_one_line() -> None:
    """A scan that read every source and found nothing prints one line: No findings."""
    assert _console(_report(inventory=(_READ_SOURCE,))) == "No findings.\n"


def test_console_groups_findings_by_technique_and_counts_them() -> None:
    """Each technique heads its findings, sorted by MITRE id, with a final total."""
    report = _report(
        _finding(path="HKLM\\Run", value="b.exe"),
        Finding(path="/etc/cron.d/job", value="/usr/bin/a", mitre_id="T0000.001"),
        _finding(path="HKLM\\RunOnce", value="c.exe"),
    )

    assert _console(report) == (
        f"\n{_GROUP_RULE}\n[T0000] Test (2 finding(s))\n{_GROUP_RULE}\n"
        "Hostname: HOST\n"
        "Path: HKLM\\Run\n"
        "Value: b.exe\n"
        "Description: Test description\n"
        "Access Gained: SYSTEM\n"
        "Severity: MEDIUM\n"
        "Check ID: test_check\n"
        "\n"
        "Hostname: HOST\n"
        "Path: HKLM\\RunOnce\n"
        "Value: c.exe\n"
        "Description: Test description\n"
        "Access Gained: SYSTEM\n"
        "Severity: MEDIUM\n"
        "Check ID: test_check\n"
        "\n"
        f"\n{_GROUP_RULE}\n[T0000.001]  (1 finding(s))\n{_GROUP_RULE}\n"
        "Path: /etc/cron.d/job\n"
        "Value: /usr/bin/a\n"
        "Description: \n"
        "Access Gained: USER\n"
        "Severity: MEDIUM\n"
        "Check ID: \n"
        "\n"
        "Total: 3 finding(s)\n"
    )


def test_console_lists_a_technique_ahead_of_its_sub_techniques() -> None:
    """A technique is listed ahead of its sub-techniques, as MITRE orders them."""
    report = _report(
        Finding(mitre_id="T1547.001", technique="Registry Run Keys"),
        Finding(mitre_id="T1547", technique="Boot or Logon Autostart Execution"),
        Finding(mitre_id="T1546.015", technique="Component Object Model Hijacking"),
    )

    lines = _console(report).splitlines()

    assert [line for line in lines if line.startswith("[T")] == [
        "[T1546.015] Component Object Model Hijacking (1 finding(s))",
        "[T1547] Boot or Logon Autostart Execution (1 finding(s))",
        "[T1547.001] Registry Run Keys (1 finding(s))",
    ]


@pytest.mark.parametrize(
    ("value", "shown"),
    [
        pytest.param("evil.exe\rclean.exe", "evil.exe\\rclean.exe", id="return"),
        pytest.param(
            "evil.exe\nSeverity: INFO", "evil.exe\\nSeverity: INFO", id="newline"
        ),
        pytest.param("evil.exe\x1b[2K", "evil.exe\\x1b[2K", id="escape sequence"),
        pytest.param("evil.exe\x9b2K", "evil.exe\\x9b2K", id="C1 control"),
        pytest.param("evil.exe\x7f", "evil.exe\\x7f", id="delete"),
        pytest.param("C:\\a\tb.exe", "C:\\a\tb.exe", id="tab kept"),
    ],
)
def test_console_escapes_every_control_character_except_tab(
    value: str, shown: str
) -> None:
    """Every control character except tab is shown as its escape on its line."""
    lines = _console(_report(_finding(value=value))).splitlines()

    assert [line for line in lines if line.startswith("Value: ")] == [f"Value: {shown}"]


def test_console_escapes_the_control_characters_of_sources_and_failures() -> None:
    """Names and errors taken from the image are shown escaped below the banners."""
    source = SourceRecord(
        name="NTUSER.DAT",
        owner="alice\x1b[2K",
        status=SourceStatus.OPEN_FAILED,
        error="bad\rhive",
    )
    failure = CheckFailure(
        check_id="ghost_task", artifact="C:\\Tasks\\Evil\nTask", error="bad\x07task"
    )

    assert _console(_report(inventory=(source,), failures=(failure,))) == (
        f"\n{_INCOMPLETE_RULE}\n"
        "SCAN INCOMPLETE: 1 source(s) could not be read\n"
        f"{_INCOMPLETE_RULE}\n"
        "NTUSER.DAT [alice\\x1b[2K]: OPEN_FAILED\n"
        "  bad\\rhive\n"
        "Checks reading these sources produced nothing, "
        "so their findings are missing.\n"
        f"\n{_INCOMPLETE_RULE}\n"
        "SCAN INCOMPLETE: 1 check(s) or artifact(s) failed\n"
        f"{_INCOMPLETE_RULE}\n"
        "ghost_task artifact C:\\Tasks\\Evil\\nTask: bad\\x07task\n"
        "These failed in whole or in part, so findings from them may be missing.\n"
        "No findings.\n"
    )


def test_console_shows_what_resolution_and_the_timeline_established() -> None:
    """Hash, signer, change time, flags and references follow the fixed fields."""
    finding = _finding(
        sha256="ab" * 32,
        signer="Microsoft Windows",
        last_change="2026-07-20 12:00:00",
        change_source="$MFT",
        change_evidence=ChangeEvidence.RESOLVED,
        is_lolbin=True,
        exists=False,
        references=("https://attack.mitre.org/techniques/T0000/",),
    )

    assert _console(_report(finding)).splitlines()[_LINES_THROUGH_CHECK_ID:] == [
        f"SHA256: {'ab' * 32}",
        "Signer: Microsoft Windows",
        "Last Change: 2026-07-20 12:00:00 ($MFT)",
        "Flags: LOLBin, NOT_FOUND",
        "References: https://attack.mitre.org/techniques/T0000/",
        "",
        "Total: 1 finding(s)",
    ]


@pytest.mark.parametrize(
    ("resolved", "flag_lines"),
    [
        pytest.param({}, [], id="nothing resolved"),
        pytest.param(
            {"exists": False}, ["Flags: NOT_FOUND"], id="resolution came back empty"
        ),
        pytest.param(
            {"exists": True, "is_lolbin": True}, ["Flags: LOLBin"], id="one flag"
        ),
        pytest.param(
            {
                "is_lolbin": False,
                "is_builtin": False,
                "is_in_os_directory": False,
                "exists": True,
            },
            [],
            id="present, plain binary",
        ),
        pytest.param(
            {
                "is_lolbin": True,
                "is_builtin": True,
                "is_in_os_directory": True,
                "exists": False,
            },
            ["Flags: LOLBin, Builtin, OS_DIR, NOT_FOUND"],
            id="every flag",
        ),
    ],
)
def test_console_flags_name_what_resolution_established(
    resolved: dict[str, bool], flag_lines: list[str]
) -> None:
    """NOT_FOUND is claimed only for a target that was looked for and is missing."""
    lines = _console(_report(_finding(**resolved))).splitlines()

    assert [line for line in lines if line.startswith("Flags: ")] == flag_lines


@pytest.mark.parametrize(
    ("evidence", "reason_lines"),
    [
        (ChangeEvidence.NOT_RUN, []),
        (ChangeEvidence.NO_MATCH, ["Change Evidence: NO_MATCH"]),
        (ChangeEvidence.NO_ARTIFACT, ["Change Evidence: NO_ARTIFACT"]),
    ],
)
def test_console_says_why_an_undated_finding_is_undated(
    evidence: ChangeEvidence, reason_lines: list[str]
) -> None:
    """An undated finding names the reason, except when the timeline was skipped."""
    lines = _console(_report(_finding(change_evidence=evidence))).splitlines()

    assert lines[_LINES_THROUGH_CHECK_ID:] == [*reason_lines, "", "Total: 1 finding(s)"]


def test_console_reports_the_sources_the_scan_lost() -> None:
    """An empty console report names each source the scan lost, and why."""
    absent = SourceRecord(
        name="SOFTWARE", status=SourceStatus.NOT_COLLECTED, essential=True
    )

    assert _console(_report(inventory=(_LOST_SOURCE, _READ_SOURCE, absent))) == (
        f"\n{_INCOMPLETE_RULE}\n"
        "SCAN INCOMPLETE: 2 source(s) could not be read\n"
        f"{_INCOMPLETE_RULE}\n"
        "SYSTEM: OPEN_FAILED\n"
        "  OSError: bad hive\n"
        "SOFTWARE: NOT_COLLECTED\n"
        "Checks reading these sources produced nothing, "
        "so their findings are missing.\n"
        "No findings.\n"
    )


def test_console_reports_failed_checks_and_lost_artifacts() -> None:
    """An empty console report names each check and artifact that failed."""
    task = r"C:\Windows\System32\Tasks\Evil"
    failures = (
        _FAILED_CHECK,
        CheckFailure(check_id="ghost_task", artifact=task, error="ParseError: bad"),
    )

    assert _console(_report(failures=failures)) == (
        f"\n{_INCOMPLETE_RULE}\n"
        "SCAN INCOMPLETE: 2 check(s) or artifact(s) failed\n"
        f"{_INCOMPLETE_RULE}\n"
        "run_keys: OSError: bad cell\n"
        f"ghost_task artifact {task}: ParseError: bad\n"
        "These failed in whole or in part, so findings from them may be missing.\n"
        "No findings.\n"
    )


def test_csv_always_writes_its_header_row() -> None:
    """A scan that found nothing still writes the full header row."""
    out = io.StringIO(newline="")

    csv_output.write(_report(inventory=(_READ_SOURCE,)), out)

    assert out.getvalue() == (
        "Path,Value,Technique,MITRE ID,Description,Access Gained,Severity,"
        "Last Change,Change Source,Change Evidence,LOLBin,Launcher,Exists,SHA256,"
        "Builtin,OS Directory,Signer,Hostname,Check ID,References,Triage Notes\r\n"
    )


def test_csv_writes_a_finding_under_its_headings() -> None:
    """Each cell lands under the heading of its field, unresolved ones empty."""
    finding = _finding(
        last_change="2026-07-20 12:00:00", change_source="$MFT", exists=False
    )

    (row,) = _csv_rows(_report(finding))

    assert row == {
        **dict.fromkeys(COLUMNS.values(), ""),
        "Path": "HKLM\\Run",
        "Value": "test.exe",
        "Technique": "Test",
        "MITRE ID": "T0000",
        "Description": "Test description",
        "Access Gained": "SYSTEM",
        "Severity": "MEDIUM",
        "Last Change": "2026-07-20 12:00:00",
        "Change Source": "$MFT",
        "Change Evidence": "NOT_RUN",
        "Exists": "False",
        "Hostname": "HOST",
        "Check ID": "test_check",
    }


def test_csv_carries_a_gap_as_an_error_row_ahead_of_the_findings() -> None:
    """A gap rides in the findings' own columns, so a parser meets one table shape."""
    gap, finding = _csv_rows(
        _report(_finding(), inventory=(_LOST_SOURCE,), hostname="HOST")
    )

    assert (gap["Severity"], gap["Path"], gap["Value"], gap["Hostname"]) == (
        "ERROR",
        "SYSTEM",
        "OPEN_FAILED: OSError: bad hive",
        "HOST",
    )
    assert finding["Severity"] == "MEDIUM"


def test_csv_reports_a_gap_even_without_findings() -> None:
    """A scan that found nothing because a check failed reports the failure."""
    (gap,) = _csv_rows(_report(failures=(_FAILED_CHECK,)))

    assert (gap["Severity"], gap["Check ID"], gap["Value"]) == (
        "ERROR",
        "run_keys",
        "OSError: bad cell",
    )


def test_csv_quotes_a_formula_trigger_in_findings_and_in_gaps() -> None:
    """An attacker names values and artifacts alike, so both are sanitized."""
    failure = CheckFailure(check_id="run_keys", artifact="=HYPERLINK()", error="boom")

    gap, finding = _csv_rows(_report(_finding(value="=CMD()"), failures=(failure,)))

    assert (gap["Path"], finding["Value"]) == ("'=HYPERLINK()", "'=CMD()")


@pytest.mark.parametrize(
    ("field", "payload", "escaped"),
    [
        ("value", "<script>alert(1)</script>", "\\u003cscript\\u003e"),
        ("path", 'HKLM\\<img src=x onerror="alert(1)">', "\\u003cimg src=x"),
    ],
)
def test_html_escapes_markup_an_attacker_put_into_a_finding(
    field: str, payload: str, escaped: str
) -> None:
    """Markup in a finding reaches the page as JSON data with its brackets escaped."""
    report = _report(_finding(**{field: payload}))

    html = _html(report)

    assert payload not in html
    assert escaped in html
    assert _html_data(report)[0][field] == payload


def test_html_carries_every_column_with_its_heading() -> None:
    """The page builds its table from the report columns and their headings."""
    report = _report(_finding())

    assert _html_data(report, "FIELDS") == list(COLUMNS)
    assert _html_data(report, "LABELS") == COLUMNS


def test_html_ships_the_per_column_filter_controls() -> None:
    """The page text carries the filter buttons, the chip bar and the overflow note."""
    html = _html(_report(_finding()))

    assert 'filterBtn.className="col-filter-btn"' in html
    assert '<div class="filter-chips" id="filter-chips"></div>' in html
    assert '" more value(s) not shown - narrow the search above."' in html


def test_html_expander_title_fits_gap_rows_and_findings() -> None:
    """Each row's expander offers to expand the row, a gap row as well as a finding."""
    html = _html(_report())

    assert 'expander.title="Expand this row"' in html


def test_html_row_count_names_the_exclusions_it_counts() -> None:
    """The number after the row count is named for the exclusions an analyst added."""
    html = _html(_report(_finding()))

    assert '" ("+excludeTerms.length+" exclusion(s))"' in html


def test_html_carries_the_candidates_the_timeline_considered() -> None:
    """The detail pane needs every candidate, which no report column holds."""
    candidates = ("2026-07-20 12:00:00 - event log - x", "2026-07-19 08:00:00 - $MFT")
    report = _report(
        _finding(
            last_change="2026-07-20 12:00:00",
            change_source="event log",
            change_candidates=candidates,
        )
    )

    (row,) = _html_data(report)

    assert row["_change_candidates"] == list(candidates)
    assert (row["last_change"], row["change_source"]) == (
        "2026-07-20 12:00:00",
        "event log",
    )


def test_html_explains_the_change_columns_for_the_scanned_system() -> None:
    """The help texts name how this system is dated and which artifact dates it."""
    report = _report(
        _finding(),
        change_basis="Set only from the bodyfile.",
        change_artifacts="bodyfile",
    )

    column_help = _html_data(report, "COLUMN_HELP")

    assert column_help["last_change"] == (
        "Approximate, in UTC. Set only from the bodyfile. An empty cell does not "
        "mean nothing changed; the Change Evidence column says which kind of "
        "empty it is."
    )
    assert (
        "declared but the bodyfile it needs was not" in column_help["change_evidence"]
    )


def test_html_help_falls_back_to_artifact_when_the_report_names_none() -> None:
    """A report that states no artifact has the help text fall back to "artifact"."""
    column_help = _html_data(_report(_finding()), "COLUMN_HELP")

    assert (
        "declared but the artifact it needs was not" in column_help["change_evidence"]
    )


@pytest.mark.parametrize(
    ("gaps", "path", "check_id", "value"),
    [
        pytest.param(
            {"failures": (_FAILED_CHECK,)},
            "",
            "run_keys",
            "OSError: bad cell",
            id="failed check",
        ),
        pytest.param(
            {"inventory": (_LOST_SOURCE,)},
            "SYSTEM",
            "",
            "OPEN_FAILED: OSError: bad hive",
            id="source that was not read",
        ),
        pytest.param(
            {
                "inventory": (
                    SourceRecord(
                        name="SOFTWARE",
                        status=SourceStatus.OPENED,
                        caveat="Uncommitted transactions",
                    ),
                )
            },
            "SOFTWARE",
            "",
            "Uncommitted transactions",
            id="source read with a caveat",
        ),
    ],
)
def test_html_carries_a_gap_as_an_error_row_ahead_of_the_findings(
    gaps: dict[str, Any], path: str, check_id: str, value: str
) -> None:
    """A gap is an ERROR row of the table, ahead of the findings."""
    gap, finding = _html_data(_report(_finding(), **gaps))

    assert (gap["severity"], gap["path"], gap["check_id"], gap["value"]) == (
        "ERROR",
        path,
        check_id,
        value,
    )
    assert finding["severity"] == "MEDIUM"


def test_html_holds_only_findings_when_every_source_was_read() -> None:
    """A clean report carries its findings and no row about the scan itself."""
    rows = _html_data(_report(_finding(), inventory=(_READ_SOURCE,)))

    assert [row["severity"] for row in rows] == ["MEDIUM"]


def test_html_reports_each_gap_once_in_its_table_row() -> None:
    """Each gap's error text appears once on the page, in its table row."""
    html = _html(
        _report(_finding(), inventory=(_LOST_SOURCE,), failures=(_FAILED_CHECK,))
    )

    assert html.count("OSError: bad hive") == 1
    assert html.count("OSError: bad cell") == 1


def test_html_counts_gaps_apart_from_findings() -> None:
    """Total counts the findings and the Errors card counts the gap rows."""
    html = _html(_report(_finding(), _finding(), failures=(_FAILED_CHECK,)))

    cards = re.findall(
        r'<div class="stat-value">(\d+)</div><div class="stat-label">(\w+)</div>', html
    )
    assert cards == [
        ("2", "Total"),
        ("0", "High"),
        ("2", "Medium"),
        ("0", "Low"),
        ("0", "Info"),
        ("1", "Errors"),
    ]


def test_html_states_when_the_report_was_written() -> None:
    """The header states the time the page was written, in UTC."""
    before = datetime.now(UTC).replace(microsecond=0)
    html = _html(_report())
    after = datetime.now(UTC)

    stamp = re.search(r'<div class="timestamp">Generated: (.+) UTC</div>', html)
    assert stamp is not None
    written = datetime.strptime(stamp.group(1), "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
    assert before <= written <= after


def test_xlsx_writes_the_findings_under_the_column_headings() -> None:
    """The workbook opens with labelled columns, so a value is read under its header."""
    report = _report(
        _finding(
            value="malware.exe",
            last_change="2026-07-20 12:00:00",
            change_source="$MFT",
            exists=False,
        )
    )
    header, row = _sheet_rows(_workbook(report), "Findings")

    assert list(header) == list(COLUMNS.values())
    assert dict(zip(header, row, strict=True)) == {
        **dict.fromkeys(COLUMNS.values()),
        "Path": "HKLM\\Run",
        "Value": "malware.exe",
        "Technique": "Test",
        "MITRE ID": "T0000",
        "Description": "Test description",
        "Access Gained": "SYSTEM",
        "Severity": "MEDIUM",
        "Last Change": "2026-07-20 12:00:00",
        "Change Source": "$MFT",
        "Change Evidence": "NOT_RUN",
        "Exists": "False",
        "Hostname": "HOST",
        "Check ID": "test_check",
    }


def test_xlsx_without_findings_or_gaps_is_one_sheet_with_a_header() -> None:
    """A scan that found nothing still yields a workbook with a header row."""
    workbook = _workbook(_report())

    assert workbook.sheetnames == ["Findings"]
    assert _sheet_rows(workbook, "Findings") == [tuple(COLUMNS.values())]


def test_xlsx_neutralizes_formula_injection() -> None:
    """A value starting with = is quoted so the workbook holds no live formula."""
    workbook = _workbook(_report(_finding(value="=cmd|'/c calc.exe'!A0")))

    cell = workbook["Findings"].cell(row=2, column=2)
    assert (cell.data_type, cell.value) == ("s", "'=cmd|'/c calc.exe'!A0")


@pytest.mark.parametrize(
    "rejected",
    ["\x01", _SURROGATE_ESCAPED_BYTE, chr(0xFFFE), chr(0xFFFF)],
    ids=["control", "surrogate", "noncharacter FFFE", "noncharacter FFFF"],
)
def test_xlsx_survives_a_character_the_format_rejects(rejected: str) -> None:
    """A character the format rejects is replaced, so the workbook still opens."""
    (row,) = _findings_rows(_report(_finding(value=f"C:\\evil{rejected}payload.exe")))

    assert row["Value"] == "C:\\evil\ufffdpayload.exe"


def test_xlsx_fits_column_widths_to_content_up_to_a_cap() -> None:
    """Each column fits its widest text plus padding, up to the width cap."""
    sheet = _workbook(_report(_finding(path="HKLM\\Run", value="x" * 200))).active

    assert sheet.column_dimensions["A"].width == len("HKLM\\Run") + _COLUMN_PADDING
    assert sheet.column_dimensions["B"].width == _MAX_COLUMN_WIDTH


def test_xlsx_carries_a_failed_check_as_an_error_row_and_on_its_own_sheet() -> None:
    """The findings sheet leads with the gap and a second sheet lists what failed."""
    task = r"C:\Windows\System32\Tasks\Evil"
    failures = (
        _FAILED_CHECK,
        CheckFailure(check_id="ghost_task", artifact=task, error="ParseError: bad"),
    )
    workbook = _workbook(_report(_finding(), failures=failures))

    header, first, *_rest = _sheet_rows(workbook, "Findings")
    gap = dict(zip(header, first, strict=True))
    assert workbook.sheetnames == ["Findings", "Failed Checks"]
    assert (gap["Severity"], gap["Check ID"], gap["Value"]) == (
        "ERROR",
        "run_keys",
        "OSError: bad cell",
    )
    assert _sheet_rows(workbook, "Failed Checks") == [
        ("Check", "Error"),
        ("run_keys", "OSError: bad cell"),
        (f"ghost_task artifact {task}", "ParseError: bad"),
    ]


def test_xlsx_lists_every_source_on_a_sources_sheet() -> None:
    """The inventory travels with the workbook, read sources and lost ones alike."""
    user_hive = SourceRecord(
        name="NTUSER.DAT",
        owner="alice",
        status=SourceStatus.REPAIRED,
        path=r"C:\Users\alice\NTUSER.DAT",
        caveat="Uncommitted transactions",
    )
    workbook = _workbook(_report(_finding(), inventory=(_LOST_SOURCE, user_hive)))

    assert workbook.sheetnames == ["Findings", "Sources"]
    assert workbook.active.title == "Findings"
    assert _sheet_rows(workbook, "Sources") == [
        ("Source", "User", "Status", "Caveat", "Path", "Error"),
        ("SYSTEM", None, "OPEN_FAILED", None, None, "OSError: bad hive"),
        (
            "NTUSER.DAT",
            "alice",
            "REPAIRED",
            "Uncommitted transactions",
            r"C:\Users\alice\NTUSER.DAT",
            None,
        ),
    ]


@pytest.mark.parametrize(
    ("format_name", "expected"),
    [("console", False), ("csv", False), ("html", False), ("xlsx", True)],
)
def test_only_the_binary_format_requires_a_file(
    format_name: str, expected: bool
) -> None:
    """The workbook format writes bytes and requires a file; the others write text."""
    assert requires_file(format_name) is expected


def test_render_writes_text_formats_to_stdout_without_a_file(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """With no output path the report goes to stdout, where it can be piped."""
    render(_report(), "console")

    assert capsys.readouterr().out == "No findings.\n"


def test_render_refuses_to_write_a_workbook_to_stdout() -> None:
    """A workbook asked for on stdout raises an error that names its format."""
    with pytest.raises(ValueError, match=r"^The xlsx format requires an output file$"):
        render(_report(_finding()), "xlsx")


def test_render_writes_a_csv_file_with_one_line_ending_per_row(tmp_path: Path) -> None:
    """The csv writer ends its own rows; a translating file would double the CR."""
    target = tmp_path / "report.csv"

    render(_report(_finding()), "csv", target)

    lines = target.read_bytes().split(b"\r\n")
    assert [line.split(b",")[0] for line in lines] == [b"Path", b"HKLM\\Run", b""]
    assert b"\r" not in b"".join(lines)


def test_render_writes_a_report_file_past_the_win32_path_limit(tmp_path: Path) -> None:
    """A report path of 260 characters or more is written through its long form."""
    target = tmp_path / ("d" * 120) / ("e" * 120) / "report.csv"
    io_path(target.parent).mkdir(parents=True)
    try:
        render(_report(_finding()), "csv", target)

        assert io_path(target).is_file()
    finally:
        remove_over_length_tree(target, tmp_path)


def test_render_writes_csv_to_stdout_with_one_line_ending_per_row(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stdout that ends lines with CRLF, as on Windows, ends each CSV row once."""
    windows_stdout = io.TextIOWrapper(io.BytesIO(), encoding="utf-8", newline="\r\n")
    monkeypatch.setattr(sys, "stdout", windows_stdout)

    render(_report(_finding()), "csv")

    windows_stdout.flush()
    lines = windows_stdout.buffer.getvalue().split(b"\r\n")
    assert [line.split(b",")[0] for line in lines] == [b"Path", b"HKLM\\Run", b""]
    assert b"\r" not in b"".join(lines)


def test_render_writes_to_a_stdout_that_offers_no_reconfigure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stdout lacking reconfigure, such as a StringIO, receives the report as is."""
    plain_stdout = io.StringIO()
    monkeypatch.setattr(sys, "stdout", plain_stdout)

    render(_report(), "console")

    assert plain_stdout.getvalue() == "No findings.\n"


def test_render_writes_an_html_file(tmp_path: Path) -> None:
    """The page a browser opens is the one the writer produced, whole."""
    target = tmp_path / "report.html"

    render(_report(_finding(value="malware.exe")), "html", target)

    page = target.read_text(encoding="utf-8")
    assert page.startswith("<!DOCTYPE html>")
    assert [row["value"] for row in _payload(page, "ROWS")] == ["malware.exe"]


def test_render_writes_a_text_file_as_utf8_whatever_the_host_codepage(
    tmp_path: Path,
) -> None:
    """A name the legacy codepage lacks is written unchanged, as UTF-8."""
    target = tmp_path / "report.txt"
    path = "C:\\Users\\alice\\\u666e\u901a.exe"

    render(_report(_finding(path=path)), "console", target)

    assert f"Path: {path}".encode() in target.read_bytes().splitlines()


def test_render_writes_a_workbook_file(tmp_path: Path) -> None:
    """The binary format is written as bytes a spreadsheet program can open."""
    target = tmp_path / "report.xlsx"

    render(_report(_finding(value="malware.exe")), "xlsx", target)

    assert load_workbook(target)["Findings"].cell(row=2, column=2).value == (
        "malware.exe"
    )


def test_render_to_a_console_escapes_what_its_codepage_lacks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A name outside the console codepage is escaped and the report completes."""
    legacy_console = io.TextIOWrapper(io.BytesIO(), encoding="cp1252", newline="")
    monkeypatch.setattr(sys, "stdout", legacy_console)

    render(_report(_finding(path="C:\\Users\\alice\\\u666e\u901a.exe")), "console")

    legacy_console.flush()
    written = legacy_console.buffer.getvalue().decode("cp1252")
    assert "Path: C:\\Users\\alice\\\\u666e\\u901a.exe\n" in written
    assert written.endswith("Total: 1 finding(s)\n")


def test_render_to_a_file_escapes_a_name_outside_utf8(tmp_path: Path) -> None:
    """A lone surrogate in a file name is escaped and later findings are written."""
    target = tmp_path / "report.txt"
    report = _report(
        _finding(path=f"evil{_SURROGATE_ESCAPED_BYTE}.exe"),
        _finding(path="the one after"),
    )

    render(report, "console", target)

    written = target.read_text(encoding="utf-8")
    assert "Path: evil\\udcff.exe\n" in written
    assert "Path: the one after\n" in written
