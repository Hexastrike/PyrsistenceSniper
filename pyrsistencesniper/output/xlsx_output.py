"""XLSX workbook renderer for spreadsheet based triage."""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import IO

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.worksheet import Worksheet

from pyrsistencesniper.core.models import ScanReport
from pyrsistencesniper.output.rows import COLUMNS, report_rows, sanitize_cell

_HEADER_FONT = Font(bold=True)
_HEADER_FILL = PatternFill(start_color="D9D9D9", end_color="D9D9D9", fill_type="solid")
_COLUMN_PADDING = 2
_MAX_COLUMN_WIDTH = 60


def _write_sheet(
    sheet: Worksheet, headings: Sequence[str], rows: Iterable[Sequence[object]]
) -> None:
    """Write a styled, frozen header row and the sanitized rows beneath it."""
    for column, heading in enumerate(headings, start=1):
        cell = sheet.cell(row=1, column=column, value=heading)
        cell.font = _HEADER_FONT
        cell.fill = _HEADER_FILL
    sheet.freeze_panes = "A2"
    for row in rows:
        sheet.append([sanitize_cell(cell) for cell in row])


def _fit_columns(sheet: Worksheet) -> None:
    """Fit each column to its longest text plus padding, up to the width cap."""
    for column, texts in enumerate(sheet.iter_cols(values_only=True), start=1):
        longest = max(len(text) for text in texts)
        sheet.column_dimensions[get_column_letter(column)].width = min(
            longest + _COLUMN_PADDING, _MAX_COLUMN_WIDTH
        )


def write(report: ScanReport, out: IO[bytes]) -> None:
    """Write a workbook: the findings, then what the scan read and what it lost."""
    workbook = Workbook()
    findings_sheet = workbook.active
    findings_sheet.title = "Findings"
    _write_sheet(
        findings_sheet,
        list(COLUMNS.values()),
        [[row[field] for field in COLUMNS] for row in report_rows(report)],
    )
    _fit_columns(findings_sheet)

    if report.inventory:
        _write_sheet(
            workbook.create_sheet("Sources"),
            ("Source", "User", "Status", "Caveat", "Path", "Error"),
            [
                (
                    record.name,
                    record.owner,
                    record.status.value,
                    record.caveat,
                    record.path,
                    record.error,
                )
                for record in report.inventory
            ],
        )
    if report.failures:
        _write_sheet(
            workbook.create_sheet("Failed Checks"),
            ("Check", "Error"),
            [(failure.label, failure.error) for failure in report.failures],
        )

    workbook.save(out)
