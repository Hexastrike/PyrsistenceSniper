"""XLSX workbook renderer for spreadsheet based triage."""

from __future__ import annotations

from collections.abc import Sequence
from typing import IO

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.worksheet import Worksheet

from pyrsistencesniper.core.models import ScanReport
from pyrsistencesniper.output.rows import COLUMNS, report_rows, sanitize_cell

_HEADER_FONT = Font(bold=True)
_HEADER_FILL = PatternFill(start_color="D9D9D9", end_color="D9D9D9", fill_type="solid")
_MAX_COLUMN_WIDTH = 60


def _write_sheet(
    sheet: Worksheet,
    headings: Sequence[str],
    rows: Sequence[Sequence[object]],
    *,
    fit_columns: bool = False,
) -> None:
    """Write a styled, frozen header row and the sanitized rows beneath it."""
    widths = [len(heading) for heading in headings]
    for column, heading in enumerate(headings, start=1):
        cell = sheet.cell(row=1, column=column, value=heading)
        cell.font = _HEADER_FONT
        cell.fill = _HEADER_FILL
    sheet.freeze_panes = "A2"
    for row_number, values in enumerate(rows, start=2):
        for column, value in enumerate(values, start=1):
            text = sanitize_cell(value)
            sheet.cell(row=row_number, column=column, value=text)
            widths[column - 1] = max(widths[column - 1], len(text))
    if fit_columns:
        for column, width in enumerate(widths, start=1):
            letter = get_column_letter(column)
            sheet.column_dimensions[letter].width = min(width + 2, _MAX_COLUMN_WIDTH)


def write(report: ScanReport, out: IO[bytes]) -> None:
    """Write a workbook: the findings, then what the scan read and what it lost."""
    workbook = Workbook()
    _write_sheet(
        workbook.active,
        list(COLUMNS.values()),
        [[row[field] for field in COLUMNS] for row in report_rows(report)],
        fit_columns=True,
    )
    workbook.active.title = "Findings"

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
