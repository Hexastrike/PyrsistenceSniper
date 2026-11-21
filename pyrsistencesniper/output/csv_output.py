"""CSV renderer with spreadsheet formula injection sanitizing."""

from __future__ import annotations

import csv
from typing import IO

from pyrsistencesniper.core.models import ScanReport
from pyrsistencesniper.output.rows import COLUMNS, report_rows, sanitize_cell


# This format exists to be parsed, so a gap shares the findings' columns and is
# told apart by its Severity cell, and a report with nothing in it still
# carries its header row.
def write(report: ScanReport, out: IO[str]) -> None:
    """Write one table: the header, the scan's gaps, then its findings."""
    writer = csv.writer(out)
    writer.writerow(COLUMNS.values())
    for row in report_rows(report):
        writer.writerow([sanitize_cell(row[field]) for field in COLUMNS])
