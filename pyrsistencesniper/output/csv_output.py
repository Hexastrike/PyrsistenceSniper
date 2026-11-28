"""CSV renderer with spreadsheet formula injection sanitizing."""

from __future__ import annotations

import csv
from typing import IO

from pyrsistencesniper.core.models import ScanReport
from pyrsistencesniper.output.rows import COLUMNS, report_rows, sanitize_cell


def write(report: ScanReport, out: IO[str]) -> None:
    """Write one table: the header, the scan's gaps, then its findings."""
    writer = csv.writer(out)
    writer.writerow(COLUMNS.values())
    writer.writerows(
        [sanitize_cell(row[field]) for field in COLUMNS] for row in report_rows(report)
    )
