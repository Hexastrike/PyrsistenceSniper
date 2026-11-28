"""Interactive standalone HTML report renderer."""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from importlib.resources import files
from typing import IO

from jinja2 import Environment

from pyrsistencesniper.core.models import ScanReport, Severity
from pyrsistencesniper.core.timeline import format_ts
from pyrsistencesniper.output.rows import COLUMNS, ERROR_LEVEL, finding_row, gap_rows

_HTML_TEMPLATE = (
    files("pyrsistencesniper.output").joinpath("report.html.j2").read_text("utf-8")
)

_COUNTED_SEVERITIES = (*(level.value for level in Severity), ERROR_LEVEL)


def _column_help(report: ScanReport) -> dict[str, str]:
    """Return the header help of the change columns, worded for this scan."""
    artifacts = report.change_artifacts or "artifact"
    return {
        "last_change": (
            f"Approximate, in UTC. {report.change_basis} An empty cell does not "
            "mean nothing changed; the Change Evidence column says which kind of "
            "empty it is."
        ),
        "change_evidence": (
            "Why the Last Change cell holds what it holds. RESOLVED: dated. "
            "NOT_APPLICABLE: no evidence source applies, because nothing dates this "
            "kind of finding or the key belongs to a user whose SID the image does "
            f"not record. NO_ARTIFACT: evidence was declared but the {artifacts} it "
            "needs was not collected, could not be read or was cleared, so "
            "collecting it would help. NO_MATCH: the artifact was read and had "
            "nothing to say about this entry. REJECTED: times were found and every "
            "one was implausible. NOT_RUN: the timeline stage did not run."
        ),
    }


def write(report: ScanReport, out: IO[str]) -> None:
    """Write a report as one self-contained interactive HTML page."""
    environment = Environment(autoescape=True)
    environment.policies["json.dumps_kwargs"] = {"default": str}
    finding_rows = [
        {**finding_row(finding), "_change_candidates": finding.change_candidates}
        for finding in report.findings
    ]
    rows = [*gap_rows(report), *finding_rows]
    counts = Counter(row["severity"] for row in rows)
    out.write(
        environment.from_string(_HTML_TEMPLATE).render(
            rows=rows,
            fieldnames=list(COLUMNS),
            labels=COLUMNS,
            generated=format_ts(datetime.now(UTC)),
            total=len(finding_rows),
            severity_counts={level: counts[level] for level in _COUNTED_SEVERITIES},
            column_help=_column_help(report),
        )
    )
