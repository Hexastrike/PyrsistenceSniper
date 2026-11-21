"""Interactive standalone HTML report renderer."""

from __future__ import annotations

from collections import Counter
from importlib.resources import files
from typing import IO

from jinja2 import Environment

from pyrsistencesniper.core.models import ScanReport, Severity
from pyrsistencesniper.output.rows import (
    COLUMNS,
    ERROR_LEVEL,
    finding_row,
    integrity_rows,
)

_HTML_TEMPLATE = (
    files("pyrsistencesniper.output").joinpath("report.html.j2").read_text("utf-8")
)

_LEVELS = (*(level.value for level in reversed(Severity)), ERROR_LEVEL)

# Each scanned system states how its findings are dated and from which
# artifacts, so the report explains the columns of the image it is about.
_LAST_CHANGE_HELP = (
    "Approximate, in UTC. {basis} An empty cell does not mean nothing changed; "
    "the Change Evidence column says which kind of empty it is."
)
_CHANGE_EVIDENCE_HELP = (
    "Why the Last Change cell holds what it holds. RESOLVED: dated. "
    "NOT_APPLICABLE: nothing can date this kind of finding, so no artifact "
    "would help. NO_ARTIFACT: evidence was declared but the {artifacts} it "
    "needs was not collected, could not be read or was cleared, so collecting "
    "it would help. NO_MATCH: the artifact was read and had nothing to say "
    "about this entry. REJECTED: times were found and every one was "
    "implausible. NOT_RUN: the timeline stage did not run."
)


def write(report: ScanReport, out: IO[str]) -> None:
    """Write a report as one self-contained interactive HTML page."""
    environment = Environment(autoescape=True)
    environment.policies["json.dumps_kwargs"] = {"default": str}
    findings = [finding_row(finding) for finding in report.findings]
    for finding, row in zip(report.findings, findings, strict=True):
        row["_change_candidates"] = list(finding.change_candidates)
    rows = [*integrity_rows(report), *findings]
    counts = Counter(row["severity"] for row in rows)
    out.write(
        environment.from_string(_HTML_TEMPLATE).render(
            rows=rows,
            fieldnames=list(COLUMNS),
            labels=COLUMNS,
            total=len(findings),
            severity_counts={level: counts[level] for level in _LEVELS},
            column_help={
                "last_change": _LAST_CHANGE_HELP.format(basis=report.change_basis),
                "change_evidence": _CHANGE_EVIDENCE_HELP.format(
                    artifacts=report.change_artifacts or "artifact"
                ),
            },
        )
    )
