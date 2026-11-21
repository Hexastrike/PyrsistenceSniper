"""Console renderer that groups findings by technique for terminal review."""

from __future__ import annotations

from typing import IO

from pyrsistencesniper.core.models import ChangeEvidence, Finding, ScanReport
from pyrsistencesniper.output.rows import COLUMNS, finding_row, flags

_RULE = "!" * 60
_GROUP_RULE = "=" * 60

# Shown for every finding, in this order; the optional ones only when set.
_FIELDS = (
    "hostname",
    "path",
    "value",
    "description",
    "access_gained",
    "severity",
    "check_id",
    "sha256",
    "signer",
)
_OPTIONAL_FIELDS = frozenset({"hostname", "sha256", "signer"})
_UNDATED = frozenset({"", ChangeEvidence.NOT_RUN.value})


def write(report: ScanReport, out: IO[str]) -> None:
    """Write a report as grouped, human-readable text."""
    _write_lost_sources(report, out)
    _write_failures(report, out)
    if not report.findings:
        out.write("No findings.\n")
        return

    grouped: dict[str, list[Finding]] = {}
    for finding in report.findings:
        grouped.setdefault(f"[{finding.mitre_id}] {finding.technique}", []).append(
            finding
        )
    for technique, findings in sorted(grouped.items()):
        out.write(f"\n{_GROUP_RULE}\n{technique} ({len(findings)} finding(s))\n")
        out.write(f"{_GROUP_RULE}\n")
        for finding in findings:
            _write_finding(finding, out)
    out.write(f"Total: {len(report.findings)} finding(s)\n")


def _write_finding(finding: Finding, out: IO[str]) -> None:
    """Write one finding as labelled lines followed by a blank line."""
    row = finding_row(finding)
    for name in _FIELDS:
        if row[name] or name not in _OPTIONAL_FIELDS:
            out.write(f"{COLUMNS[name]}: {row[name]}\n")
    if row["last_change"]:
        out.write(
            f"{COLUMNS['last_change']}: {row['last_change']} ({row['change_source']})\n"
        )
    elif row["change_evidence"] not in _UNDATED:
        out.write(f"{COLUMNS['change_evidence']}: {row['change_evidence']}\n")
    flag_names = flags(finding)
    if flag_names:
        out.write(f"Flags: {flag_names}\n")
    if row["references"]:
        out.write(f"{COLUMNS['references']}: {row['references']}\n")
    out.write("\n")


def _write_incomplete_banner(out: IO[str], headline: str) -> None:
    """Write the ruled SCAN INCOMPLETE banner that precedes the findings."""
    out.write(f"\n{_RULE}\n{headline}\n{_RULE}\n")


def _write_lost_sources(report: ScanReport, out: IO[str]) -> None:
    """Warn before the findings about sources that were never read."""
    lost = report.lost_sources
    if not lost:
        return
    _write_incomplete_banner(
        out, f"SCAN INCOMPLETE: {len(lost)} source(s) were not read"
    )
    for record in lost:
        out.write(f"{record.label}: {record.status.value}\n")
        if record.error:
            out.write(f"  {record.error}\n")
    out.write(
        "Checks reading these sources produced nothing, "
        "so their findings are missing.\n"
    )


def _write_failures(report: ScanReport, out: IO[str]) -> None:
    """Name every check and artifact that produced nothing because it failed."""
    if not report.failures:
        return
    _write_incomplete_banner(
        out,
        f"SCAN INCOMPLETE: {len(report.failures)} check(s) or artifact(s) "
        "produced nothing",
    )
    for failure in report.failures:
        out.write(f"{failure.label}: {failure.error}\n")
    out.write(
        "These produced nothing because they failed, so their findings are missing.\n"
    )
