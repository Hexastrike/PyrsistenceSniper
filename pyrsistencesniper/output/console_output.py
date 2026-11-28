"""Console renderer that groups findings by technique for terminal review."""

from __future__ import annotations

from typing import IO, Any

from pyrsistencesniper.core.log import escape_controls
from pyrsistencesniper.core.models import ChangeEvidence, Finding, ScanReport
from pyrsistencesniper.output.rows import COLUMNS, finding_row

_RULE_WIDTH = 60

_FINDING_FIELDS = (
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
_FIELDS_SHOWN_WHEN_SET = frozenset({"hostname", "sha256", "signer"})


def write(report: ScanReport, out: IO[str]) -> None:
    """Write a report as grouped, human-readable text."""
    _write_lost_sources(report, out)
    _write_failures(report, out)
    if not report.findings:
        out.write("No findings.\n")
        return

    by_technique: dict[tuple[str, str], list[Finding]] = {}
    for finding in report.findings:
        key = (finding.mitre_id, finding.technique)
        by_technique.setdefault(key, []).append(finding)
    for (mitre_id, technique), findings in sorted(by_technique.items()):
        heading = f"[{mitre_id}] {technique} ({len(findings)} finding(s))"
        rule = "=" * _RULE_WIDTH
        out.write(f"\n{rule}\n{heading}\n{rule}\n")
        for finding in findings:
            _write_finding(finding, out)
    out.write(f"Total: {len(report.findings)} finding(s)\n")


def _write_finding(finding: Finding, out: IO[str]) -> None:
    """Write one finding as labelled lines followed by a blank line."""
    row = finding_row(finding)
    for name in _FINDING_FIELDS:
        if row[name] or name not in _FIELDS_SHOWN_WHEN_SET:
            _write_line(_field_line(row, name), out)
    if row["last_change"]:
        _write_line(f"{_field_line(row, 'last_change')} ({row['change_source']})", out)
    elif row["change_evidence"] != ChangeEvidence.NOT_RUN.value:
        _write_line(_field_line(row, "change_evidence"), out)
    flag_names = _flags(finding)
    if flag_names:
        _write_line(f"Flags: {flag_names}", out)
    if row["references"]:
        _write_line(_field_line(row, "references"), out)
    out.write("\n")


def _field_line(row: dict[str, Any], name: str) -> str:
    """Return a field's line: its column heading, a colon and its cell."""
    return f"{COLUMNS[name]}: {row[name]}"


def _flags(finding: Finding) -> str:
    """Name the flags that resolution set on a finding, comma separated."""
    names = [
        name
        for name, is_set in (
            ("LOLBin", finding.is_lolbin),
            ("Builtin", finding.is_builtin),
            ("OS_DIR", finding.is_in_os_directory),
            ("NOT_FOUND", finding.exists is False),
        )
        if is_set
    ]
    return ", ".join(names)


def _write_line(text: str, out: IO[str]) -> None:
    """Write text as one line, every control character except tab escaped."""
    out.write(f"{escape_controls(text)}\n")


def _write_incomplete_banner(reason: str, out: IO[str]) -> None:
    """Write the ruled SCAN INCOMPLETE banner and its reason ahead of the findings."""
    rule = "!" * _RULE_WIDTH
    out.write(f"\n{rule}\nSCAN INCOMPLETE: {reason}\n{rule}\n")


def _write_lost_sources(report: ScanReport, out: IO[str]) -> None:
    """Name each source whose loss cost the scan checks, ahead of the findings."""
    lost = report.lost_sources
    if not lost:
        return
    _write_incomplete_banner(f"{len(lost)} source(s) could not be read", out)
    for record in lost:
        _write_line(f"{record.label}: {record.status.value}", out)
        if record.error:
            _write_line(f"  {record.error}", out)
    out.write(
        "Checks reading these sources produced nothing, "
        "so their findings are missing.\n"
    )


def _write_failures(report: ScanReport, out: IO[str]) -> None:
    """Name every check and artifact that failed in whole or in part."""
    if not report.failures:
        return
    _write_incomplete_banner(
        f"{len(report.failures)} check(s) or artifact(s) failed", out
    )
    for failure in report.failures:
        _write_line(f"{failure.label}: {failure.error}", out)
    out.write(
        "These failed in whole or in part, so findings from them may be missing.\n"
    )
