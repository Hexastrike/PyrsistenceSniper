"""Row shaping shared by every report format: columns, findings and scan gaps."""

from __future__ import annotations

import enum
import re
from typing import Any

from pyrsistencesniper.core.models import (
    ChangeEvidence,
    Finding,
    ScanReport,
    SourceStatus,
)

# The finding fields a report shows, in column order, with their headings.
COLUMNS: dict[str, str] = {
    "path": "Path",
    "value": "Value",
    "technique": "Technique",
    "mitre_id": "MITRE ID",
    "description": "Description",
    "access_gained": "Access Gained",
    "severity": "Severity",
    "last_change": "Last Change",
    "change_source": "Change Source",
    "change_evidence": "Change Evidence",
    "is_lolbin": "LOLBin",
    "launcher": "Launcher",
    "exists": "Exists",
    "sha256": "SHA256",
    "is_builtin": "Builtin",
    "is_in_os_directory": "OS Directory",
    "signer": "Signer",
    "hostname": "Hostname",
    "check_id": "Check ID",
    "references": "References",
    "triage_notes": "Triage Notes",
}

ERROR_LEVEL = "ERROR"

_READ_STATUSES = frozenset({SourceStatus.OPENED, SourceStatus.REPAIRED})

_CHECK_FAILED = "Check failed and produced nothing, so its findings are missing."
_ARTIFACT_LOST = "Could not be read in full, so findings from it may be missing."

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r", "\n")
_ILLEGAL_SPREADSHEET_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff]")


# Findings carry attacker-controlled registry data: an unquoted leading formula
# trigger makes the report executable, and a control character the spreadsheet
# formats reject corrupts the whole workbook after a successful scan. Lone
# surrogates are replaced for the same reason and are worse: openpyxl accepts
# them, so the scan reports success and leaves a workbook nothing can open.
def sanitize_cell(value: object) -> str:
    """Quote formula triggers and replace rejected control characters."""
    text = _ILLEGAL_SPREADSHEET_CHARS.sub("�", str(value))
    stripped = text.lstrip()
    if stripped and stripped[0] in _FORMULA_PREFIXES:
        return f"'{text}"
    return text


# Unresolved fields stay empty, so a report tells "not checked" apart from
# "checked and absent".
def finding_row(finding: Finding) -> dict[str, Any]:
    """Flatten a finding into one row keyed by column field."""
    row: dict[str, Any] = {}
    for name in COLUMNS:
        raw = getattr(finding, name)
        if isinstance(raw, enum.Enum):
            row[name] = raw.value
        elif isinstance(raw, tuple):
            row[name] = " | ".join(raw)
        elif raw is None:
            row[name] = ""
        else:
            row[name] = raw
    return row


def _integrity_row(level: str, hostname: str, **cells: str) -> dict[str, Any]:
    """Build one row with every findings column present and only known cells set."""
    row: dict[str, Any] = dict.fromkeys(COLUMNS, "")
    row.update(
        cells,
        severity=level,
        hostname=hostname,
        change_evidence=ChangeEvidence.NOT_APPLICABLE.value,
    )
    return row


# Scan gaps are shaped into rows here. As findings they would pass allow rules
# and --min-severity, either of which could hide a gap, and they would have to
# state an access level, which a gap does not have.
def integrity_rows(report: ScanReport) -> list[dict[str, Any]]:
    """Shape what the scan lost, then what it must caveat, into report rows."""
    hostname = report.hostname
    rows = [
        _integrity_row(
            ERROR_LEVEL,
            hostname,
            path=record.label,
            value=record.outcome,
            description=record.loss,
        )
        for record in report.lost_sources
    ]
    rows.extend(
        _integrity_row(
            ERROR_LEVEL,
            hostname,
            path=failure.artifact,
            value=failure.error,
            check_id=failure.check_id,
            description=_ARTIFACT_LOST if failure.artifact else _CHECK_FAILED,
        )
        for failure in report.failures
    )
    rows.extend(
        _integrity_row(
            ERROR_LEVEL,
            hostname,
            path=record.label,
            value=record.caveat,
            description=record.caveat_detail,
        )
        for record in report.inventory
        if record.caveat and record.status in _READ_STATUSES
    )
    return rows


def report_rows(report: ScanReport) -> list[dict[str, Any]]:
    """Return one table of a report: the scan's gaps first, then its findings."""
    return [
        *integrity_rows(report),
        *(finding_row(finding) for finding in report.findings),
    ]


# NOT_FOUND is claimed only when resolution ran and came back empty handed,
# never when the target was left unresolved.
def flags(finding: Finding) -> str:
    """Return the finding's boolean flags as a comma-separated string."""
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
