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

_FORMULA_TRIGGERS = ("=", "+", "-", "@")
_XML_ILLEGAL_CHARACTERS = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]"
)


def sanitize_cell(cell: object) -> str:
    """Return a cell's text, XML-illegal characters replaced and a formula quoted."""
    text = _XML_ILLEGAL_CHARACTERS.sub("\ufffd", str(cell))
    if text.lstrip().startswith(_FORMULA_TRIGGERS):
        return f"'{text}"
    return text


def _cell(field_value: object) -> object:
    """Return a field as a row holds it: enum by value, tuple joined, None empty."""
    if isinstance(field_value, enum.Enum):
        return field_value.value
    if isinstance(field_value, tuple):
        return " | ".join(field_value)
    if field_value is None:
        return ""
    return field_value


def finding_row(finding: Finding) -> dict[str, Any]:
    """Flatten a finding into one row keyed by column field."""
    return {name: _cell(getattr(finding, name)) for name in COLUMNS}


def _gap_row(hostname: str, **cells: str) -> dict[str, Any]:
    """Build an ERROR row with every findings column present, only known cells set."""
    return {
        **dict.fromkeys(COLUMNS, ""),
        **cells,
        "severity": ERROR_LEVEL,
        "hostname": hostname,
        "change_evidence": ChangeEvidence.NOT_APPLICABLE.value,
    }


def gap_rows(report: ScanReport) -> list[dict[str, Any]]:
    """Shape what the scan lost, then what it must caveat, into report rows."""
    hostname = report.hostname
    lost_sources = [
        _gap_row(
            hostname,
            path=record.label,
            value=record.outcome,
            description=record.loss,
        )
        for record in report.lost_sources
    ]
    failures = [
        _gap_row(
            hostname,
            path=failure.artifact,
            value=failure.error,
            check_id=failure.check_id,
            description=(
                "Could not be read in full, so findings from it may be missing."
                if failure.artifact
                else "Check failed and produced nothing, so its findings are missing."
            ),
        )
        for failure in report.failures
    ]
    caveats = [
        _gap_row(
            hostname,
            path=record.label,
            value=record.caveat,
            description=record.caveat_detail,
        )
        for record in report.inventory
        if record.caveat
        and record.status in {SourceStatus.OPENED, SourceStatus.REPAIRED}
    ]
    return [*lost_sources, *failures, *caveats]


def report_rows(report: ScanReport) -> list[dict[str, Any]]:
    """Return one table of a report: the scan's gaps first, then its findings."""
    return [
        *gap_rows(report),
        *(finding_row(finding) for finding in report.findings),
    ]
