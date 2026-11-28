"""Domain models: findings, check definitions, filter rules, and supporting types."""

from __future__ import annotations

import enum
import re
from dataclasses import dataclass
from typing import Generic, TypeVar

TargetT = TypeVar("TargetT")


class AccessLevel(enum.Enum):
    """Privilege level associated with a persistence finding."""

    USER = "USER"
    SYSTEM = "SYSTEM"
    ROOT = "ROOT"


class SourceStatus(enum.Enum):
    """What became of a source: opened, repaired, failed to open, unread or absent."""

    OPENED = "OPENED"
    REPAIRED = "REPAIRED"
    OPEN_FAILED = "OPEN_FAILED"
    NOT_READ = "NOT_READ"
    NOT_COLLECTED = "NOT_COLLECTED"


@dataclass(frozen=True, slots=True)
class SourceRecord:
    """One evidence source the scan expected, and what became of it."""

    name: str
    status: SourceStatus
    owner: str = ""
    path: str = ""
    essential: bool = False
    error: str = ""
    # What a report tells the reader when this source is lost
    loss: str = ""
    # A condition that weakens findings from a source that was read, and why
    caveat: str = ""
    caveat_detail: str = ""

    @property
    def loses_coverage(self) -> bool:
        """Report whether this source's state cost the scan coverage."""
        if self.status is SourceStatus.OPEN_FAILED:
            return True
        return self.status is SourceStatus.NOT_COLLECTED and self.essential

    @property
    def label(self) -> str:
        """Name the source, with its owner when it belongs to a user."""
        return f"{self.name} [{self.owner}]" if self.owner else self.name

    @property
    def outcome(self) -> str:
        """State what became of the source, with the reason when one was recorded."""
        return f"{self.status.value}: {self.error}" if self.error else self.status.value


@dataclass(frozen=True, slots=True)
class CheckFailure:
    """One check, evidence source or artifact that failed in whole or in part."""

    check_id: str = ""
    error: str = ""
    # The source or artifact that failed, empty when the check itself failed
    artifact: str = ""

    @property
    def label(self) -> str:
        """Name the failure on one line: the check, the artifact, or both."""
        if not self.artifact:
            return self.check_id
        if not self.check_id:
            return self.artifact
        return f"{self.check_id} artifact {self.artifact}"


class ChangeEvidence(enum.Enum):
    """Why a finding's last-change column holds what it holds."""

    NOT_RUN = "NOT_RUN"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    NO_ARTIFACT = "NO_ARTIFACT"
    NO_MATCH = "NO_MATCH"
    REJECTED = "REJECTED"
    RESOLVED = "RESOLVED"


class Severity(enum.Enum):
    """Finding classification, in rising order: INFO, LOW, MEDIUM, HIGH."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"

    @property
    def rank(self) -> int:
        """Return the position of this level, higher meaning more severe."""
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {level: rank for rank, level in enumerate(Severity)}


@dataclass(frozen=True, slots=True)
class TimeEvidence:
    """Base of the evidence descriptors a platform's time sources resolve."""


@dataclass(frozen=True, slots=True)
class FileWriteTime(TimeEvidence):
    """An image file's recorded write time, weak when the file holds other entries."""

    path: str = ""
    weak: bool = False


@dataclass(frozen=True, slots=True)
class Finding:
    """One detected persistence mechanism, a record every operating system shares."""

    path: str = ""
    value: str = ""
    technique: str = ""
    mitre_id: str = ""
    description: str = ""
    access_gained: AccessLevel = AccessLevel.USER
    is_lolbin: bool | None = None
    launcher: str = ""
    exists: bool | None = None
    sha256: str = ""
    is_builtin: bool | None = None
    is_in_os_directory: bool | None = None
    signer: str = ""
    hostname: str = ""
    check_id: str = ""
    references: tuple[str, ...] = ()
    triage_notes: str = ""
    severity: Severity = Severity.MEDIUM
    last_change: str = ""
    change_source: str = ""
    change_evidence: ChangeEvidence = ChangeEvidence.NOT_RUN
    # The command line the entry runs: None for the value itself, empty for nothing
    command: str | None = None
    # The file resolution inspects, empty for the one the command line runs
    resolve_target: str = ""
    time_evidence: tuple[TimeEvidence, ...] = ()
    change_candidates: tuple[str, ...] = ()

    @property
    def command_line(self) -> str:
        """Return the line the entry runs: its command, or its value without one."""
        return self.value if self.command is None else self.command


@dataclass(frozen=True, slots=True)
class Command:
    """What a command line runs, and the launcher it runs through when it uses one."""

    target: str = ""
    launcher: str = ""


@dataclass(frozen=True, slots=True)
class ScanReport:
    """What one scan hands a renderer: its findings, sources and failures."""

    findings: tuple[Finding, ...] = ()
    inventory: tuple[SourceRecord, ...] = ()
    failures: tuple[CheckFailure, ...] = ()
    hostname: str = ""
    # How the scanned system's change columns are dated, and from which artifacts
    change_basis: str = ""
    change_artifacts: str = ""

    @property
    def lost_sources(self) -> tuple[SourceRecord, ...]:
        """Return the sources whose state cost the scan coverage."""
        return tuple(record for record in self.inventory if record.loses_coverage)


class MatchResult(enum.Enum):
    """How well a FilterRule matches a Finding."""

    NONE = "NONE"
    PARTIAL = "PARTIAL"
    FULL = "FULL"


MATCH_TO_SEVERITY: dict[MatchResult, Severity] = {
    MatchResult.NONE: Severity.MEDIUM,
    MatchResult.PARTIAL: Severity.LOW,
    MatchResult.FULL: Severity.INFO,
}


@dataclass(frozen=True, slots=True)
class FilterRule:
    """One allow or block rule: the conditions a finding must meet to match it."""

    reason: str = ""
    value_matches: re.Pattern[str] | None = None
    path_matches: re.Pattern[str] | None = None
    signer: str = ""
    hash: str = ""

    def match_result(self, finding: Finding) -> MatchResult:
        """Grade the match: PARTIAL when hard conditions hold and the signer fails."""
        hard_conditions = [
            pattern.search(text) is not None
            for pattern, text in (
                (self.value_matches, finding.value),
                (self.path_matches, finding.path),
            )
            if pattern is not None
        ]
        if self.hash:
            hard_conditions.append(finding.sha256.lower() == self.hash.lower())
        if not all(hard_conditions) or not (hard_conditions or self.signer):
            return MatchResult.NONE
        if self.signer.lower() in finding.signer.lower():
            return MatchResult.FULL
        return MatchResult.PARTIAL if hard_conditions else MatchResult.NONE


@dataclass(frozen=True, slots=True)
class CheckDefinition(Generic[TargetT]):
    """A persistence check's metadata and the targets it declares."""

    id: str
    technique: str
    mitre_id: str
    description: str
    targets: tuple[TargetT, ...] = ()
    references: tuple[str, ...] = ()

    @property
    def reference_links(self) -> tuple[str, ...]:
        """Return the MITRE page of the technique, then any further reading."""
        technique, _, sub_technique = self.mitre_id.partition(".")
        page = f"https://attack.mitre.org/techniques/{technique}/"
        if sub_technique:
            page += f"{sub_technique}/"
        return (page, *self.references)
