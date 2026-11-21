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
    """Outcome of an attempt to read one evidence source."""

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
    # Whether checks depend on this source, so that its absence costs coverage
    essential: bool = False
    error: str = ""
    # What a reader must know when this source was expected and not read
    loss: str = ""
    # A condition that weakens findings from a source that was read, and why
    caveat: str = ""
    caveat_detail: str = ""

    @property
    def loses_coverage(self) -> bool:
        """Report whether this source's state removed checks from the scan."""
        # Many sources are absent from most collections by design, so a missing
        # one costs nothing unless the platform marked it essential.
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
    """One check, evidence source or artifact that failed and contributed nothing."""

    check_id: str = ""
    error: str = ""
    # The source or file that was lost, empty when the whole check produced nothing
    artifact: str = ""

    @property
    def label(self) -> str:
        """Name what was lost on one line, the check, the artifact, or both."""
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
    """Time evidence: the recorded metadata of a file inside the image."""

    path: str = ""
    weak: bool = False


# One record serves every operating system. A column only one system can fill
# (signer and is_builtin on Windows) stays empty or None elsewhere,
# which a report shows as blank and a rule treats as a condition not met.
@dataclass(frozen=True, slots=True)
class Finding:
    """Immutable record representing one detected persistence mechanism."""

    path: str = ""
    value: str = ""
    technique: str = ""
    mitre_id: str = ""
    description: str = ""
    access_gained: AccessLevel = AccessLevel.USER
    is_lolbin: bool | None = None
    # The launcher the value proxies through, empty when it runs its image directly
    launcher: str = ""
    exists: bool | None = None
    sha256: str = ""
    is_builtin: bool | None = None
    is_in_os_directory: bool | None = None
    signer: str = ""
    hostname: str = ""
    check_id: str = ""
    references: tuple[str, ...] = ()
    # Why the resolved target deserves a second look, empty when nothing does
    triage_notes: str = ""
    severity: Severity = Severity.MEDIUM
    last_change: str = ""
    change_source: str = ""
    change_evidence: ChangeEvidence = ChangeEvidence.NOT_RUN
    # The command line the entry runs when the value is not it: None reads the
    # value as the command line, an empty string says nothing is executed
    command: str | None = None
    # The file resolution inspects when no command line names it
    resolve_target: str = ""
    # Evidence descriptors the timeline stage resolves
    time_evidence: tuple[TimeEvidence, ...] = ()
    # Every candidate the timeline stage considered, for a report's detail pane
    change_candidates: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ScanReport:
    """Everything one scan hands a renderer: findings and what the scan lost."""

    findings: tuple[Finding, ...] = ()
    inventory: tuple[SourceRecord, ...] = ()
    failures: tuple[CheckFailure, ...] = ()
    hostname: str = ""
    # How the scanned system's change columns are dated, and from which artifacts
    change_basis: str = ""
    change_artifacts: str = ""

    @property
    def lost_sources(self) -> tuple[SourceRecord, ...]:
        """Return the sources whose state removed checks from the scan."""
        return tuple(record for record in self.inventory if record.loses_coverage)


class MatchResult(enum.Enum):
    """How well a FilterRule matches a Finding."""

    NONE = "NONE"
    PARTIAL = "PARTIAL"
    FULL = "FULL"


# A PARTIAL allow match lands on LOW, below the default --min-severity of
# medium, so the finding is filtered out of the report. That is deliberate: an
# allow rule whose only failing condition is the signer still suppresses by
# default, while --min-severity low brings the finding back for review.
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
        """Classify how well this rule matches the finding."""
        # Value, path and hash are hard conditions. The signer is a soft one:
        # failing it alone degrades the match to PARTIAL, so an unsigned but
        # otherwise legitimate binary keeps its place on the allowlist.
        hard = [
            pattern.search(text) is not None
            for pattern, text in (
                (self.value_matches, finding.value),
                (self.path_matches, finding.path),
            )
            if pattern is not None
        ]
        if self.hash:
            hard.append(finding.sha256.lower() == self.hash.lower())
        if not all(hard) or not (hard or self.signer):
            return MatchResult.NONE
        if self.signer.lower() in finding.signer.lower():
            return MatchResult.FULL
        return MatchResult.PARTIAL if hard else MatchResult.NONE


@dataclass(frozen=True, slots=True)
class CheckDefinition(Generic[TargetT]):
    """Immutable specification of a persistence check's metadata and targets."""

    id: str
    technique: str
    mitre_id: str
    description: str
    # What the platform's declarative engine reads, empty for a hand-written check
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
