"""The timeline stage: dating a finding's last change from its time candidates."""

from __future__ import annotations

import dataclasses
import enum
import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Protocol

from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import ChangeEvidence, Finding, TimeEvidence

logger = logging.getLogger(__name__)

_EARLIEST_PLAUSIBLE_CHANGE = datetime(1990, 1, 1, tzinfo=UTC)
_MAX_CLOCK_SKEW = timedelta(hours=48)
_TIE_WINDOW = timedelta(seconds=2)


class Precision(enum.Enum):
    """How closely a candidate dates the mechanism itself, declared most exact first."""

    EXACT = "EXACT"
    WEAK = "WEAK"


@dataclass(frozen=True, slots=True)
class TimeCandidate:
    """One piece of timestamp evidence considered for a finding."""

    when: datetime
    source: str
    detail: str
    precision: Precision


class EvidenceSources(Protocol):
    """One platform's time sources, as the timeline stage consults them."""

    @property
    def tie_preference(self) -> tuple[str, ...]:
        """Name the sources in the order that settles near-simultaneous candidates."""

    def fallback(self, finding: Finding) -> tuple[TimeEvidence, ...]:
        """Return baseline evidence for a finding whose plugin declared none."""

    def available(self, descriptor: TimeEvidence) -> bool:
        """Report whether the artifact a descriptor reads was found and usable."""

    def candidates(self, descriptor: TimeEvidence) -> list[TimeCandidate]:
        """Turn one evidence descriptor into the candidates its artifact yields."""


def format_ts(when: datetime) -> str:
    """Render an aware datetime as a UTC timestamp string."""
    return when.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S")


def is_implausible(when: datetime, now: datetime) -> bool:
    """Report whether a time is too early or too far ahead to be a real change."""
    return when < _EARLIEST_PLAUSIBLE_CHANGE or when > now + _MAX_CLOCK_SKEW


def _newest_first(candidate: TimeCandidate) -> tuple[float, str, str]:
    """Return the key that orders candidates newest first, then by source and detail."""
    return (-candidate.when.timestamp(), candidate.source, candidate.detail)


def _tie_rank(source: str, tie_preference: tuple[str, ...]) -> int:
    """Return a source's place in the tie-break order, unlisted sources last."""
    if source in tie_preference:
        return tie_preference.index(source)
    return len(tie_preference)


def _pick_winner(
    candidates: list[TimeCandidate], now: datetime, tie_preference: tuple[str, ...]
) -> TimeCandidate | None:
    """Pick the most exact plausible candidate, newest unless a preferred one ties."""
    plausible = [
        candidate for candidate in candidates if not is_implausible(candidate.when, now)
    ]
    for precision in Precision:
        tier = [
            candidate for candidate in plausible if candidate.precision is precision
        ]
        if not tier:
            continue
        newest = max(candidate.when for candidate in tier)
        tied = [
            candidate for candidate in tier if newest - candidate.when <= _TIE_WINDOW
        ]
        return min(
            tied,
            key=lambda candidate: (
                _tie_rank(candidate.source, tie_preference),
                _newest_first(candidate),
            ),
        )
    return None


def _source_label(candidate: TimeCandidate) -> str:
    """Name a candidate's artifact, marked when its evidence is weak."""
    if candidate.precision is Precision.WEAK:
        return f"{candidate.source} (weak)"
    return candidate.source


def _candidate_line(candidate: TimeCandidate, now: datetime) -> str:
    """Render one candidate as an audit line for the report detail pane."""
    label = _source_label(candidate)
    if is_implausible(candidate.when, now):
        label += " (implausible)"
    fields = [format_ts(candidate.when), label]
    if candidate.detail:
        fields.append(candidate.detail)
    return " - ".join(fields)


def _read_candidates(
    check_id: str, descriptors: tuple[TimeEvidence, ...], sources: EvidenceSources
) -> tuple[list[TimeCandidate], bool]:
    """Return all candidates and whether every read succeeded, recording failures."""
    candidates: list[TimeCandidate] = []
    all_read = True
    for descriptor in descriptors:
        try:
            candidates.extend(sources.candidates(descriptor))
        except Exception as error:
            logger.debug("Time evidence failed for %s", check_id, exc_info=True)
            ledger.record_artifact_failure(check_id, "time evidence", error)
            all_read = False
    return candidates, all_read


def timestamp(finding: Finding, sources: EvidenceSources) -> Finding:
    """Return the finding with its change columns filled from its time evidence."""
    descriptors = finding.time_evidence or sources.fallback(finding)
    if not descriptors:
        return dataclasses.replace(
            finding, change_evidence=ChangeEvidence.NOT_APPLICABLE
        )

    candidates, all_read = _read_candidates(finding.check_id, descriptors, sources)
    if not candidates:
        searched = all_read and any(
            sources.available(descriptor) for descriptor in descriptors
        )
        reason = ChangeEvidence.NO_MATCH if searched else ChangeEvidence.NO_ARTIFACT
        return dataclasses.replace(finding, change_evidence=reason)

    now = datetime.now(tz=UTC)
    candidates.sort(key=_newest_first)
    candidate_lines = tuple(_candidate_line(candidate, now) for candidate in candidates)
    winner = _pick_winner(candidates, now, sources.tie_preference)
    if winner is None:
        return dataclasses.replace(
            finding,
            last_change="",
            change_source="",
            change_evidence=ChangeEvidence.REJECTED,
            change_candidates=candidate_lines,
        )
    return dataclasses.replace(
        finding,
        last_change=format_ts(winner.when),
        change_source=_source_label(winner),
        change_evidence=ChangeEvidence.RESOLVED,
        change_candidates=candidate_lines,
    )
