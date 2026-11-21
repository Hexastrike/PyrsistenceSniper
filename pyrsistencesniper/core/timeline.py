"""Timeline evidence primitives and the choice of a finding's last change."""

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

_MIN_CREDIBLE = datetime(1990, 1, 1, tzinfo=UTC)
_MAX_FUTURE_SKEW = timedelta(hours=48)

_TIE_WINDOW = timedelta(seconds=2)


# Declared most exact first. Both tiers hold timestamps recorded on the host
# and carried inside a collected artifact. The times of the collected copies
# are left out because a copy takes the time it was made. EXACT evidence dates
# the mechanism itself. WEAK is the same kind of evidence diluted beyond it,
# such as a store that many unrelated entries share.
class Precision(enum.Enum):
    """How exactly a candidate maps to the finding's own change moment."""

    EXACT = "EXACT"
    WEAK = "WEAK"


@dataclass(frozen=True, slots=True)
class TimeCandidate:
    """One piece of timestamp evidence considered for a finding."""

    when: datetime
    source: str
    detail: str = ""
    precision: Precision = Precision.WEAK


class EvidenceSources(Protocol):
    """One platform's time sources, as the timeline stage consults them."""

    @property
    def tie_preference(self) -> tuple[str, ...]:
        """Name the sources in the order that settles near-simultaneous candidates."""
        ...

    def fallback(self, finding: Finding) -> tuple[TimeEvidence, ...]:
        """Return baseline evidence for a finding whose plugin declared none."""
        ...

    def available(self, descriptor: TimeEvidence) -> bool:
        """Report whether the artifact this descriptor reads was usable at all."""
        ...

    def candidates(self, descriptor: TimeEvidence) -> list[TimeCandidate]:
        """Turn one evidence descriptor into the candidates its artifact yields."""
        ...


def format_ts(when: datetime) -> str:
    """Render an aware datetime as a UTC timestamp string."""
    return when.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S")


def is_implausible(when: datetime, now: datetime) -> bool:
    """Report whether a timestamp cannot describe a real artifact change."""
    return when < _MIN_CREDIBLE or when > now + _MAX_FUTURE_SKEW


def _tie_rank(candidate: TimeCandidate, tie_preference: tuple[str, ...]) -> int:
    """Rank a candidate's artifact against the tie-break preference order."""
    for rank, name in enumerate(tie_preference):
        if name in candidate.source:
            return rank
    return len(tie_preference)


def _select(
    candidates: list[TimeCandidate], now: datetime, tie_preference: tuple[str, ...]
) -> TimeCandidate | None:
    """Pick the newest plausible candidate of the most exact precision present."""
    eligible = [
        candidate for candidate in candidates if not is_implausible(candidate.when, now)
    ]
    for precision in Precision:
        tier = [candidate for candidate in eligible if candidate.precision is precision]
        if not tier:
            continue
        newest = max(candidate.when for candidate in tier)
        return min(
            (candidate for candidate in tier if newest - candidate.when <= _TIE_WINDOW),
            key=lambda candidate: (
                _tie_rank(candidate, tie_preference),
                -candidate.when.timestamp(),
                candidate.source,
                candidate.detail,
            ),
        )
    return None


def _winner_source(winner: TimeCandidate) -> str:
    """Name the winning candidate's artifact, marking a weak one as such."""
    if winner.precision is Precision.WEAK:
        return f"{winner.source} (weak)"
    return winner.source


def _candidate_line(candidate: TimeCandidate, now: datetime) -> str:
    """Render one candidate as an audit line for the report detail pane."""
    markers = " (weak)" if candidate.precision is Precision.WEAK else ""
    if is_implausible(candidate.when, now):
        markers += " (implausible)"
    line = f"{format_ts(candidate.when)} - {candidate.source}{markers}"
    return f"{line} - {candidate.detail}" if candidate.detail else line


def _gather(
    finding: Finding, descriptors: tuple[TimeEvidence, ...], sources: EvidenceSources
) -> tuple[list[TimeCandidate], bool]:
    """Collect every candidate, and whether each source could be read at all."""
    # A source that raises is lost coverage, so it is recorded and the caller
    # learns that a source could not be read.
    candidates: list[TimeCandidate] = []
    readable = True
    for descriptor in descriptors:
        try:
            candidates.extend(sources.candidates(descriptor))
        except Exception as error:
            logger.debug("Time evidence failed for %s", finding.check_id, exc_info=True)
            ledger.record_artifact_failure(finding.check_id, "time evidence", error)
            readable = False
    return candidates, readable


def timestamp(finding: Finding, sources: EvidenceSources) -> Finding:
    """Return the finding with its change columns filled from its time evidence."""
    now = datetime.now(tz=UTC)
    descriptors = finding.time_evidence or sources.fallback(finding)
    if not descriptors:
        return dataclasses.replace(
            finding, change_evidence=ChangeEvidence.NOT_APPLICABLE
        )

    candidates, readable = _gather(finding, descriptors, sources)
    if not candidates:
        matched_nothing = readable and any(
            sources.available(descriptor) for descriptor in descriptors
        )
        return dataclasses.replace(
            finding,
            change_evidence=(
                ChangeEvidence.NO_MATCH
                if matched_nothing
                else ChangeEvidence.NO_ARTIFACT
            ),
        )

    candidates.sort(
        key=lambda candidate: (
            -candidate.when.timestamp(),
            candidate.source,
            candidate.detail,
        ),
    )
    winner = _select(candidates, now, sources.tie_preference)
    return dataclasses.replace(
        finding,
        last_change=format_ts(winner.when) if winner else "",
        change_source=_winner_source(winner) if winner else "",
        change_evidence=ChangeEvidence.RESOLVED if winner else ChangeEvidence.REJECTED,
        change_candidates=tuple(
            _candidate_line(candidate, now) for candidate in candidates
        ),
    )
