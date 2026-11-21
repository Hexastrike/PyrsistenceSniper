"""Tests for the timeline stage: candidate ranking and what the change columns say."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime, timedelta, timezone

import pytest
from pyrsistencesniper.core import ledger, timeline
from pyrsistencesniper.core.models import (
    ChangeEvidence,
    CheckFailure,
    FileWriteTime,
    Finding,
    TimeEvidence,
)
from pyrsistencesniper.core.timeline import (
    Precision,
    TimeCandidate,
    format_ts,
    is_implausible,
    timestamp,
)

_NOW = datetime(2026, 8, 10, tzinfo=UTC)
_ANCIENT = datetime(1601, 1, 1, tzinfo=UTC)
_FALLBACK = FileWriteTime(path="etc/cron.d/job")
_FINDING = Finding(path="etc/cron.d/job", check_id="stub_check")


def _at(day: int, second: int = 0) -> datetime:
    """A July 2026 timestamp, recent enough to pass the plausibility check."""
    return datetime(2026, 7, day, 0, 0, second, tzinfo=UTC)


def _exact(when: datetime, source: str, detail: str = "") -> TimeCandidate:
    """Build a candidate that dates the mechanism itself."""
    return TimeCandidate(when, source, detail, Precision.EXACT)


def _weak(when: datetime, source: str, detail: str = "") -> TimeCandidate:
    """Build a candidate from evidence diluted beyond the mechanism."""
    return TimeCandidate(when, source, detail, Precision.WEAK)


class _StubSources:
    """Time sources that answer with fixed candidates, so no index is built."""

    tie_preference = ("$MFT", "event log")

    def __init__(
        self,
        candidates: Iterable[TimeCandidate] = (),
        *,
        available: bool = True,
        fallback: tuple[TimeEvidence, ...] = (_FALLBACK,),
        broken: Iterable[TimeEvidence] = (),
    ) -> None:
        self._candidates = list(candidates)
        self._available = available
        self._fallback = fallback
        self._broken = set(broken)
        self.asked: list[TimeEvidence] = []

    def fallback(self, finding: Finding) -> tuple[TimeEvidence, ...]:
        """Offer the fixed baseline evidence, whatever the finding."""
        return self._fallback

    def available(self, descriptor: TimeEvidence) -> bool:
        """Report the fixed availability that separates NO_MATCH from NO_ARTIFACT."""
        return self._available

    def candidates(self, descriptor: TimeEvidence) -> list[TimeCandidate]:
        """Return the fixed candidates, or fail as a corrupt artifact would."""
        self.asked.append(descriptor)
        if descriptor in self._broken:
            raise RuntimeError("boom")
        return list(self._candidates)


@pytest.fixture(autouse=True)
def _frozen_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    """Freeze the stage's clock at _NOW, so the plausibility window never moves."""

    class _Clock(datetime):
        """A datetime whose present moment is fixed."""

        @classmethod
        def now(cls, tz: object = None) -> datetime:
            """Return the frozen moment."""
            return _NOW

    monkeypatch.setattr(timeline, "datetime", _Clock)


@pytest.mark.parametrize(
    ("when", "expected"),
    [
        (datetime(2026, 2, 18, 15, 50, 59, tzinfo=UTC), "2026-02-18 15:50:59"),
        (
            datetime(2026, 2, 18, 17, 50, 59, tzinfo=timezone(timedelta(hours=2))),
            "2026-02-18 15:50:59",
        ),
    ],
    ids=["utc", "local zone"],
)
def test_format_ts_renders_one_sortable_utc_form(when: datetime, expected: str) -> None:
    """Any zone is normalised to UTC, so reports compare across machines."""
    assert format_ts(when) == expected


@pytest.mark.parametrize(
    ("when", "expected"),
    [
        pytest.param(_ANCIENT, True, id="the FILETIME epoch is an unset field"),
        pytest.param(
            datetime(1989, 12, 31, 23, 59, 59, tzinfo=UTC), True, id="before 1990"
        ),
        pytest.param(datetime(1990, 1, 1, tzinfo=UTC), False, id="1990 itself"),
        pytest.param(datetime(2025, 6, 1, tzinfo=UTC), False, id="ordinary date"),
        pytest.param(_NOW + timedelta(hours=48), False, id="at the skew allowance"),
        pytest.param(
            _NOW + timedelta(hours=48, seconds=1), True, id="past the skew allowance"
        ),
    ],
)
def test_is_implausible_bounds_what_can_be_a_real_change(
    when: datetime, expected: bool
) -> None:
    """A time before 1990 or beyond clock skew cannot describe a real change."""
    assert is_implausible(when, _NOW) is expected


def test_time_candidate_is_frozen() -> None:
    """Collected evidence is immutable, so no source can rewrite another's."""
    candidate = _exact(_at(20), "$MFT")

    with pytest.raises(AttributeError):
        candidate.source = "other"  # type: ignore[misc]


@pytest.mark.parametrize(
    ("candidates", "last_change", "change_source"),
    [
        pytest.param(
            [_exact(_at(20), "event log"), _weak(_at(25), "$MFT")],
            "2026-07-20 00:00:00",
            "event log",
            id="exact evidence beats newer weak evidence",
        ),
        pytest.param(
            [_exact(_at(20), "event log"), _exact(_at(22), "event log")],
            "2026-07-22 00:00:00",
            "event log",
            id="the newest wins within one precision",
        ),
        pytest.param(
            [_weak(_at(20), "$MFT")],
            "2026-07-20 00:00:00",
            "$MFT (weak)",
            id="a weak winner is labelled as weak",
        ),
        pytest.param(
            [_exact(_at(20, second=2), "event log"), _exact(_at(20), "$MFT")],
            "2026-07-20 00:00:00",
            "$MFT",
            id="two seconds apart is one write, settled by preference",
        ),
        pytest.param(
            [_exact(_at(20, second=3), "event log"), _exact(_at(20), "$MFT")],
            "2026-07-20 00:00:03",
            "event log",
            id="three seconds apart the newer wins whatever its source",
        ),
        pytest.param(
            [_exact(_at(20, second=1), "bodyfile"), _exact(_at(20), "event log")],
            "2026-07-20 00:00:00",
            "event log",
            id="a source outside the preference order loses a tie",
        ),
        pytest.param(
            [_exact(_ANCIENT, "$MFT"), _exact(_at(20), "event log")],
            "2026-07-20 00:00:00",
            "event log",
            id="an implausible time never wins",
        ),
        pytest.param(
            [_exact(_ANCIENT, "$MFT"), _weak(_at(20), "event log")],
            "2026-07-20 00:00:00",
            "event log (weak)",
            id="an implausible exact time yields to a plausible weak one",
        ),
    ],
)
def test_winner_is_the_newest_plausible_candidate_of_the_best_precision(
    candidates: list[TimeCandidate], last_change: str, change_source: str
) -> None:
    """Precision outranks recency, and a near tie is settled by source preference."""
    result = timestamp(_FINDING, _StubSources(candidates))

    assert (result.last_change, result.change_source, result.change_evidence) == (
        last_change,
        change_source,
        ChangeEvidence.RESOLVED,
    )


def test_every_candidate_is_listed_newest_first_with_its_markers() -> None:
    """The detail pane shows what was considered, refused candidates included."""
    result = timestamp(
        _FINDING,
        _StubSources(
            [
                _exact(_ANCIENT, "$MFT", "record 5"),
                _weak(_at(20), "event log"),
                _exact(_at(22), "event log", "event 13"),
            ]
        ),
    )

    assert result.change_candidates == (
        "2026-07-22 00:00:00 - event log - event 13",
        "2026-07-20 00:00:00 - event log (weak)",
        "1601-01-01 00:00:00 - $MFT (implausible) - record 5",
    )


def test_only_implausible_candidates_record_rejected() -> None:
    """Times were found and every one was refused, which the column says."""
    result = timestamp(_FINDING, _StubSources([_weak(_ANCIENT, "$MFT")]))

    assert (result.last_change, result.change_source, result.change_evidence) == (
        "",
        "",
        ChangeEvidence.REJECTED,
    )
    assert result.change_candidates == (
        "1601-01-01 00:00:00 - $MFT (weak) (implausible)",
    )


@pytest.mark.parametrize(
    ("available", "expected"),
    [(True, ChangeEvidence.NO_MATCH), (False, ChangeEvidence.NO_ARTIFACT)],
    ids=["artifact read", "artifact not collected"],
)
def test_no_candidates_leave_the_columns_empty_and_say_why(
    available: bool, expected: ChangeEvidence
) -> None:
    """An undated finding shows blank, told apart by whether the artifact was read."""
    result = timestamp(_FINDING, _StubSources(available=available))

    assert (result.last_change, result.change_source, result.change_candidates) == (
        "",
        "",
        (),
    )
    assert result.change_evidence is expected


def test_finding_nothing_can_date_is_not_applicable() -> None:
    """A finding with no evidence to consult asks no artifact and blames none."""
    sources = _StubSources([_exact(_at(20), "$MFT")], fallback=())

    result = timestamp(_FINDING, sources)

    assert result.change_evidence is ChangeEvidence.NOT_APPLICABLE
    assert result.last_change == ""
    assert sources.asked == []


@pytest.mark.parametrize(
    ("declared", "asked"),
    [
        ((), [_FALLBACK]),
        ((FileWriteTime(path="declared"),), [FileWriteTime("declared")]),
    ],
    ids=["none declared", "declared by the check"],
)
def test_declared_evidence_replaces_the_platform_fallback(
    declared: tuple[TimeEvidence, ...], asked: list[TimeEvidence]
) -> None:
    """A check that knows what dates its finding is not second-guessed."""
    sources = _StubSources()
    finding = Finding(path="etc/cron.d/job", time_evidence=declared)

    timestamp(finding, sources)

    assert sources.asked == asked


def test_source_that_raises_is_lost_coverage_not_a_miss() -> None:
    """A failed read is recorded and the finding is marked as having no artifact."""
    sources = _StubSources(available=True, broken=[_FALLBACK])

    result = timestamp(_FINDING, sources)

    assert result.change_evidence is ChangeEvidence.NO_ARTIFACT
    assert result.last_change == ""
    assert ledger.failures() == (
        CheckFailure(
            check_id="stub_check", artifact="time evidence", error="RuntimeError: boom"
        ),
    )


def test_source_that_raises_does_not_cost_the_evidence_that_was_read() -> None:
    """One failing descriptor is recorded while another still dates the finding."""
    broken, readable = FileWriteTime(path="broken"), FileWriteTime(path="readable")
    finding = Finding(
        path="etc/cron.d/job", check_id="stub_check", time_evidence=(broken, readable)
    )
    sources = _StubSources([_exact(_at(20), "$MFT")], broken=[broken])

    result = timestamp(finding, sources)

    assert (result.last_change, result.change_evidence) == (
        "2026-07-20 00:00:00",
        ChangeEvidence.RESOLVED,
    )
    assert [failure.label for failure in ledger.failures()] == [
        "stub_check artifact time evidence"
    ]
