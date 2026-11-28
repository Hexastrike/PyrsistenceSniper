"""Tests for linux/timeline.py: dating findings from the times a bodyfile recorded."""

from __future__ import annotations

from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import (
    ChangeEvidence,
    FileWriteTime,
    Finding,
    TimeEvidence,
)
from pyrsistencesniper.core.timeline import timestamp
from pyrsistencesniper.linux.timeline import LinuxEvidence
from pyrsistencesniper.posix.filesystem import PosixImage

from ..posix.conftest import body_line, make_bodyfile, make_tree

_JOB = "/etc/cron.d/job"
_MODIFIED = 1_750_000_000
_MODIFIED_TEXT = "2025-06-15 15:06:40"
_YEAR_5000 = 95_617_584_000
_PAST_A_DATETIME = 10**12


def _evidence(tmp_path: Path, line: str) -> LinuxEvidence:
    """Return the time source of a tree a single bodyfile line describes."""
    return LinuxEvidence(
        PosixImage(tmp_path / "image", make_bodyfile(tmp_path, [line]))
    )


def test_candidate_carries_the_inode_change_and_creation_times(tmp_path: Path) -> None:
    """The content time dates the finding; the other two times stand in its detail."""
    line = body_line(_JOB, modified=_MODIFIED, changed=_MODIFIED + 60, born=_MODIFIED)

    dated = timestamp(Finding(path=_JOB), _evidence(tmp_path, line))

    assert (dated.last_change, dated.change_source) == (_MODIFIED_TEXT, "bodyfile")
    assert dated.change_candidates == (
        f"{_MODIFIED_TEXT} - bodyfile - modified time of {_JOB}; "
        f"inode changed 2025-06-15 15:07:40; created {_MODIFIED_TEXT}",
    )


def test_finding_is_dated_from_the_bodyfile(tmp_path: Path) -> None:
    """The recorded content time of the file a check names becomes the last change."""
    line = body_line(_JOB, modified=_MODIFIED, born=_MODIFIED)
    finding = Finding(path=_JOB, time_evidence=(FileWriteTime(path=_JOB),))

    dated = timestamp(finding, _evidence(tmp_path, line))

    assert dated.change_evidence is ChangeEvidence.RESOLVED
    assert (dated.last_change, dated.change_source) == (_MODIFIED_TEXT, "bodyfile")


def test_without_a_bodyfile_nothing_is_dated(tmp_path: Path) -> None:
    """Without a bodyfile a finding stays undated, the copy's own time left unused."""
    root = make_tree(tmp_path / "image", {_JOB.lstrip("/"): "x"})
    evidence = LinuxEvidence(PosixImage(root))

    dated = timestamp(Finding(path=_JOB), evidence)

    assert dated.last_change == ""
    assert dated.change_evidence is ChangeEvidence.NO_ARTIFACT


def test_times_a_bodyfile_leaves_unset_are_left_out_of_the_detail(
    tmp_path: Path,
) -> None:
    """A zero inode change or creation time is a time the collector lacked."""
    line = body_line(_JOB, modified=_MODIFIED, changed=0, born=0)

    dated = timestamp(Finding(path=_JOB), _evidence(tmp_path, line))

    assert dated.change_candidates == (
        f"{_MODIFIED_TEXT} - bodyfile - modified time of {_JOB}",
    )


@pytest.mark.parametrize(
    ("seconds_before_creation", "hinted"),
    [pytest.param(60, False, id="one_minute"), pytest.param(61, True, id="longer")],
)
def test_content_time_over_a_minute_before_creation_carries_a_hint(
    tmp_path: Path, seconds_before_creation: int, hinted: bool
) -> None:
    """Content time more than a minute before creation carries the backdating hint."""
    born = _MODIFIED + seconds_before_creation
    line = body_line(_JOB, modified=_MODIFIED, changed=born, born=born)

    dated = timestamp(Finding(path=_JOB), _evidence(tmp_path, line))

    (candidate,) = dated.change_candidates
    assert candidate.endswith("so it was set back or carried over by a copy") is hinted


def test_content_time_far_ahead_is_shown_and_rejected_on_every_host(
    tmp_path: Path,
) -> None:
    """A content time in the year 5000 stands in the candidates and is implausible."""
    line = body_line(_JOB, modified=_YEAR_5000, changed=0, born=0)

    dated = timestamp(Finding(path=_JOB), _evidence(tmp_path, line))

    assert dated.change_evidence is ChangeEvidence.REJECTED
    assert dated.change_candidates == (
        f"5000-01-01 00:00:00 - bodyfile (implausible) - modified time of {_JOB}",
    )


def test_content_time_past_what_a_datetime_holds_leaves_the_finding_undated(
    tmp_path: Path,
) -> None:
    """A modified time past the year 9999 yields no candidate and no read failure."""
    line = body_line(_JOB, modified=_PAST_A_DATETIME)

    dated = timestamp(
        Finding(path=_JOB, check_id="cron_system_table"), _evidence(tmp_path, line)
    )

    assert dated.change_evidence is ChangeEvidence.NO_MATCH
    assert ledger.failures() == ()


def test_creation_time_past_what_a_datetime_holds_is_left_out(tmp_path: Path) -> None:
    """A creation time past the year 9999 drops from the detail, with its hint."""
    line = body_line(_JOB, modified=_MODIFIED, born=_PAST_A_DATETIME)

    dated = timestamp(Finding(path=_JOB), _evidence(tmp_path, line))

    assert dated.change_candidates == (
        f"{_MODIFIED_TEXT} - bodyfile - modified time of {_JOB}; "
        "inode changed 2025-06-15 15:06:40",
    )


def test_weak_file_evidence_is_marked_as_weak(tmp_path: Path) -> None:
    """A file that holds other entries as well dates the finding as weak evidence."""
    line = body_line(_JOB, modified=_MODIFIED)
    finding = Finding(path=_JOB, time_evidence=(FileWriteTime(path=_JOB, weak=True),))

    dated = timestamp(finding, _evidence(tmp_path, line))

    assert (dated.last_change, dated.change_source) == (
        _MODIFIED_TEXT,
        "bodyfile (weak)",
    )


def test_file_the_bodyfile_lacks_is_searched_without_a_match(tmp_path: Path) -> None:
    """A path absent from the bodyfile was searched for and matched nothing."""
    line = body_line("/etc/crontab", modified=_MODIFIED)

    dated = timestamp(Finding(path=_JOB), _evidence(tmp_path, line))

    assert dated.change_evidence is ChangeEvidence.NO_MATCH


def test_finding_without_a_file_path_has_nothing_to_date(tmp_path: Path) -> None:
    """A finding named by something other than an image path gets no fallback."""
    line = body_line(_JOB, modified=_MODIFIED)

    dated = timestamp(Finding(path="sudo group"), _evidence(tmp_path, line))

    assert dated.change_evidence is ChangeEvidence.NOT_APPLICABLE


def test_evidence_of_another_kind_finds_no_bodyfile_answer(tmp_path: Path) -> None:
    """The bodyfile answers file evidence alone; other evidence lacks its artifact."""
    line = body_line(_JOB, modified=_MODIFIED)
    finding = Finding(path=_JOB, time_evidence=(TimeEvidence(),))

    dated = timestamp(finding, _evidence(tmp_path, line))

    assert dated.change_evidence is ChangeEvidence.NO_ARTIFACT
