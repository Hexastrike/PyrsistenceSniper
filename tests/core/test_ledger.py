"""Tests for the scan ledger: what a scan could not read, kept for the report."""

from __future__ import annotations

import errno
import logging
from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import CheckFailure

_TASK_XML = r"C:\Windows\System32\Tasks\Microsoft\Windows\Foo\Bar"
_SCRIPTS_INI = r"C:\Windows\System32\GroupPolicy\Machine\Scripts\scripts.ini"


def test_unparseable_artifact_is_reported_as_lost_coverage() -> None:
    """A file that exists but will not parse becomes a failure naming its check."""
    ledger.record_artifact_failure(
        "scheduled_tasks", Path(_TASK_XML), ValueError("no element found: line 1")
    )

    assert ledger.failures() == (
        CheckFailure(
            check_id="scheduled_tasks",
            artifact=_TASK_XML,
            error="ValueError: no element found: line 1",
        ),
    )


@pytest.mark.parametrize(
    "absence",
    [
        FileNotFoundError(errno.ENOENT, "No such file or directory"),
        NotADirectoryError(errno.ENOTDIR, "Not a directory"),
    ],
    ids=["missing file", "path below a file"],
)
def test_artifact_the_image_never_held_stays_quiet(absence: OSError) -> None:
    """An artifact the image never held records no failure."""
    ledger.record_artifact_failure("gp_scripts", Path(_SCRIPTS_INI), absence)

    assert ledger.failures() == ()


def test_artifact_that_exists_but_will_not_open_is_reported() -> None:
    """A refused read is coverage lost, unlike a file that was never there."""
    ledger.record_artifact_failure(
        "scheduled_tasks",
        Path(_TASK_XML),
        PermissionError(errno.EACCES, "Access is denied"),
    )

    (failure,) = ledger.failures()
    assert failure.error == "PermissionError: [Errno 13] Access is denied"


def test_failure_without_an_exception_is_reported_in_its_own_words() -> None:
    """A read that exhausts every encoding has no exception and still costs coverage."""
    ledger.record_artifact_failure(
        "gp_scripts", _SCRIPTS_INI, "all encoding attempts failed"
    )

    assert ledger.failures() == (
        CheckFailure(
            check_id="gp_scripts",
            artifact=_SCRIPTS_INI,
            error="all encoding attempts failed",
        ),
    )


def test_one_artifact_failing_twice_is_reported_once(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A retried artifact is one gap and one warning, keeping its first reason."""
    with caplog.at_level(logging.WARNING, logger="pyrsistencesniper.core.ledger"):
        ledger.record_artifact_failure("ghost_task", _TASK_XML, ValueError("first"))
        ledger.record_artifact_failure("ghost_task", _TASK_XML, ValueError("second"))

    assert [failure.error for failure in ledger.failures()] == ["ValueError: first"]
    assert caplog.messages == [
        f"Check ghost_task could not read artifact {_TASK_XML}: ValueError: first"
    ]


def test_two_checks_failing_on_one_artifact_are_both_reported() -> None:
    """Each check that lost the artifact is named, because each lost its coverage."""
    ledger.record_artifact_failure("scheduled_tasks", _TASK_XML, ValueError("boom"))
    ledger.record_artifact_failure("ghost_task", _TASK_XML, ValueError("boom"))

    assert [failure.label for failure in ledger.failures()] == [
        f"ghost_task artifact {_TASK_XML}",
        f"scheduled_tasks artifact {_TASK_XML}",
    ]


def test_partial_read_is_reported_under_the_label_it_was_given(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A source read in part is named as the caller named it, and warned of once."""
    with caplog.at_level(logging.WARNING, logger="pyrsistencesniper.core.ledger"):
        ledger.record_partial_read("registry key Run", OSError("bad cell"))
        ledger.record_partial_read("registry key Run", OSError("another bad cell"))

    assert ledger.failures() == (
        CheckFailure(artifact="registry key Run", error="OSError: bad cell"),
    )
    assert caplog.messages == [
        "registry key Run could only be read in part: OSError: bad cell"
    ]


def test_check_failure_is_reported_under_the_check_id() -> None:
    """A check that raised is named with the exception type and its message."""
    ledger.record_check_failure("run_keys", RuntimeError("boom"))

    assert ledger.failures() == (
        CheckFailure(check_id="run_keys", error="RuntimeError: boom"),
    )


def test_failures_list_checks_then_sources_then_artifacts() -> None:
    """The report order is fixed: checks as they failed, then sorted sources."""
    ledger.record_artifact_failure("b_check", "b.xml", "unparseable")
    ledger.record_partial_read("registry key Zeta", "bad cell")
    ledger.record_check_failure("late_check", "raised")
    ledger.record_artifact_failure("a_check", "a.xml", "unparseable")
    ledger.record_partial_read("registry key Alpha", "bad cell")
    ledger.record_check_failure("early_check", "raised")

    assert [failure.label for failure in ledger.failures()] == [
        "late_check",
        "early_check",
        "registry key Alpha",
        "registry key Zeta",
        "a_check artifact a.xml",
        "b_check artifact b.xml",
    ]


@pytest.mark.parametrize(
    ("length", "expected"),
    [(300, "x" * 300), (301, f"{'x' * 300} ... (301 characters)")],
    ids=["at the cap", "one over the cap"],
)
def test_describe_failure_caps_a_reason_at_one_report_line(
    length: int, expected: str
) -> None:
    """An image can make a reason any length; the report line it fills is bounded."""
    assert ledger.describe_failure("x" * length) == expected


def test_describe_failure_caps_an_exception_with_its_type_name() -> None:
    """The cap counts the whole rendered line, type name included."""
    described = ledger.describe_failure(ValueError("y" * 400))

    assert described == f"ValueError: {'y' * 288} ... (412 characters)"


def test_skipped_path_is_recorded_with_its_error() -> None:
    """A path the scan could not read is kept with what refused it."""
    target = Path("image") / "corrupt.lnk"

    ledger.record_skip(target, OSError(errno.EINVAL, "corrupted and unreadable"))

    assert ledger.skipped_paths() == {
        str(target): "OSError: [Errno 22] corrupted and unreadable"
    }


def test_skipped_paths_returns_a_copy() -> None:
    """Callers get a copy, so editing it leaves the ledger's own record intact."""
    ledger.record_skip(Path("corrupt.lnk"), OSError(errno.EINVAL, "unreadable"))

    ledger.skipped_paths().clear()

    assert list(ledger.skipped_paths()) == ["corrupt.lnk"]


def test_reset_forgets_everything_an_earlier_scan_recorded() -> None:
    """The ledger is scoped to one scan, so a stale gap cannot leak into the next."""
    ledger.record_skip(Path("corrupt.lnk"), OSError(errno.EINVAL, "unreadable"))
    ledger.record_check_failure("run_keys", "raised")
    ledger.record_partial_read("registry key Run", "bad cell")
    ledger.record_artifact_failure("ghost_task", _TASK_XML, "unparseable")

    ledger.reset()

    assert ledger.skipped_paths() == {}
    assert ledger.failures() == ()
