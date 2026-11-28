"""Tests for the scan ledger: what a scan failed to read, kept for the report."""

from __future__ import annotations

import errno
import logging
import os
from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import CheckFailure

_TASK_FILE = r"C:\Windows\System32\Tasks\Microsoft\Windows\Defrag\ScheduledDefrag"
_SCRIPTS_INI = r"C:\Windows\System32\GroupPolicy\Machine\Scripts\scripts.ini"

_CORRUPTION_MESSAGE = "The file or directory is corrupted and unreadable"
_CORRUPTION_ERROR = OSError(errno.EINVAL, _CORRUPTION_MESSAGE)

_MAX_REASON_CHARS = 300
_REASON_AT_THE_CAP = "x" * _MAX_REASON_CHARS
_REASON_OVER_THE_CAP = "x" * (_MAX_REASON_CHARS + 1)

_ERROR_INVALID_NAME = 123
_ERROR_FILE_CORRUPT = 1392
_ERROR_CANT_RESOLVE_FILENAME = 1921

_ABSENCES = [
    FileNotFoundError(errno.ENOENT, "No such file or directory"),
    NotADirectoryError(errno.ENOTDIR, "Not a directory"),
    OSError(errno.ELOOP, "Too many levels of symbolic links"),
]
_ABSENCE_IDS = ["missing file", "path below a file", "link loop"]
_WINDOWS_ONLY = pytest.mark.skipif(os.name != "nt", reason="a Win32 error code")


def _windows_error(winerror: int, message: str) -> OSError:
    """Build the OSError Python raises for a Win32 error code."""
    return OSError(0, message, None, winerror)


@pytest.mark.parametrize("absence", _ABSENCES, ids=_ABSENCE_IDS)
def test_is_absence_holds_for_an_error_that_finds_nothing(absence: OSError) -> None:
    """A missing path, a path below a file and a link loop hold nothing."""
    assert ledger.is_absence(absence) is True


@pytest.mark.parametrize(
    "reason",
    [
        PermissionError(errno.EACCES, "Access is denied"),
        _CORRUPTION_ERROR,
        OSError("bad cell"),
        ValueError("no element found: line 1"),
        "all encoding attempts failed",
    ],
    ids=["refused", "corrupted", "no errno", "parse error", "own words"],
)
def test_is_absence_is_false_for_a_failure_to_read(reason: BaseException | str) -> None:
    """A refusal, a corruption or a parse error leaves something the scan lost."""
    assert ledger.is_absence(reason) is False


@_WINDOWS_ONLY
@pytest.mark.parametrize(
    ("winerror", "expected"),
    [
        (_ERROR_INVALID_NAME, True),
        (_ERROR_CANT_RESOLVE_FILENAME, True),
        (_ERROR_FILE_CORRUPT, False),
    ],
    ids=["invalid name", "unresolvable links", "corrupt file"],
)
def test_is_absence_reads_the_windows_code(winerror: int, expected: bool) -> None:
    """Python gives all three Win32 codes errno EINVAL, so the winerror decides."""
    assert ledger.is_absence(_windows_error(winerror, "Win32 refusal")) is expected


def test_unparseable_artifact_is_reported_as_lost_coverage() -> None:
    """A file that exists and fails to parse becomes a failure naming its check."""
    ledger.record_artifact_failure(
        "scheduled_tasks", Path(_TASK_FILE), ValueError("no element found: line 1")
    )

    assert ledger.failures() == (
        CheckFailure(
            check_id="scheduled_tasks",
            artifact=_TASK_FILE,
            error="ValueError: no element found: line 1",
        ),
    )


@pytest.mark.parametrize("absence", _ABSENCES, ids=_ABSENCE_IDS)
def test_artifact_absent_from_the_image_stays_quiet(absence: OSError) -> None:
    """An artifact absent from the image records no failure."""
    ledger.record_artifact_failure("gp_scripts", Path(_SCRIPTS_INI), absence)

    assert ledger.failures() == ()


@_WINDOWS_ONLY
def test_artifact_under_a_name_win32_refuses_stays_quiet() -> None:
    """A path Win32 calls an invalid name holds no artifact, so nothing is lost."""
    refusal = _windows_error(_ERROR_INVALID_NAME, "The filename syntax is incorrect")

    ledger.record_artifact_failure("gp_scripts", r"C:\Scripts\lo|gon.bat", refusal)

    assert ledger.failures() == ()


def test_artifact_the_host_refuses_to_open_is_reported() -> None:
    """A read the host refuses is lost coverage and is reported with its error."""
    ledger.record_artifact_failure(
        "scheduled_tasks",
        Path(_TASK_FILE),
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
    with caplog.at_level(logging.WARNING, logger=ledger.__name__):
        ledger.record_artifact_failure("ghost_task", _TASK_FILE, ValueError("first"))
        ledger.record_artifact_failure("ghost_task", _TASK_FILE, ValueError("second"))

    assert [failure.error for failure in ledger.failures()] == ["ValueError: first"]
    assert caplog.messages == [
        f"Check ghost_task failed to read artifact {_TASK_FILE}: ValueError: first"
    ]


def test_two_checks_failing_on_one_artifact_are_both_reported() -> None:
    """Each check that lost the artifact is named, because each lost its coverage."""
    parse_error = ValueError("no element found: line 1")
    ledger.record_artifact_failure("scheduled_tasks", _TASK_FILE, parse_error)
    ledger.record_artifact_failure("ghost_task", _TASK_FILE, parse_error)

    assert [failure.label for failure in ledger.failures()] == [
        f"ghost_task artifact {_TASK_FILE}",
        f"scheduled_tasks artifact {_TASK_FILE}",
    ]


def test_partial_read_is_reported_under_the_label_it_was_given(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A source read in part is named as the caller named it, and warned of once."""
    with caplog.at_level(logging.WARNING, logger=ledger.__name__):
        ledger.record_partial_read("registry key Run", OSError("bad cell"))
        ledger.record_partial_read("registry key Run", OSError("another bad cell"))

    assert ledger.failures() == (
        CheckFailure(artifact="registry key Run", error="OSError: bad cell"),
    )
    assert caplog.messages == ["registry key Run was read in part: OSError: bad cell"]


def test_check_failure_is_reported_under_the_check_id() -> None:
    """A check that raised is named with the exception type and its message."""
    ledger.record_check_failure("run_keys", RuntimeError("boom"))

    assert ledger.failures() == (
        CheckFailure(check_id="run_keys", error="RuntimeError: boom"),
    )


def test_check_failing_twice_is_kept_and_warned_of_once(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A second failure of one check id keeps the first reason and adds no warning."""
    with caplog.at_level(logging.WARNING, logger=ledger.__name__):
        ledger.record_check_failure("run_keys", RuntimeError("boom"))
        ledger.record_check_failure("run_keys", RuntimeError("another boom"))

    assert ledger.failures() == (
        CheckFailure(check_id="run_keys", error="RuntimeError: boom"),
    )
    assert caplog.messages == [
        "Check run_keys failed and produced no findings: RuntimeError: boom"
    ]


def test_failures_list_checks_then_sources_then_artifacts() -> None:
    """Checks come in the order they failed, then sources and artifacts by name."""
    ledger.record_artifact_failure("b_check", "b.xml", "no element found: line 1")
    ledger.record_partial_read("registry key Zeta", "bad cell")
    ledger.record_check_failure("late_check", "boom")
    ledger.record_artifact_failure("a_check", "a.xml", "no element found: line 1")
    ledger.record_partial_read("registry key Alpha", "bad cell")
    ledger.record_check_failure("early_check", "boom")

    assert [failure.label for failure in ledger.failures()] == [
        "late_check",
        "early_check",
        "registry key Alpha",
        "registry key Zeta",
        "a_check artifact a.xml",
        "b_check artifact b.xml",
    ]


@pytest.mark.parametrize(
    ("reason", "expected"),
    [
        (_REASON_AT_THE_CAP, _REASON_AT_THE_CAP),
        (
            _REASON_OVER_THE_CAP,
            f"{_REASON_AT_THE_CAP} ... ({len(_REASON_OVER_THE_CAP)} characters)",
        ),
    ],
    ids=["at the cap", "one over the cap"],
)
def test_describe_failure_caps_a_reason_at_one_report_line(
    reason: str, expected: str
) -> None:
    """An image can make a reason any length; the report line it fills is bounded."""
    assert ledger.describe_failure(reason) == expected


def test_describe_failure_caps_an_exception_with_its_type_name() -> None:
    """The cap counts the whole rendered line, type name included."""
    rendered = f"ValueError: {_REASON_AT_THE_CAP}"

    described = ledger.describe_failure(ValueError(_REASON_AT_THE_CAP))

    assert (
        described == f"{rendered[:_MAX_REASON_CHARS]} ... ({len(rendered)} characters)"
    )


def test_describe_failure_puts_a_reason_of_several_lines_on_one() -> None:
    """Each line break of a reason becomes a space, so the report line stays whole."""
    described = ledger.describe_failure(ValueError("bad line\r\n[Run]\nPayload=x"))

    assert described == "ValueError: bad line [Run] Payload=x"


def test_skipped_path_is_recorded_with_its_error() -> None:
    """A path the scan failed to read is kept with what refused it."""
    target = Path("image") / "corrupt.lnk"

    ledger.record_skip(target, _CORRUPTION_ERROR)

    assert ledger.skipped_paths() == {
        str(target): f"OSError: [Errno 22] {_CORRUPTION_MESSAGE}"
    }


def test_skipped_paths_returns_a_copy() -> None:
    """Callers get a copy, so editing it leaves the ledger's own record intact."""
    ledger.record_skip(Path("corrupt.lnk"), _CORRUPTION_ERROR)

    ledger.skipped_paths().clear()

    assert list(ledger.skipped_paths()) == ["corrupt.lnk"]


def test_reset_forgets_everything_an_earlier_scan_recorded() -> None:
    """The ledger holds one scan, so the gaps of an earlier scan are gone from it."""
    ledger.record_skip(Path("corrupt.lnk"), _CORRUPTION_ERROR)
    ledger.record_check_failure("run_keys", "boom")
    ledger.record_partial_read("registry key Run", "bad cell")
    ledger.record_artifact_failure("ghost_task", _TASK_FILE, "no element found: line 1")

    ledger.reset()

    assert ledger.skipped_paths() == {}
    assert ledger.failures() == ()
