"""Tests for run_pipeline: check selection, stages, duplicates and severity gating."""

from __future__ import annotations

import dataclasses
import logging
import re
from collections.abc import Callable
from typing import Any
from unittest.mock import patch

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckDefinition,
    CheckFailure,
    FilterRule,
    Finding,
    Severity,
    SourceRecord,
)
from pyrsistencesniper.core.platform import ScanContext
from pyrsistencesniper.core.profile import CheckPolicy, DetectionProfile
from pyrsistencesniper.detection import pipeline
from pyrsistencesniper.plugins import PLUGIN_REGISTRY
from pyrsistencesniper.plugins.base import PersistencePlugin

_Stage = Callable[[Finding], Finding]

_OVERLONG_MESSAGE = "x" * 1_000


def _unchanged(finding: Finding) -> Finding:
    """Hand the finding on as it arrived, standing in for a stage."""
    return finding


class _StubContext(ScanContext):
    """Context of a platform that exists only in these tests."""

    platform = "stub"
    hostname = "TESTHOST"

    def __init__(
        self,
        *,
        resolve: _Stage = _unchanged,
        timestamp: _Stage = _unchanged,
        fold_case: bool = False,
    ) -> None:
        self._resolve = resolve
        self._timestamp = timestamp
        self._fold_case = fold_case
        self.timestamped: list[Finding] = []

    def inventory(self) -> tuple[SourceRecord, ...]:
        """Return no source records, as the stub platform expects none."""
        return ()

    def resolve(self, finding: Finding) -> Finding:
        """Run the resolution stage this context was built with."""
        return self._resolve(finding)

    def timestamp(self, finding: Finding) -> Finding:
        """Note the finding, then run the timeline stage this context was built with."""
        self.timestamped.append(finding)
        return self._timestamp(finding)

    def path_key(self, path: str) -> str:
        """Fold case as Windows does, or compare exactly as Linux does."""
        return path.casefold() if self._fold_case else path


def _check(
    check_id: str,
    *entries: tuple[str, str],
    mitre_id: str = "T0000",
    runs_on: str = _StubContext.platform,
    access_levels: tuple[AccessLevel, ...] = (AccessLevel.USER,),
) -> type[PersistencePlugin]:
    """Build a check class reporting each (path, value) entry once per access level."""

    class _StubCheck(PersistencePlugin):
        """Check with fixed findings, built the way a real check builds them."""

        definition = CheckDefinition(
            id=check_id,
            technique=f"Technique of {check_id}",
            mitre_id=mitre_id,
            description="A stub check.",
        )
        platform = runs_on

        def run(self) -> list[Finding]:
            """Return one finding per entry and access level."""
            return [
                self.make_finding(path, value, access)
                for path, value in entries
                for access in access_levels
            ]

    return _StubCheck


def _exploding(error: Exception) -> type[PersistencePlugin]:
    """Build a check class that raises the given error when it runs."""

    class _ExplodingCheck(PersistencePlugin):
        """Check that fails on run, as a bug or a hostile artifact makes one fail."""

        definition = CheckDefinition(
            id="exploding", technique="Exploding", mitre_id="T9999", description="-"
        )
        platform = _StubContext.platform

        def run(self) -> list[Finding]:
            """Raise the given error, as a broken check does."""
            raise error

    return _ExplodingCheck


_CHECK_A_PATH = "/etc/cron.d/a"
_CHECK_B_PATH = "/etc/cron.d/b"
_CHECK_A = _check("stub_a", (_CHECK_A_PATH, "/usr/bin/a"))
_CHECK_B = _check("stub_b", (_CHECK_B_PATH, "/usr/bin/b"))


def _run(
    context: ScanContext, *checks: type[PersistencePlugin], **options: Any
) -> list[Finding]:
    """Run the pipeline over the given checks alone, with discovery switched off."""
    options.setdefault("profile", DetectionProfile())
    registry = {check.definition.id: check for check in checks}
    with (
        patch.dict(PLUGIN_REGISTRY, registry, clear=True),
        patch.object(pipeline, "discover_plugins"),
    ):
        return pipeline.run_pipeline(context, **options)


def _fails_on(path: str, error: Exception) -> _Stage:
    """Build a stage that raises for one path and marks every other finding."""

    def stage(finding: Finding) -> Finding:
        """Raise on the chosen finding and mark every other one as processed."""
        if finding.path == path:
            raise error
        return dataclasses.replace(finding, triage_notes="processed")

    return stage


def test_every_selected_check_contributes_its_findings() -> None:
    """Findings arrive in check order, complete, at the default severity."""
    findings = _run(_StubContext(), _CHECK_A, _CHECK_B)

    assert findings == [
        Finding(
            path=path,
            value=f"/usr/bin/{name}",
            technique=f"Technique of stub_{name}",
            mitre_id="T0000",
            description="A stub check.",
            access_gained=AccessLevel.USER,
            hostname="TESTHOST",
            check_id=f"stub_{name}",
            references=("https://attack.mitre.org/techniques/T0000/",),
            severity=Severity.MEDIUM,
        )
        for name, path in (("a", _CHECK_A_PATH), ("b", _CHECK_B_PATH))
    ]


def test_only_the_scanned_platforms_checks_are_imported() -> None:
    """A scan asks discovery for its own platform's checks and imports no others."""
    with (
        patch.dict(PLUGIN_REGISTRY, {}, clear=True),
        patch.object(pipeline, "discover_plugins") as discover,
    ):
        findings = pipeline.run_pipeline(_StubContext(), profile=DetectionProfile())

    assert findings == []
    discover.assert_called_once_with("stub")


def test_check_of_another_platform_is_left_out() -> None:
    """A check written for another platform is left out, and the stub check runs."""
    foreign = _check("foreign", ("HKLM\\Run", "evil.exe"), runs_on="other")

    findings = _run(_StubContext(), _CHECK_A, foreign)

    assert [finding.check_id for finding in findings] == ["stub_a"]


def test_check_the_profile_disables_is_skipped() -> None:
    """A disabled check is skipped whole, reporting nothing and recording no failure."""
    profile = DetectionProfile(checks={"exploding": CheckPolicy(enabled=False)})
    broken = _exploding(RuntimeError("boom"))

    findings = _run(_StubContext(), broken, _CHECK_A, profile=profile)

    assert [finding.check_id for finding in findings] == ["stub_a"]
    assert ledger.failures() == ()


@pytest.mark.parametrize(
    ("technique_filter", "selected"),
    [
        pytest.param((), ["stub_a", "logon", "startup", "task"], id="no filter"),
        pytest.param(("startup",), ["startup"], id="check id"),
        pytest.param(("T1547.001",), ["logon"], id="full MITRE id"),
        pytest.param(("T1547",), ["logon", "startup"], id="bare parent technique"),
        pytest.param(("T1053",), ["task"], id="technique without sub-techniques"),
        pytest.param(("T154",), [], id="a prefix of a technique selects nothing"),
        pytest.param(("T1055",), [], id="unrelated technique"),
        pytest.param(("stub_a", "T1053"), ["stub_a", "task"], id="several tokens"),
    ],
)
def test_technique_filter_selects_by_check_id_or_mitre_id(
    technique_filter: tuple[str, ...], selected: list[str]
) -> None:
    """A token names a check, a sub-technique, or a technique with all below it."""
    checks = (
        _CHECK_A,
        _check("logon", ("logon", "a"), mitre_id="T1547.001"),
        _check("startup", ("startup", "b"), mitre_id="T1547.009"),
        _check("task", ("task", "c"), mitre_id="T1053"),
    )

    findings = _run(_StubContext(), *checks, technique_filter=technique_filter)

    assert [finding.check_id for finding in findings] == selected


@pytest.mark.parametrize(
    ("error", "recorded"),
    [
        (RuntimeError("boom"), "RuntimeError: boom"),
        (RecursionError("nesting too deep"), "RecursionError: nesting too deep"),
        (MemoryError(), "MemoryError: "),
    ],
    ids=["a bug", "a file built to exhaust the stack", "one built to exhaust memory"],
)
def test_check_that_raises_is_recorded_and_the_others_still_run(
    error: Exception, recorded: str
) -> None:
    """A check that raises is recorded in the ledger, and the other checks still run."""
    findings = _run(_StubContext(), _CHECK_A, _exploding(error), _CHECK_B)

    assert [finding.check_id for finding in findings] == ["stub_a", "stub_b"]
    assert ledger.failures() == (CheckFailure(check_id="exploding", error=recorded),)


@pytest.mark.parametrize(
    ("stage", "label"),
    [("resolve", "Resolving findings"), ("timestamp", "Resolving timestamps")],
)
def test_stage_failure_keeps_the_finding_and_records_the_loss(
    stage: str, label: str
) -> None:
    """A finding a stage fails on is reported as it was, and the loss is recorded."""
    context = _StubContext(**{stage: _fails_on(_CHECK_A_PATH, RuntimeError("boom"))})

    findings = _run(context, _CHECK_A, _CHECK_B)

    assert [(finding.path, finding.triage_notes) for finding in findings] == [
        (_CHECK_A_PATH, ""),
        (_CHECK_B_PATH, "processed"),
    ]
    assert ledger.failures() == (
        CheckFailure(
            check_id="stub_a",
            artifact=_CHECK_A_PATH,
            error=f"{label} failed: RuntimeError: boom",
        ),
    )


def test_check_failure_warns_with_the_reason_the_report_carries(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The warning carries the report's bounded reason, however long the error is."""
    with (
        caplog.at_level(logging.WARNING, logger=ledger.__name__),
        caplog.at_level(logging.DEBUG, logger=pipeline.__name__),
    ):
        _run(_StubContext(), _exploding(RuntimeError(_OVERLONG_MESSAGE)))

    (failure,) = ledger.failures()
    assert caplog.record_tuples == [
        (pipeline.__name__, logging.DEBUG, "Check error details:"),
        (
            ledger.__name__,
            logging.WARNING,
            f"Check exploding failed and produced no findings: {failure.error}",
        ),
    ]
    assert caplog.records[0].exc_info is not None


def test_stage_failure_warns_once_and_logs_the_traceback_at_debug(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A stage failure warns once per check and path, with the traceback at debug."""
    context = _StubContext(resolve=_fails_on(_CHECK_A_PATH, RuntimeError("boom")))

    with caplog.at_level(logging.DEBUG, logger="pyrsistencesniper"):
        _run(context, _CHECK_A)

    assert [
        (record.name, record.levelno, record.exc_info is not None)
        for record in caplog.records
    ] == [
        (ledger.__name__, logging.WARNING, False),
        (pipeline.__name__, logging.DEBUG, True),
    ]


@pytest.mark.parametrize(
    ("values", "failing_stages"),
    [
        pytest.param(("a.sh",), ("resolve", "timestamp"), id="two stages, one finding"),
        pytest.param(("a.sh", "b.sh"), ("resolve",), id="one stage, two findings"),
    ],
)
def test_stage_failures_sharing_a_check_and_path_give_one_warning_and_one_entry(
    caplog: pytest.LogCaptureFixture,
    values: tuple[str, ...],
    failing_stages: tuple[str, ...],
) -> None:
    """Stage failures sharing a check and path log one warning and one ledger entry."""
    shared_path = _check("shared_path", *((_CHECK_A_PATH, value) for value in values))
    fails = _fails_on(_CHECK_A_PATH, RuntimeError("boom"))
    context = _StubContext(**dict.fromkeys(failing_stages, fails))

    with caplog.at_level(logging.DEBUG, logger="pyrsistencesniper"):
        _run(context, shared_path)

    assert [(name, level) for name, level, _ in caplog.record_tuples] == [
        (ledger.__name__, logging.WARNING),
        (pipeline.__name__, logging.DEBUG),
        (pipeline.__name__, logging.DEBUG),
    ]
    assert ledger.failures() == (
        CheckFailure(
            check_id="shared_path",
            artifact=_CHECK_A_PATH,
            error="Resolving findings failed: RuntimeError: boom",
        ),
    )


def test_overlong_stage_error_is_cut_once_with_its_full_length_named() -> None:
    """An error longer than a report line is cut once, and its full length is named."""
    error = RuntimeError(_OVERLONG_MESSAGE)
    context = _StubContext(resolve=_fails_on(_CHECK_A_PATH, error))

    _run(context, _CHECK_A)

    reason = f"Resolving findings failed: RuntimeError: {_OVERLONG_MESSAGE}"
    assert ledger.failures() == (
        CheckFailure(
            check_id="stub_a",
            artifact=_CHECK_A_PATH,
            error=ledger.describe_failure(reason),
        ),
    )


@pytest.mark.parametrize(
    ("fold_case", "kept"),
    [
        (True, ["HKLM\\SOFTWARE\\Repeat"]),
        (False, ["HKLM\\SOFTWARE\\Repeat", "hklm\\software\\repeat"]),
    ],
    ids=["paths compared as Windows does", "paths compared as Linux does"],
)
def test_repeats_within_a_check_are_dropped_by_the_contexts_path_key(
    fold_case: bool, kept: list[str]
) -> None:
    """Two spellings of one path are one finding only where the system says so."""
    repeating = _check(
        "repeating",
        ("HKLM\\SOFTWARE\\Repeat", "evil.exe"),
        ("HKLM\\SOFTWARE\\Repeat", "evil.exe"),
        ("hklm\\software\\repeat", "evil.exe"),
    )

    findings = _run(_StubContext(fold_case=fold_case), repeating)

    assert [finding.path for finding in findings] == kept


def test_same_path_with_another_value_is_a_separate_finding() -> None:
    """A key holding two commands persists twice, and both are reported."""
    two_values = _check("two_values", ("HKLM\\Run", "a.exe"), ("HKLM\\Run", "b.exe"))

    findings = _run(_StubContext(fold_case=True), two_values)

    assert [finding.value for finding in findings] == ["a.exe", "b.exe"]


@pytest.mark.parametrize(
    "access_levels",
    [(AccessLevel.USER, AccessLevel.ROOT), (AccessLevel.ROOT, AccessLevel.USER)],
    ids=["user line first", "root line first"],
)
def test_same_path_and_value_with_another_access_is_a_separate_finding(
    access_levels: tuple[AccessLevel, ...],
) -> None:
    """One command run as a user and as root persists twice, and both are reported."""
    two_accounts = _check(
        "two_accounts",
        ("/etc/crontab [*/5 * * * *]", "/usr/local/bin/backup.sh"),
        access_levels=access_levels,
    )

    findings = _run(_StubContext(), two_accounts)

    assert [finding.access_gained for finding in findings] == list(access_levels)


def test_two_checks_reaching_one_artifact_are_both_kept() -> None:
    """The same value reported by two checks is kept once per check."""
    first = _check("first", ("shared", "evil.exe"))
    second = _check("second", ("shared", "evil.exe"))

    findings = _run(_StubContext(), first, second)

    assert [finding.check_id for finding in findings] == ["first", "second"]


_GRADED = _check(
    "graded",
    ("blocked", "evil.exe"),
    ("plain", "tool.exe"),
    ("half allowed", "vendor.exe"),
    ("allowed", "explorer.exe"),
)
_GRADING_PROFILE = DetectionProfile(
    checks={
        "graded": CheckPolicy(
            allow=(
                FilterRule(value_matches=re.compile("explorer")),
                FilterRule(value_matches=re.compile("vendor"), signer="Vendor Inc"),
            ),
            block=(FilterRule(value_matches=re.compile("evil")),),
        )
    }
)
_GRADES = [
    ("blocked", Severity.HIGH),
    ("plain", Severity.MEDIUM),
    ("half allowed", Severity.LOW),
    ("allowed", Severity.INFO),
]


@pytest.mark.parametrize(
    ("options", "reported"),
    [
        pytest.param({}, _GRADES[:2], id="default is medium"),
        pytest.param({"min_severity": Severity.HIGH}, _GRADES[:1], id="high"),
        pytest.param({"min_severity": Severity.MEDIUM}, _GRADES[:2], id="medium"),
        pytest.param({"min_severity": Severity.LOW}, _GRADES[:3], id="low"),
        pytest.param({"min_severity": Severity.INFO}, _GRADES, id="info"),
    ],
)
def test_findings_are_graded_by_the_profile_and_gated_by_min_severity(
    options: dict[str, Any], reported: list[tuple[str, Severity]]
) -> None:
    """Block is HIGH, a full allow INFO, a partial allow LOW, anything else MEDIUM."""
    findings = _run(_StubContext(), _GRADED, profile=_GRADING_PROFILE, **options)

    assert [(finding.path, finding.severity) for finding in findings] == reported


def test_severity_is_assigned_from_what_resolution_found() -> None:
    """A signer rule can only hold once the resolver has read the signature."""
    profile = DetectionProfile(allow=(FilterRule(signer="Microsoft"),))

    def sign(finding: Finding) -> Finding:
        """Fill in the signer the allow rule asks for, as the resolver would."""
        return dataclasses.replace(finding, signer="Microsoft Windows")

    findings = _run(
        _StubContext(resolve=sign),
        _CHECK_A,
        profile=profile,
        min_severity=Severity.INFO,
    )

    assert [(finding.signer, finding.severity) for finding in findings] == [
        ("Microsoft Windows", Severity.INFO)
    ]


def test_timeline_dates_only_the_findings_that_are_reported() -> None:
    """Only the findings the severity gate keeps are looked up in the time sources."""

    def date(finding: Finding) -> Finding:
        """Date whatever finding it is handed, as the timeline would."""
        return dataclasses.replace(finding, last_change="2026-07-20 12:00:00")

    context = _StubContext(timestamp=date)

    findings = _run(context, _GRADED, profile=_GRADING_PROFILE)

    assert [finding.path for finding in context.timestamped] == ["blocked", "plain"]
    assert [(finding.path, finding.last_change) for finding in findings] == [
        ("blocked", "2026-07-20 12:00:00"),
        ("plain", "2026-07-20 12:00:00"),
    ]


def test_timeline_stage_is_skipped_on_request() -> None:
    """With --no-timeline no time source is consulted and the findings stay undated."""
    context = _StubContext()

    findings = _run(context, _CHECK_A, timeline=False)

    assert [finding.check_id for finding in findings] == ["stub_a"]
    assert context.timestamped == []


def test_progress_is_reported_per_item_of_each_stage() -> None:
    """The callback gets the stage, the 1-based position of the item and the count."""
    calls: list[tuple[str, int, int]] = []

    _run(
        _StubContext(),
        _CHECK_A,
        _CHECK_B,
        progress=lambda *call: calls.append(call),
    )

    assert calls == [
        ("Running checks", 1, 2),
        ("Running checks", 2, 2),
        ("Resolving findings", 1, 2),
        ("Resolving findings", 2, 2),
        ("Resolving timestamps", 1, 2),
        ("Resolving timestamps", 2, 2),
    ]
