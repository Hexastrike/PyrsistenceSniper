"""Tests for run_pipeline: check selection, stages, duplicates and severity gating."""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Callable
from pathlib import Path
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
from pyrsistencesniper.detection.pipeline import run_pipeline
from pyrsistencesniper.plugins import PLUGIN_REGISTRY
from pyrsistencesniper.plugins.base import PersistencePlugin

_DISCOVER_PLUGINS = "pyrsistencesniper.detection.pipeline.discover_plugins"

_Stage = Callable[[Finding], Finding]


def _unchanged(finding: Finding) -> Finding:
    """Stand-in stage that hands the finding on exactly as it arrived."""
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
        self.root = Path()
        self._resolve = resolve
        self._timestamp = timestamp
        self._fold_case = fold_case
        self.timestamped: list[Finding] = []

    def inventory(self) -> tuple[SourceRecord, ...]:
        """Report no sources: the stub platform expects none."""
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
    runs_on: str = "stub",
) -> type[PersistencePlugin]:
    """Build a check class that reports one finding per (path, value) entry."""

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
            """Return one finding per entry."""
            return [
                self.make_finding(path, value, AccessLevel.USER)
                for path, value in entries
            ]

    return _StubCheck


def _exploding(error: Exception) -> type[PersistencePlugin]:
    """Build a check class that raises the given error when it runs."""

    class _ExplodingCheck(PersistencePlugin):
        """Check that fails on run, as a bug or a hostile artifact makes one fail."""

        definition = CheckDefinition(
            id="exploding", technique="Exploding", mitre_id="T9999", description="-"
        )
        platform = "stub"

        def run(self) -> list[Finding]:
            """Fail the way a broken check fails: an uncaught exception."""
            raise error

    return _ExplodingCheck


_CHECK_A = _check("stub_a", ("/etc/cron.d/a", "/usr/bin/a"))
_CHECK_B = _check("stub_b", ("/etc/cron.d/b", "/usr/bin/b"))


def _run(
    context: ScanContext, *checks: type[PersistencePlugin], **options: Any
) -> list[Finding]:
    """Run the pipeline over the given checks alone, with discovery switched off."""
    options.setdefault("profile", DetectionProfile())
    registry = {check.definition.id: check for check in checks}
    with patch.dict(PLUGIN_REGISTRY, registry, clear=True), patch(_DISCOVER_PLUGINS):
        return run_pipeline(context, **options)


def _fails_on(path: str) -> _Stage:
    """Build a stage that raises for one path and marks every other finding."""

    def stage(finding: Finding) -> Finding:
        """Fail on the chosen finding, as a hostile file fails one resolution."""
        if finding.path == path:
            raise RuntimeError("boom")
        return dataclasses.replace(finding, triage_notes="processed")

    return stage


def test_every_selected_check_contributes_its_findings() -> None:
    """Findings arrive in check order, complete, at the default severity."""
    findings = _run(_StubContext(), _CHECK_A, _CHECK_B)

    assert findings == [
        Finding(
            path=f"/etc/cron.d/{name}",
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
        for name in ("a", "b")
    ]


def test_only_the_scanned_platforms_checks_are_imported() -> None:
    """A scan asks discovery for its own platform's checks and imports no others."""
    with patch.dict(PLUGIN_REGISTRY, {}, clear=True), patch(_DISCOVER_PLUGINS) as find:
        findings = run_pipeline(_StubContext(), profile=DetectionProfile())

    assert findings == []
    find.assert_called_once_with("stub")


def test_check_of_another_platform_is_not_run() -> None:
    """A check reads one system's artifacts and has nothing to say about another."""
    foreign = _check("foreign", ("HKLM\\Run", "evil.exe"), runs_on="other")

    findings = _run(_StubContext(), _CHECK_A, foreign)

    assert [finding.check_id for finding in findings] == ["stub_a"]


def test_check_the_profile_disables_is_not_run() -> None:
    """A disabled check is skipped whole: it neither reports nor can fail."""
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
    """One broken check costs its own coverage, named in the ledger, and no more."""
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
    """Losing the detail a stage adds must never cost the report the finding."""
    context = _StubContext(**{stage: _fails_on("/etc/cron.d/a")})

    findings = _run(context, _CHECK_A, _CHECK_B)

    assert [(finding.path, finding.triage_notes) for finding in findings] == [
        ("/etc/cron.d/a", ""),
        ("/etc/cron.d/b", "processed"),
    ]
    assert ledger.failures() == (
        CheckFailure(
            check_id="stub_a",
            artifact="/etc/cron.d/a",
            error=f"{label} failed: RuntimeError: boom",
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
        """Resolver stand-in supplying the signer the allow rule asks for."""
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
    """A finding gated out by severity is never looked up in the time sources."""

    def date(finding: Finding) -> Finding:
        """Timeline stand-in that dates whatever it is handed."""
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
    """The callback gets the stage, the item being worked on and the item count."""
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
