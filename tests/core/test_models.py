"""Tests for the domain models: source records, failures, rules and definitions."""

from __future__ import annotations

import dataclasses
import re

import pytest
from pyrsistencesniper.core.models import (
    CheckDefinition,
    CheckFailure,
    FileWriteTime,
    FilterRule,
    Finding,
    MatchResult,
    ScanReport,
    Severity,
    SourceRecord,
    SourceStatus,
)

_RUN = "HKLM\\Software\\Run"
_ANCHORED_RUN = rf"^{re.escape(_RUN)}$"
_WRITEUP = "https://example.com/writeup"


def _rule(
    value_matches: str = "", path_matches: str = "", **text_conditions: str
) -> FilterRule:
    """Build a rule from pattern sources, compiled into the patterns a rule holds."""
    return FilterRule(
        value_matches=re.compile(value_matches) if value_matches else None,
        path_matches=re.compile(path_matches) if path_matches else None,
        **text_conditions,
    )


@pytest.mark.parametrize(
    "record",
    [Finding(path=_RUN), FileWriteTime(path="Windows\\evil.exe")],
    ids=["finding", "time evidence"],
)
def test_assigning_a_field_of_a_record_raises(record: Finding | FileWriteTime) -> None:
    """Assigning a field raises, so a stage replaces a record to change it."""
    with pytest.raises(dataclasses.FrozenInstanceError):
        record.path = "something else"


@pytest.mark.parametrize(
    ("status", "essential", "expected"),
    [
        (SourceStatus.OPENED, True, False),
        (SourceStatus.REPAIRED, True, False),
        (SourceStatus.NOT_READ, True, False),
        (SourceStatus.OPEN_FAILED, False, True),
        (SourceStatus.OPEN_FAILED, True, True),
        (SourceStatus.NOT_COLLECTED, False, False),
        (SourceStatus.NOT_COLLECTED, True, True),
    ],
)
def test_source_loses_coverage_when_it_failed_or_was_essential_and_absent(
    status: SourceStatus, essential: bool, expected: bool
) -> None:
    """An absent source costs coverage when it is essential, a failed one always."""
    record = SourceRecord(name="SYSTEM", status=status, essential=essential)

    assert record.loses_coverage is expected


@pytest.mark.parametrize(
    ("owner", "expected"),
    [("", "NTUSER.DAT"), ("alice", "NTUSER.DAT [alice]")],
)
def test_source_label_names_the_owner_of_a_user_source(
    owner: str, expected: str
) -> None:
    """A user's source is labelled with its owner in brackets, any other by its name."""
    record = SourceRecord(name="NTUSER.DAT", status=SourceStatus.OPENED, owner=owner)

    assert record.label == expected


@pytest.mark.parametrize(
    ("error", "expected"),
    [("", "OPEN_FAILED"), ("OSError: bad hive", "OPEN_FAILED: OSError: bad hive")],
)
def test_source_outcome_carries_the_recorded_reason(error: str, expected: str) -> None:
    """The outcome states the status alone when no reason was recorded."""
    record = SourceRecord(name="SYSTEM", status=SourceStatus.OPEN_FAILED, error=error)

    assert record.outcome == expected


@pytest.mark.parametrize(
    ("check_id", "artifact", "expected"),
    [
        ("run_keys", "", "run_keys"),
        ("", "registry key Run", "registry key Run"),
        ("ghost_task", "C:\\Tasks\\Bad", "ghost_task artifact C:\\Tasks\\Bad"),
    ],
)
def test_failure_label_names_the_check_the_artifact_or_both(
    check_id: str, artifact: str, expected: str
) -> None:
    """A failure is named on one line by whichever of its parts are known."""
    failure = CheckFailure(check_id=check_id, artifact=artifact, error="boom")

    assert failure.label == expected


def test_severity_rank_rises_from_info_to_high() -> None:
    """Each level outranks the one before it, as --min-severity compares them."""
    assert (
        Severity.INFO.rank
        < Severity.LOW.rank
        < Severity.MEDIUM.rank
        < Severity.HIGH.rank
    )


def test_report_lists_the_sources_that_cost_coverage() -> None:
    """Only a failed source and an essential absent one count as lost."""
    failed = SourceRecord(name="SYSTEM", status=SourceStatus.OPEN_FAILED)
    essential = SourceRecord(
        name="SOFTWARE", status=SourceStatus.NOT_COLLECTED, essential=True
    )
    report = ScanReport(
        inventory=(
            SourceRecord(name="SAM", status=SourceStatus.NOT_COLLECTED),
            failed,
            SourceRecord(name="SECURITY", status=SourceStatus.OPENED),
            essential,
        )
    )

    assert report.lost_sources == (failed, essential)


@pytest.mark.parametrize(
    ("mitre_id", "page"),
    [
        ("T1053", "https://attack.mitre.org/techniques/T1053/"),
        ("T1547.001", "https://attack.mitre.org/techniques/T1547/001/"),
    ],
)
def test_reference_links_lead_with_the_technique_page(mitre_id: str, page: str) -> None:
    """A sub-technique links to its own page, then the check's further reading."""
    definition: CheckDefinition[str] = CheckDefinition(
        id="demo",
        technique="Demo",
        mitre_id=mitre_id,
        description="A demo check.",
        references=(_WRITEUP,),
    )

    assert definition.reference_links == (page, _WRITEUP)


@pytest.mark.parametrize(
    ("rule", "finding", "expected"),
    [
        pytest.param(
            _rule(),
            Finding(value="anything", path="anywhere"),
            MatchResult.NONE,
            id="a rule with no condition matches nothing",
        ),
        pytest.param(
            _rule(value_matches=r"^explorer\.exe$"),
            Finding(value="explorer.exe"),
            MatchResult.FULL,
            id="anchored value",
        ),
        pytest.param(
            _rule(value_matches=r"^explorer\.exe$"),
            Finding(value="notepad.exe"),
            MatchResult.NONE,
            id="anchored value, other value",
        ),
        pytest.param(
            _rule(value_matches=r"system32"),
            Finding(value="C:\\Windows\\system32\\foo.exe"),
            MatchResult.FULL,
            id="unanchored value is searched for anywhere",
        ),
        pytest.param(
            _rule(value_matches=r"system32"),
            Finding(value="C:\\Windows\\SysWOW64\\foo.exe"),
            MatchResult.NONE,
            id="unanchored value, absent",
        ),
        pytest.param(
            _rule(path_matches=_ANCHORED_RUN),
            Finding(path=_RUN),
            MatchResult.FULL,
            id="anchored path",
        ),
        pytest.param(
            _rule(path_matches=_ANCHORED_RUN),
            Finding(path=f"{_RUN}Once"),
            MatchResult.NONE,
            id="anchored path leaves out a longer key",
        ),
        pytest.param(
            _rule(path_matches=r"Run"),
            Finding(path=f"{_RUN}Once"),
            MatchResult.FULL,
            id="unanchored path covers a family of keys",
        ),
        pytest.param(
            _rule(path_matches=r"Run"),
            Finding(path="HKLM\\Software\\Services"),
            MatchResult.NONE,
            id="unanchored path, absent",
        ),
        pytest.param(
            _rule(value_matches=r"^explorer\.exe$", path_matches=r"Winlogon"),
            Finding(
                value="explorer.exe",
                path="HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
            ),
            MatchResult.FULL,
            id="value and path both hold",
        ),
        pytest.param(
            _rule(value_matches=r"^explorer\.exe$", path_matches=r"Winlogon"),
            Finding(
                value="notepad.exe",
                path="HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
            ),
            MatchResult.NONE,
            id="value fails beside a matching path",
        ),
        pytest.param(
            _rule(value_matches=r"^explorer\.exe$", path_matches=r"Winlogon"),
            Finding(value="explorer.exe", path=_RUN),
            MatchResult.NONE,
            id="path fails beside a matching value",
        ),
        pytest.param(
            _rule(hash="abc123"),
            Finding(sha256="ABC123"),
            MatchResult.FULL,
            id="hash compares case-insensitively",
        ),
        pytest.param(
            _rule(hash="abc123"),
            Finding(sha256="def456"),
            MatchResult.NONE,
            id="other hash",
        ),
        pytest.param(
            _rule(value_matches=r"explorer", hash="abc123"),
            Finding(value="explorer.exe", sha256="def456"),
            MatchResult.NONE,
            id="hash fails beside a matching value",
        ),
        pytest.param(
            _rule(signer="Microsoft Corporation"),
            Finding(signer="MICROSOFT CORPORATION"),
            MatchResult.FULL,
            id="signer compares case-insensitively",
        ),
        pytest.param(
            _rule(signer="Microsoft"),
            Finding(signer="Microsoft Windows Publisher"),
            MatchResult.FULL,
            id="signer is a substring of the subject",
        ),
        pytest.param(
            _rule(signer="Microsoft"),
            Finding(signer=""),
            MatchResult.NONE,
            id="signer alone, file unsigned",
        ),
        pytest.param(
            _rule(signer="Microsoft"),
            Finding(signer="Evil Corp"),
            MatchResult.NONE,
            id="signer alone, other signer",
        ),
        pytest.param(
            _rule(value_matches=r"explorer\.exe", signer="Microsoft"),
            Finding(value="explorer.exe", signer="Microsoft Windows"),
            MatchResult.FULL,
            id="value and signer both hold",
        ),
        pytest.param(
            _rule(value_matches=r"explorer\.exe", signer="Microsoft"),
            Finding(value="explorer.exe", signer=""),
            MatchResult.PARTIAL,
            id="value holds, file unsigned",
        ),
        pytest.param(
            _rule(value_matches=r"explorer\.exe", signer="Microsoft"),
            Finding(value="explorer.exe", signer="Evil Corp"),
            MatchResult.PARTIAL,
            id="value holds, other signer",
        ),
        pytest.param(
            _rule(hash="abc123", signer="Microsoft"),
            Finding(sha256="abc123", signer=""),
            MatchResult.PARTIAL,
            id="hash holds, file unsigned",
        ),
        pytest.param(
            _rule(path_matches=r"Winlogon", signer="Microsoft"),
            Finding(path=_RUN, signer="Microsoft Windows"),
            MatchResult.NONE,
            id="matching signer beside a failed path",
        ),
    ],
)
def test_rule_match_needs_every_hard_condition_and_grades_the_signer(
    rule: FilterRule, finding: Finding, expected: MatchResult
) -> None:
    """Every hard condition must hold; a failed signer beside them leaves PARTIAL."""
    assert rule.match_result(finding) is expected


@pytest.mark.parametrize(
    ("command", "expected"),
    [(None, "evil.exe --run"), ("", ""), ("cmd.exe /c x.bat", "cmd.exe /c x.bat")],
    ids=["no command", "empty command", "own command"],
)
def test_command_line_is_the_command_or_the_value_without_one(
    command: str | None, expected: str
) -> None:
    """A finding without a command runs its value, one with a command runs that."""
    finding = Finding(value="evil.exe --run", command=command)

    assert finding.command_line == expected
