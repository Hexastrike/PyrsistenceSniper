"""Tests for the base class of the Linux checks: declared files and file reads."""

from __future__ import annotations

from pathlib import Path

from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckDefinition,
    FileWriteTime,
    Finding,
)
from pyrsistencesniper.linux.engine import FileTarget
from pyrsistencesniper.plugins.linux.base import LinuxPlugin

from .conftest import linux_context
from .trees import linked_context

_CHECK_ID = "stub_startup_file"
_TECHNIQUE = "Stub Startup File"
_MITRE_ID = "T1546.004"
_DESCRIPTION = "A shell reads this file when an account logs in."
_SNIPPET = "etc/profile.d/planted.sh"
_IMPLANT = "opt/implant.sh"
_STARTUP = "/opt/implant &\n"
_LIMIT = len(_STARTUP)


class _StartupFileCheck(LinuxPlugin):
    """A declarative check: the files of a system folder and one file per home."""

    definition = CheckDefinition(
        id=_CHECK_ID,
        technique=_TECHNIQUE,
        mitre_id=_MITRE_ID,
        description=_DESCRIPTION,
        targets=(
            FileTarget(paths=("/etc/profile.d",)),
            FileTarget(paths=(".bashrc",), per_user=True),
        ),
    )


class _NoTargetCheck(LinuxPlugin):
    """A check that declares nothing for the engine to read."""

    definition = CheckDefinition(
        id="stub_no_target",
        technique="Stub",
        mitre_id="T1546",
        description=_DESCRIPTION,
    )


def _finding(path: str, access: AccessLevel, resolved: str = "") -> Finding:
    """Return the finding the stub reports for a file and the path it resolves to."""
    target = resolved or path
    return Finding(
        path=path,
        value=target,
        technique=_TECHNIQUE,
        mitre_id=_MITRE_ID,
        description=_DESCRIPTION,
        access_gained=access,
        hostname="LAB",
        check_id=_CHECK_ID,
        references=("https://attack.mitre.org/techniques/T1546/004/",),
        resolve_target=target,
        time_evidence=(FileWriteTime(path=path),),
    )


def test_run_reports_every_file_the_declared_targets_select(tmp_path: Path) -> None:
    """A folder's files run as root, and a home's file as the account owning it."""
    context = linux_context(
        tmp_path,
        {
            _SNIPPET: _STARTUP,
            "root/.bashrc": _STARTUP,
            "home/alice/.bashrc": _STARTUP,
        },
    )

    assert _StartupFileCheck(context).run() == [
        _finding(f"/{_SNIPPET}", AccessLevel.ROOT),
        _finding("/root/.bashrc", AccessLevel.ROOT),
        _finding("/home/alice/.bashrc", AccessLevel.USER),
    ]


def test_run_reports_a_link_with_the_file_it_leads_to(tmp_path: Path) -> None:
    """A link is the finding's path; the file it leads to is its value and target."""
    context = linked_context(
        tmp_path, {_IMPLANT: _STARTUP}, {f"/{_SNIPPET}": f"/{_IMPLANT}"}
    )

    assert _StartupFileCheck(context).run() == [
        _finding(f"/{_SNIPPET}", AccessLevel.ROOT, resolved=f"/{_IMPLANT}")
    ]


def test_run_of_a_check_without_targets_reports_nothing(tmp_path: Path) -> None:
    """A check that declares no target reports nothing, whatever the tree holds."""
    context = linux_context(tmp_path, {_SNIPPET: _STARTUP})

    assert _NoTargetCheck(context).run() == []


def test_read_text_returns_a_file_within_the_limit_whole(tmp_path: Path) -> None:
    """A file of exactly the limit comes back whole, and the scan loses nothing."""
    context = linux_context(tmp_path, {_SNIPPET: _STARTUP})

    text = _StartupFileCheck(context)._read_text(f"/{_SNIPPET}", _LIMIT)

    assert text == _STARTUP
    assert ledger.failures() == ()


def test_read_text_records_a_file_past_the_limit_under_the_check(
    tmp_path: Path,
) -> None:
    """A file one byte past the limit yields no text and is recorded under the check."""
    context = linux_context(tmp_path, {_SNIPPET: _STARTUP})

    text = _StartupFileCheck(context)._read_text(f"/{_SNIPPET}", _LIMIT - 1)

    assert text == ""
    assert [(failure.check_id, failure.artifact) for failure in ledger.failures()] == [
        (_CHECK_ID, f"/{_SNIPPET}")
    ]


def test_read_text_of_an_absent_file_is_empty_and_unrecorded(tmp_path: Path) -> None:
    """A file the image lacks yields no text and costs the scan no coverage."""
    context = linux_context(tmp_path, {})

    text = _StartupFileCheck(context)._read_text(f"/{_SNIPPET}", _LIMIT)

    assert text == ""
    assert ledger.failures() == ()


def test_read_bytes_returns_a_file_within_the_limit_whole(tmp_path: Path) -> None:
    """A file of exactly the limit comes back as its bytes, and nothing is lost."""
    context = linux_context(tmp_path, {_SNIPPET: _STARTUP})

    content = _StartupFileCheck(context)._read_bytes(f"/{_SNIPPET}", _LIMIT)

    assert content == _STARTUP.encode()
    assert ledger.failures() == ()


def test_read_bytes_records_a_file_past_the_limit_under_the_check(
    tmp_path: Path,
) -> None:
    """A file a byte past the limit yields no bytes and is recorded under its check."""
    context = linux_context(tmp_path, {_SNIPPET: _STARTUP})

    content = _StartupFileCheck(context)._read_bytes(f"/{_SNIPPET}", _LIMIT - 1)

    assert content == b""
    assert [(failure.check_id, failure.artifact) for failure in ledger.failures()] == [
        (_CHECK_ID, f"/{_SNIPPET}")
    ]
