"""Tests for the base class of the Windows checks: findings, folders and files."""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckDefinition,
    CheckFailure,
    FileWriteTime,
    Finding,
)
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget

from .conftest import (
    make_node,
    make_plugin,
    make_user_profiles,
    setup_filesystem,
    setup_keys,
)

_RUN = r"Microsoft\Windows\CurrentVersion\Run"
_DESCRIPTION = "Programs listed here start at logon."
_REFERENCES = (
    "https://attack.mitre.org/techniques/T1547/001/",
    "https://example.com/run-keys",
)


class _RunKeyCheck(WindowsPlugin):
    """A declarative check: one machine target and one per-user target."""

    definition = CheckDefinition(
        id="stub_run_key",
        technique="Stub Run Key",
        mitre_id="T1547.001",
        description=_DESCRIPTION,
        targets=(
            RegistryTarget(path=rf"SOFTWARE\{_RUN}", scope=HiveScope.HKLM),
            RegistryTarget(
                path=rf"Software\{_RUN}", values="Evil", scope=HiveScope.HKU
            ),
        ),
        references=("https://example.com/run-keys",),
    )


class _NoTargetCheck(WindowsPlugin):
    """A check that declares nothing for the engine to read."""

    definition = CheckDefinition(
        id="stub_no_target",
        technique="Stub",
        mitre_id="T1547",
        description=_DESCRIPTION,
    )


def _finding(path: str, value: str, access: AccessLevel, **fields: object) -> Finding:
    """Return the finding the run key stub reports for one value."""
    return Finding(
        path=path,
        value=value,
        technique="Stub Run Key",
        mitre_id="T1547.001",
        description=_DESCRIPTION,
        access_gained=access,
        hostname="TESTHOST",
        check_id="stub_run_key",
        references=_REFERENCES,
        **fields,  # type: ignore[arg-type]
    )


def test_make_finding_carries_the_check_metadata_and_the_hostname(
    tmp_path: Path,
) -> None:
    """A finding inherits what the definition states and what the context knows."""
    plugin = make_plugin(_RunKeyCheck, tmp_path)

    finding = plugin.make_finding(
        path=rf"HKLM\SOFTWARE\{_RUN}\Evil", value="evil.exe", access=AccessLevel.SYSTEM
    )

    assert finding == _finding(
        rf"HKLM\SOFTWARE\{_RUN}\Evil", "evil.exe", AccessLevel.SYSTEM
    )
    assert finding.command is None


def test_make_finding_passes_on_what_a_check_states_about_one_finding(
    tmp_path: Path,
) -> None:
    """A check can describe, name the command of, and date one finding itself."""
    plugin = make_plugin(_RunKeyCheck, tmp_path)
    evidence = (FileWriteTime(path=r"Windows\System32\Tasks\Evil"),)

    finding = plugin.make_finding(
        path=r"Windows\System32\Tasks\Evil",
        value="Evil (display name)",
        access=AccessLevel.USER,
        description="Runs at every logon of alice.",
        command=r"C:\Temp\evil.exe -x",
        resolve_target=r"Windows\System32\Tasks\Evil",
        time_evidence=evidence,
    )

    assert finding == dataclasses.replace(
        _finding(
            r"Windows\System32\Tasks\Evil", "Evil (display name)", AccessLevel.USER
        ),
        description="Runs at every logon of alice.",
        command=r"C:\Temp\evil.exe -x",
        resolve_target=r"Windows\System32\Tasks\Evil",
        time_evidence=evidence,
    )


def test_run_reports_every_value_the_declared_targets_select(tmp_path: Path) -> None:
    """Each hit of the engine becomes one finding of the check, in target order."""
    plugin = make_plugin(
        _RunKeyCheck, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin,
        {
            _RUN: make_node(values={"Updater": "updater.exe", "Evil": "machine.exe"}),
            rf"Software\{_RUN}": make_node(values={"Evil": "user.exe", "Other": "x"}),
        },
    )

    assert plugin.run() == [
        _finding(rf"HKLM\SOFTWARE\{_RUN}\Updater", "updater.exe", AccessLevel.SYSTEM),
        _finding(rf"HKLM\SOFTWARE\{_RUN}\Evil", "machine.exe", AccessLevel.SYSTEM),
        _finding(rf"HKU\alice\Software\{_RUN}\Evil", "user.exe", AccessLevel.USER),
    ]


def test_run_reports_nothing_without_a_matching_key_or_a_target(tmp_path: Path) -> None:
    """A hive that lacks the keys, and a check that declares none, are both clean."""
    declarative = make_plugin(
        _RunKeyCheck, tmp_path, user_profiles=make_user_profiles()
    )
    setup_keys(declarative, {r"Some\Other\Key": make_node(values={"Evil": "evil.exe"})})
    undeclared = make_plugin(_NoTargetCheck, tmp_path)
    setup_keys(undeclared, {_RUN: make_node(values={"Evil": "evil.exe"})})

    assert declarative.run() == []
    assert undeclared.run() == []


def test_folder_files_lists_the_files_of_a_folder_by_name(tmp_path: Path) -> None:
    """Files come in name order; the shell's own desktop.ini and folders do not."""
    plugin = make_plugin(_RunKeyCheck, tmp_path)
    setup_filesystem(
        plugin,
        {
            r"ProgramData\Startup\b.lnk": b"b",
            r"ProgramData\Startup\A.exe": b"a",
            r"ProgramData\Startup\Desktop.INI": b"[.ShellClassInfo]",
            r"ProgramData\Startup\nested\c.exe": b"c",
        },
    )
    folder = tmp_path / "ProgramData" / "Startup"

    assert plugin._folder_files(folder, limit=10) == [
        folder / "A.exe",
        folder / "b.lnk",
    ]
    assert ledger.failures() == ()


@pytest.mark.parametrize("folder", [None, Path("absent")], ids=["none", "missing"])
def test_folder_files_of_no_folder_is_empty(
    tmp_path: Path, folder: Path | None
) -> None:
    """A folder the image does not hold lists as empty and costs no coverage."""
    plugin = make_plugin(_RunKeyCheck, tmp_path)
    target = None if folder is None else tmp_path / folder

    assert plugin._folder_files(target, limit=10) == []
    assert ledger.failures() == ()


@pytest.mark.parametrize(
    ("limit", "examined", "failures"),
    [
        pytest.param(3, ["a.exe", "b.exe", "c.exe"], (), id="at_the_limit"),
        pytest.param(
            2,
            ["a.exe", "b.exe"],
            (
                CheckFailure(
                    check_id="stub_run_key",
                    artifact=r"ProgramData\Startup",
                    error=(
                        "folder holds 3 files, only the first 2 were examined; "
                        "a folder this large is itself an anomaly"
                    ),
                ),
            ),
            id="past_the_limit",
        ),
    ],
)
def test_folder_files_examines_a_folder_to_a_limit_and_records_the_rest(
    tmp_path: Path, limit: int, examined: list[str], failures: tuple[CheckFailure, ...]
) -> None:
    """A folder of attacker-chosen size is read to a bound, and the cut is reported."""
    plugin = make_plugin(_RunKeyCheck, tmp_path)
    setup_filesystem(
        plugin,
        {
            r"ProgramData\Startup\c.exe": b"c",
            r"ProgramData\Startup\a.exe": b"a",
            r"ProgramData\Startup\b.exe": b"b",
            r"ProgramData\Startup\desktop.ini": b"",
        },
    )
    folder = tmp_path / "ProgramData" / "Startup"

    assert plugin._folder_files(folder, limit) == [folder / name for name in examined]
    assert ledger.failures() == failures


def test_file_findings_report_each_file_once_however_it_is_spelled(
    tmp_path: Path,
) -> None:
    """A file reached by two routes is one finding, resolved as the file itself."""
    plugin = make_plugin(_RunKeyCheck, tmp_path)
    artifacts = [
        r"Users\alice\Startup\evil.lnk",
        r"ProgramData\Startup\tool.exe",
        r"USERS\ALICE\STARTUP\EVIL.LNK",
    ]

    assert plugin._file_findings(artifacts, AccessLevel.USER) == [
        _finding(artifact, artifact, AccessLevel.USER, resolve_target=artifact)
        for artifact in artifacts[:2]
    ]
