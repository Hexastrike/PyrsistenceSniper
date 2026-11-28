"""Tests for the base class of the Windows checks: findings, folders and files."""

from __future__ import annotations

from pathlib import Path, PureWindowsPath

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckDefinition,
    CheckFailure,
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
_STARTUP = r"ProgramData\Startup"
_CHECK_ID = "stub_run_key"
_TECHNIQUE = "Stub Run Key"
_MITRE_ID = "T1547.001"
_DESCRIPTION = "Programs listed here start at logon."
_REFERENCE = "https://example.com/run-keys"


class _RunKeyCheck(WindowsPlugin):
    """A declarative check: one machine target and one per-user target."""

    definition = CheckDefinition(
        id=_CHECK_ID,
        technique=_TECHNIQUE,
        mitre_id=_MITRE_ID,
        description=_DESCRIPTION,
        targets=(
            RegistryTarget(path=rf"SOFTWARE\{_RUN}", scope=HiveScope.HKLM),
            RegistryTarget(
                path=rf"Software\{_RUN}", values="Evil", scope=HiveScope.HKU
            ),
        ),
        references=(_REFERENCE,),
    )


class _NoTargetCheck(WindowsPlugin):
    """A check that declares nothing for the engine to read."""

    definition = CheckDefinition(
        id="stub_no_target",
        technique="Stub",
        mitre_id="T1547",
        description=_DESCRIPTION,
    )


def _finding(
    path: str, value: str, access: AccessLevel, resolve_target: str = ""
) -> Finding:
    """Return the finding the run key stub reports for one value."""
    return Finding(
        path=path,
        value=value,
        technique=_TECHNIQUE,
        mitre_id=_MITRE_ID,
        description=_DESCRIPTION,
        access_gained=access,
        hostname="TESTHOST",
        check_id=_CHECK_ID,
        references=(
            "https://attack.mitre.org/techniques/T1547/001/",
            _REFERENCE,
        ),
        resolve_target=resolve_target,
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
    """Files come in name order, leaving out the shell's desktop.ini and subfolders."""
    plugin = make_plugin(_RunKeyCheck, tmp_path)
    setup_filesystem(
        plugin,
        {
            rf"{_STARTUP}\b.lnk": b"b",
            rf"{_STARTUP}\A.exe": b"a",
            rf"{_STARTUP}\Desktop.INI": b"[.ShellClassInfo]",
            rf"{_STARTUP}\nested\c.exe": b"c",
        },
    )
    folder = tmp_path / PureWindowsPath(_STARTUP)

    assert plugin._folder_files(folder, limit=10) == [
        folder / "A.exe",
        folder / "b.lnk",
    ]
    assert ledger.failures() == ()


@pytest.mark.parametrize(
    "name",
    [
        pytest.param("des\N{KELVIN SIGN}top.ini", id="kelvin_sign"),
        pytest.param("de\N{LATIN SMALL LETTER LONG S}ktop.ini", id="long_s"),
    ],
)
def test_folder_files_lists_a_file_ntfs_stores_apart_from_desktop_ini(
    tmp_path: Path, name: str
) -> None:
    """A file that NTFS stores apart from desktop.ini is listed."""
    plugin = make_plugin(_RunKeyCheck, tmp_path)
    setup_filesystem(plugin, {rf"{_STARTUP}\{name}": b"payload"})
    folder = tmp_path / PureWindowsPath(_STARTUP)

    assert plugin._folder_files(folder, limit=10) == [folder / name]


@pytest.mark.parametrize("folder", [None, Path("absent")], ids=["none", "missing"])
def test_folder_files_of_no_folder_is_empty(
    tmp_path: Path, folder: Path | None
) -> None:
    """A folder that is absent or unresolved yields no file and costs no coverage."""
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
                    check_id=_CHECK_ID,
                    artifact=_STARTUP,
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
            rf"{_STARTUP}\c.exe": b"c",
            rf"{_STARTUP}\a.exe": b"a",
            rf"{_STARTUP}\b.exe": b"b",
            rf"{_STARTUP}\desktop.ini": b"",
        },
    )
    folder = tmp_path / PureWindowsPath(_STARTUP)

    assert plugin._folder_files(folder, limit) == [folder / name for name in examined]
    assert ledger.failures() == failures


def test_file_findings_report_a_file_once_whatever_its_ascii_case(
    tmp_path: Path,
) -> None:
    """A file reached by two routes is one finding, resolved as the file itself."""
    plugin = make_plugin(_RunKeyCheck, tmp_path)
    artifacts = [
        r"Users\alice\Startup\evil.lnk",
        rf"{_STARTUP}\tool.exe",
        r"USERS\ALICE\STARTUP\EVIL.LNK",
    ]

    assert plugin._file_findings(artifacts, AccessLevel.USER) == [
        _finding(artifact, artifact, AccessLevel.USER, resolve_target=artifact)
        for artifact in artifacts[:2]
    ]


@pytest.mark.parametrize(
    ("name", "twin"),
    [
        pytest.param("file.dotm", "\N{LATIN SMALL LIGATURE FI}le.dotm", id="ligature"),
        pytest.param(
            "strasse.dotm", "stra\N{LATIN SMALL LETTER SHARP S}e.dotm", id="sharp_s"
        ),
        pytest.param(
            "\N{GREEK SMALL LETTER SIGMA}.dotm",
            "\N{GREEK SMALL LETTER FINAL SIGMA}.dotm",
            id="final_sigma",
        ),
        pytest.param(
            "\N{LATIN SMALL LETTER DZ WITH CARON}.dotm",
            "\N{LATIN CAPITAL LETTER D WITH SMALL LETTER Z WITH CARON}.dotm",
            id="titlecase_digraph",
        ),
        pytest.param("kit.dotm", "\N{KELVIN SIGN}it.dotm", id="kelvin_sign"),
        pytest.param("solo.dotm", "\N{LATIN SMALL LETTER LONG S}olo.dotm", id="long_s"),
    ],
)
def test_file_findings_report_two_names_ntfs_stores_as_two_files(
    tmp_path: Path, name: str, twin: str
) -> None:
    """Two names that NTFS stores as two files yield two findings."""
    plugin = make_plugin(_RunKeyCheck, tmp_path)
    startup = r"Users\alice\AppData\Roaming\Microsoft\Word\STARTUP"
    artifacts = [rf"{startup}\{name}", rf"{startup}\{twin}"]

    assert plugin._file_findings(artifacts, AccessLevel.USER) == [
        _finding(artifact, artifact, AccessLevel.USER, resolve_target=artifact)
        for artifact in artifacts
    ]
