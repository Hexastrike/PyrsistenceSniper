"""Tests for the application shimming checks InstalledSdb and ShimCustom."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1546.application_shimming import (
    InstalledSdb,
    ShimCustom,
)

from .conftest import make_node, make_plugin, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_APPCOMPAT = r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags"
_INSTALLED = rf"{_APPCOMPAT}\InstalledSDB"
_CUSTOM = rf"{_APPCOMPAT}\Custom"
_GUID = "{22221111-1111-1111-1111-111111111111}"
_OTHER_GUID = "{33334444-0000-0000-0000-000000000000}"
_DATABASE = rf"C:\Windows\AppPatch\CustomSDB\{_GUID}.sdb"
_CUSTOM_PATH = rf"HKLM\SOFTWARE\{_CUSTOM}"


def _installed(guid: str, database_path: str) -> object:
    """Build the InstalledSDB key registering one database file."""
    entry = make_node(name=guid, values={"DatabasePath": database_path})
    return make_node(children={guid: entry})


def _bound(executable: str, values: dict[str, object]) -> object:
    """Build the Custom key binding one executable name to the given values."""
    return make_node(children={executable: make_node(name=executable, values=values)})


def test_installed_sdb_reports_the_database_path(tmp_path: Path) -> None:
    """A registered custom database is reported by the path it was installed to."""
    plugin = make_plugin(InstalledSdb, tmp_path)
    setup_keys(plugin, {_INSTALLED: _installed(_GUID, _DATABASE)})

    findings = plugin.run()

    assert len(findings) == 1
    assert findings[0].path == rf"HKLM\SOFTWARE\{_INSTALLED}\{_GUID}\DatabasePath"
    assert findings[0].value == _DATABASE
    assert findings[0].access_gained is AccessLevel.SYSTEM


def test_installed_sdb_entry_without_a_path_is_skipped(tmp_path: Path) -> None:
    """A subkey carrying no DatabasePath yields no finding."""
    entry = make_node(name=_GUID, values={"DatabaseType": "65536"})
    plugin = make_plugin(InstalledSdb, tmp_path)
    setup_keys(plugin, {_INSTALLED: make_node(children={_GUID: entry})})

    assert plugin.run() == []


def test_installed_sdb_absent_key_is_quiet(tmp_path: Path) -> None:
    """A host with no custom databases produces nothing."""
    plugin = make_plugin(InstalledSdb, tmp_path)
    setup_keys(plugin, {_APPCOMPAT: make_node()})

    assert plugin.run() == []


def test_custom_reports_the_database_under_the_executable_it_is_bound_to(
    tmp_path: Path,
) -> None:
    """The path names the executable and the binding, the value names the database."""
    plugin = make_plugin(ShimCustom, tmp_path)
    setup_keys(
        plugin, {_CUSTOM: _bound("evil.exe", {f"{_GUID}.sdb": 134327746937490872})}
    )

    findings = plugin.run()

    assert len(findings) == 1
    assert findings[0].path == rf"{_CUSTOM_PATH}\evil.exe\{_GUID}.sdb"
    assert findings[0].value == f"{_GUID}.sdb"
    assert findings[0].access_gained is AccessLevel.SYSTEM


def test_custom_gives_two_databases_on_one_executable_distinct_paths(
    tmp_path: Path,
) -> None:
    """An executable bound to two databases yields two rows that do not collide."""
    plugin = make_plugin(ShimCustom, tmp_path)
    bindings = {f"{_GUID}.sdb": 1, f"{_OTHER_GUID}.sdb": 2}
    setup_keys(plugin, {_CUSTOM: _bound("evil.exe", bindings)})

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"{_CUSTOM_PATH}\evil.exe\{_GUID}.sdb", f"{_GUID}.sdb"),
        (rf"{_CUSTOM_PATH}\evil.exe\{_OTHER_GUID}.sdb", f"{_OTHER_GUID}.sdb"),
    ]


def test_custom_resolves_the_database_file_and_not_the_shimmed_program(
    tmp_path: Path,
) -> None:
    """The file columns describe the .sdb InstalledSDB registers for the binding."""
    plugin = make_plugin(ShimCustom, tmp_path)
    setup_keys(
        plugin,
        {
            _CUSTOM: _bound("victim.exe", {f"{_GUID}.sdb": 1}),
            _INSTALLED: _installed(_GUID, _DATABASE),
        },
    )

    (finding,) = plugin.run()

    assert finding.resolve_target == _DATABASE
    assert finding.command == ""


def test_custom_binding_to_an_unregistered_database_resolves_no_file(
    tmp_path: Path,
) -> None:
    """A binding whose database was never installed names no file to inspect."""
    plugin = make_plugin(ShimCustom, tmp_path)
    setup_keys(
        plugin,
        {
            _CUSTOM: _bound("victim.exe", {f"{_GUID}.sdb": 1}),
            _INSTALLED: _installed(_OTHER_GUID, r"C:\other.sdb"),
        },
    )

    (finding,) = plugin.run()

    assert finding.resolve_target == ""
    assert finding.command == ""


def test_custom_ignores_values_that_are_not_databases(tmp_path: Path) -> None:
    """A value that does not name an .sdb is not reported as a shim binding."""
    plugin = make_plugin(ShimCustom, tmp_path)
    setup_keys(plugin, {_CUSTOM: _bound("evil.exe", {"SomeOtherValue": "1"})})

    assert plugin.run() == []


def test_custom_absent_key_is_quiet(tmp_path: Path) -> None:
    """A host with no custom shim bindings produces nothing."""
    plugin = make_plugin(ShimCustom, tmp_path)
    setup_keys(plugin, {_APPCOMPAT: make_node()})

    assert plugin.run() == []
