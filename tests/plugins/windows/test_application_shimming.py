"""Tests for the installed_sdb and shim_custom checks (T1546.011)."""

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

    from pyrsistencesniper.windows.registry import RegistryNode

_APPCOMPAT = r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags"
_INSTALLED = rf"{_APPCOMPAT}\InstalledSDB"
_CUSTOM = rf"{_APPCOMPAT}\Custom"
_GUID = "{22221111-1111-1111-1111-111111111111}"
_OTHER_GUID = "{33334444-0000-0000-0000-000000000000}"
_DATABASE = rf"C:\Windows\AppPatch\Custom\Custom64\{_GUID}.sdb"
_CUSTOM_PATH = rf"HKLM\SOFTWARE\{_CUSTOM}"
_INSTALL_TIME = 134327746937490872


def _installed(guid: str, database_path: str) -> RegistryNode:
    """Build the InstalledSDB key registering one database file."""
    entry = make_node(name=guid, values={"DatabasePath": database_path})
    return make_node(children={guid: entry})


def _bound(executable: str, values: dict[str, object]) -> RegistryNode:
    """Build the Custom key binding one executable name to the given values."""
    return make_node(children={executable: make_node(name=executable, values=values)})


def test_installed_sdb_reports_the_database_path(tmp_path: Path) -> None:
    """A registered custom database is reported by the path it was installed to."""
    plugin = make_plugin(InstalledSdb, tmp_path)
    setup_keys(plugin, {_INSTALLED: _installed(_GUID, _DATABASE)})

    findings = plugin.run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (
            rf"HKLM\SOFTWARE\{_INSTALLED}\{_GUID}\DatabasePath",
            _DATABASE,
            AccessLevel.SYSTEM,
        )
    ]


def test_installed_sdb_entry_without_a_path_is_skipped(tmp_path: Path) -> None:
    """A subkey carrying no DatabasePath yields no row."""
    entry = make_node(name=_GUID, values={"DatabaseType": "65536"})
    plugin = make_plugin(InstalledSdb, tmp_path)
    setup_keys(plugin, {_INSTALLED: make_node(children={_GUID: entry})})

    assert plugin.run() == []


def test_installed_sdb_absent_key_yields_no_row(tmp_path: Path) -> None:
    """A host with no custom databases yields no row."""
    plugin = make_plugin(InstalledSdb, tmp_path)
    setup_keys(plugin, {_APPCOMPAT: make_node()})

    assert plugin.run() == []


def test_custom_reports_the_database_under_the_executable_it_is_bound_to(
    tmp_path: Path,
) -> None:
    """The path names the executable and the binding, the value names the database."""
    plugin = make_plugin(ShimCustom, tmp_path)
    setup_keys(plugin, {_CUSTOM: _bound("evil.exe", {f"{_GUID}.sdb": _INSTALL_TIME})})

    findings = plugin.run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (rf"{_CUSTOM_PATH}\evil.exe\{_GUID}.sdb", f"{_GUID}.sdb", AccessLevel.SYSTEM)
    ]


def test_custom_description_says_the_database_applies_shims(tmp_path: Path) -> None:
    """The description says a bound .sdb applies its shims as the executable starts."""
    plugin = make_plugin(ShimCustom, tmp_path)
    setup_keys(plugin, {_CUSTOM: _bound("evil.exe", {f"{_GUID}.sdb": _INSTALL_TIME})})

    (finding,) = plugin.run()

    assert "a .sdb whose shims apply when that executable starts" in finding.description


def test_custom_gives_two_databases_on_one_executable_distinct_paths(
    tmp_path: Path,
) -> None:
    """An executable bound to two databases yields two rows, one per database."""
    plugin = make_plugin(ShimCustom, tmp_path)
    bindings = {f"{_GUID}.sdb": 1, f"{_OTHER_GUID}.sdb": 2}
    setup_keys(plugin, {_CUSTOM: _bound("evil.exe", bindings)})

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"{_CUSTOM_PATH}\evil.exe\{_GUID}.sdb", f"{_GUID}.sdb"),
        (rf"{_CUSTOM_PATH}\evil.exe\{_OTHER_GUID}.sdb", f"{_OTHER_GUID}.sdb"),
    ]


def test_custom_resolves_the_registered_database_file(tmp_path: Path) -> None:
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
    """A binding whose database InstalledSDB lacks names no file to inspect."""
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


def test_custom_skips_values_naming_no_database(tmp_path: Path) -> None:
    """A value whose name lacks the .sdb extension binds no shim database."""
    plugin = make_plugin(ShimCustom, tmp_path)
    setup_keys(plugin, {_CUSTOM: _bound("evil.exe", {"SomeOtherValue": "1"})})

    assert plugin.run() == []


def test_custom_absent_key_yields_no_row(tmp_path: Path) -> None:
    """A host with no custom shim bindings yields no row."""
    plugin = make_plugin(ShimCustom, tmp_path)
    setup_keys(plugin, {_APPCOMPAT: make_node()})

    assert plugin.run() == []
