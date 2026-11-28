"""Tests for the dotnet_startup_hooks check (T1574.012)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel, Finding
from pyrsistencesniper.plugins.windows.T1574.dotnet_startup_hooks import (
    DotNetStartupHooks,
)

from .conftest import make_node, make_plugin, make_user_profiles, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_VARIABLE = "DOTNET_STARTUP_HOOKS"
_MACHINE_KEY = r"ControlSet001\Control\Session Manager\Environment"
_MACHINE_PATH = rf"HKLM\SYSTEM\{_MACHINE_KEY}\{_VARIABLE}"
_USER_PATH = rf"HKU\alice\Environment\{_VARIABLE}"
_SERVICES_KEY = r"ControlSet001\Services"
_SERVICE_PATH = rf"HKLM\SYSTEM\{_SERVICES_KEY}\WebApp\Environment\{_VARIABLE}"


def _rows(findings: list[Finding]) -> list[tuple[str, str, AccessLevel]]:
    """Return what a report row shows of each finding, in the order reported."""
    return [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ]


def _plugin_reading(tmp_path: Path, keys: dict[str, object]) -> object:
    """Build the check for one user, alice, over hives answering these key paths."""
    plugin = make_plugin(
        DotNetStartupHooks, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(plugin, keys)
    return plugin


def test_machine_and_user_hooks_are_two_findings(tmp_path: Path) -> None:
    """A hook set in both scopes is two settings, each with its own access level."""
    plugin = _plugin_reading(
        tmp_path,
        {
            _MACHINE_KEY: make_node(
                values={_VARIABLE: r"C:\sys.dll", "OS": "Windows_NT"}
            ),
            "Environment": make_node(
                values={_VARIABLE: r"C:\user.dll", "TEMP": r"C:\Temp"}
            ),
        },
    )

    assert _rows(plugin.run()) == [
        (_MACHINE_PATH, r"C:\sys.dll", AccessLevel.SYSTEM),
        (_USER_PATH, r"C:\user.dll", AccessLevel.USER),
    ]


def test_each_assembly_of_a_semicolon_list_is_a_finding(tmp_path: Path) -> None:
    """The runtime splits the variable at each semicolon and loads every assembly."""
    plugin = _plugin_reading(
        tmp_path,
        {_MACHINE_KEY: make_node(values={_VARIABLE: r"C:\hooks\a.dll;C:\hooks\b.dll"})},
    )

    assert _rows(plugin.run()) == [
        (_MACHINE_PATH, r"C:\hooks\a.dll", AccessLevel.SYSTEM),
        (_MACHINE_PATH, r"C:\hooks\b.dll", AccessLevel.SYSTEM),
    ]


def test_empty_and_blank_list_entries_are_left_out(tmp_path: Path) -> None:
    """An entry holding nothing loads no assembly, so stray semicolons add no row."""
    plugin = _plugin_reading(
        tmp_path, {"Environment": make_node(values={_VARIABLE: r";C:\hook.dll;; ;"})}
    )

    assert _rows(plugin.run()) == [(_USER_PATH, r"C:\hook.dll", AccessLevel.USER)]


def test_multi_string_value_is_one_finding_per_assembly(tmp_path: Path) -> None:
    """A list stored as REG_MULTI_SZ yields one finding per string."""
    plugin = _plugin_reading(
        tmp_path,
        {_MACHINE_KEY: make_node(values={_VARIABLE: [r"C:\a.dll", r"C:\b.dll"]})},
    )

    assert _rows(plugin.run()) == [
        (_MACHINE_PATH, r"C:\a.dll", AccessLevel.SYSTEM),
        (_MACHINE_PATH, r"C:\b.dll", AccessLevel.SYSTEM),
    ]


def test_binary_value_is_reported_as_hex(tmp_path: Path) -> None:
    """A value of the wrong type is still shown, as bytes an analyst can read."""
    plugin = _plugin_reading(
        tmp_path, {_MACHINE_KEY: make_node(values={_VARIABLE: b"\x01ab"})}
    )

    assert _rows(plugin.run()) == [(_MACHINE_PATH, "01 61 62", AccessLevel.SYSTEM)]


def test_blank_value_yields_no_row(tmp_path: Path) -> None:
    """A variable set to nothing loads no assembly and yields no row."""
    plugin = _plugin_reading(
        tmp_path, {"Environment": make_node(values={_VARIABLE: ""})}
    )

    assert plugin.run() == []


def test_hooks_of_a_service_environment_block_are_one_row_each(tmp_path: Path) -> None:
    """The SCM hands a service its own Environment, so its hooks load into it."""
    service = make_node(
        values={
            "Environment": [
                r"TEMP=C:\Temp",
                r"dotnet_startup_hooks=C:\x\hook.dll;;C:\x\second.dll",
            ]
        }
    )
    plugin = _plugin_reading(
        tmp_path, {_SERVICES_KEY: make_node(children={"WebApp": service})}
    )

    assert _rows(plugin.run()) == [
        (_SERVICE_PATH, r"C:\x\hook.dll", AccessLevel.SYSTEM),
        (_SERVICE_PATH, r"C:\x\second.dll", AccessLevel.SYSTEM),
    ]


def test_service_hook_name_padded_with_spaces_sets_another_variable(
    tmp_path: Path,
) -> None:
    """Windows takes a name as stored, so a padded name hides no later real hook."""
    service = make_node(
        values={
            "Environment": [
                r"DOTNET_STARTUP_HOOKS =C:\decoy.dll",
                r"DOTNET_STARTUP_HOOKS=C:\x\hook.dll",
            ]
        }
    )
    plugin = _plugin_reading(
        tmp_path, {_SERVICES_KEY: make_node(children={"WebApp": service})}
    )

    assert _rows(plugin.run()) == [
        (_SERVICE_PATH, r"C:\x\hook.dll", AccessLevel.SYSTEM)
    ]
