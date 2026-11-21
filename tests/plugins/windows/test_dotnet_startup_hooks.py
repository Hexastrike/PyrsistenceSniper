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

_MACHINE_KEY = r"ControlSet001\Control\Session Manager\Environment"
_MACHINE_PATH = (
    r"HKLM\SYSTEM\ControlSet001\Control\Session Manager\Environment"
    r"\DOTNET_STARTUP_HOOKS"
)
_USER_KEY = "Environment"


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
                values={"DOTNET_STARTUP_HOOKS": r"C:\sys.dll", "OS": "Windows_NT"}
            ),
            _USER_KEY: make_node(
                values={"DOTNET_STARTUP_HOOKS": r"C:\user.dll", "TEMP": r"C:\Temp"}
            ),
        },
    )

    assert _rows(plugin.run()) == [
        (_MACHINE_PATH, r"C:\sys.dll", AccessLevel.SYSTEM),
        (
            r"HKU\alice\Environment\DOTNET_STARTUP_HOOKS",
            r"C:\user.dll",
            AccessLevel.USER,
        ),
    ]


def test_multi_string_value_is_one_finding_per_assembly(tmp_path: Path) -> None:
    """A list stored as REG_MULTI_SZ yields one finding per string."""
    plugin = _plugin_reading(
        tmp_path,
        {
            _MACHINE_KEY: make_node(
                values={"DOTNET_STARTUP_HOOKS": [r"C:\a.dll", r"C:\b.dll"]}
            )
        },
    )

    assert _rows(plugin.run()) == [
        (_MACHINE_PATH, r"C:\a.dll", AccessLevel.SYSTEM),
        (_MACHINE_PATH, r"C:\b.dll", AccessLevel.SYSTEM),
    ]


def test_binary_value_is_reported_as_hex(tmp_path: Path) -> None:
    """A value of the wrong type is still shown, as bytes an analyst can read."""
    plugin = _plugin_reading(
        tmp_path, {_MACHINE_KEY: make_node(values={"DOTNET_STARTUP_HOOKS": b"\x01ab"})}
    )

    assert _rows(plugin.run()) == [(_MACHINE_PATH, "01 61 62", AccessLevel.SYSTEM)]


def test_blank_value_is_not_reported(tmp_path: Path) -> None:
    """A variable set to nothing loads no assembly and yields no row."""
    plugin = _plugin_reading(
        tmp_path, {_USER_KEY: make_node(values={"DOTNET_STARTUP_HOOKS": ""})}
    )

    assert plugin.run() == []
