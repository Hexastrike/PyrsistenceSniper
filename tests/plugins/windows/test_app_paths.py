"""Tests for the App Paths check (T1546)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.plugins.windows.T1546.app_paths import AppPaths

from .conftest import (
    make_node,
    make_plugin,
    make_user_profiles,
    setup_keys,
    shipped_profile,
)

if TYPE_CHECKING:
    from pathlib import Path

    from pyrsistencesniper.windows.registry import RegistryNode

_APP_PATHS_KEY = r"Microsoft\Windows\CurrentVersion\App Paths"
_USER_APP_PATHS_KEY = rf"Software\{_APP_PATHS_KEY}"
_MACHINE_PATH = rf"HKLM\SOFTWARE\{_APP_PATHS_KEY}"
_USERNAME = "alice"
_USER_PATH = rf"HKU\{_USERNAME}\{_USER_APP_PATHS_KEY}"
_CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
_IMPLANT = r"%LOCALAPPDATA%\Temp\chrome.exe"
_MALWARE = r"C:\malware\evil.exe"


def _app_paths(entries: dict[str, dict[str, object]]) -> RegistryNode:
    """Build an App Paths key with one subkey per program name and its values."""
    return make_node(
        children={
            name: make_node(name=name, values=values)
            for name, values in entries.items()
        }
    )


def test_entry_is_reported_under_its_own_key(tmp_path: Path) -> None:
    """An entry's default value names the binary its bare program name launches."""
    plugin = make_plugin(AppPaths, tmp_path)
    setup_keys(
        plugin,
        {_APP_PATHS_KEY: _app_paths({"evil.exe": {"(Default)": _MALWARE}})},
    )

    findings = plugin.run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (rf"{_MACHINE_PATH}\evil.exe", _MALWARE, AccessLevel.SYSTEM)
    ]


def test_entry_without_default_value_yields_no_row(tmp_path: Path) -> None:
    """A subkey naming no executable launches nothing and yields no row."""
    plugin = make_plugin(AppPaths, tmp_path)
    setup_keys(
        plugin,
        {_APP_PATHS_KEY: _app_paths({"nodefault.exe": {"Path": r"C:\somewhere"}})},
    )

    assert plugin.run() == []


def test_missing_app_paths_key_yields_no_row(tmp_path: Path) -> None:
    """A SOFTWARE hive without an App Paths key maps no program names."""
    plugin = make_plugin(AppPaths, tmp_path)
    setup_keys(plugin, {r"Microsoft\Windows\CurrentVersion": make_node()})

    assert plugin.run() == []


def test_user_entry_is_reported_under_the_users_hive(tmp_path: Path) -> None:
    """A user's own App Paths entry, which the Shell reads first, is a user row."""
    plugin = make_plugin(
        AppPaths, tmp_path, user_profiles=make_user_profiles(_USERNAME)
    )
    setup_keys(
        plugin,
        {
            _APP_PATHS_KEY: _app_paths({"chrome.exe": {"(Default)": _CHROME}}),
            _USER_APP_PATHS_KEY: _app_paths({"chrome.exe": {"(Default)": _IMPLANT}}),
        },
    )

    findings = plugin.run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (rf"{_MACHINE_PATH}\chrome.exe", _CHROME, AccessLevel.SYSTEM),
        (rf"{_USER_PATH}\chrome.exe", _IMPLANT, AccessLevel.USER),
    ]


@pytest.mark.parametrize(
    "default",
    [
        pytest.param([r"C:\a.exe", r"C:\b.exe"], id="multi-string"),
        pytest.param(5, id="dword"),
    ],
)
def test_entry_with_a_non_string_default_yields_no_row(
    tmp_path: Path, default: object
) -> None:
    """The shell reads a default as REG_SZ, so a list or number launches nothing."""
    plugin = make_plugin(
        AppPaths, tmp_path, user_profiles=make_user_profiles(_USERNAME)
    )
    evil_entry = {"(Default)": default}
    setup_keys(
        plugin,
        {
            _APP_PATHS_KEY: _app_paths(
                {"evil.exe": evil_entry, "chrome.exe": {"(Default)": _CHROME}}
            ),
            _USER_APP_PATHS_KEY: _app_paths(
                {"evil.exe": evil_entry, "chrome.exe": {"(Default)": _IMPLANT}}
            ),
        },
    )

    findings = plugin.run()

    assert [(f.path, f.value) for f in findings] == [
        (rf"{_MACHINE_PATH}\chrome.exe", _CHROME),
        (rf"{_USER_PATH}\chrome.exe", _IMPLANT),
    ]


def test_user_hive_without_app_paths_key_yields_no_row(tmp_path: Path) -> None:
    """A user who registered no App Paths entry adds no row."""
    plugin = make_plugin(
        AppPaths, tmp_path, user_profiles=make_user_profiles(_USERNAME)
    )
    setup_keys(plugin, {r"Software\Microsoft": make_node()})

    assert plugin.run() == []


@pytest.mark.parametrize(
    "value",
    [
        r"%CommonProgramFiles%\Microsoft Shared\Ink\mip.exe",
        r"%ProgramFiles(x86)%\Windows Media Player\wmplayer.exe",
        r'"%ProgramFiles%\Windows NT\Accessories\WORDPAD.EXE"',
    ],
    ids=["mip", "wmplayer", "wordpad"],
)
@pytest.mark.parametrize(
    ("signer", "expected"),
    [("Microsoft Windows", Severity.INFO), ("", Severity.LOW)],
    ids=["signed", "file-absent"],
)
def test_server_2019_stock_entry_is_info_signed_and_low_without_its_file(
    value: str, signer: str, expected: Severity
) -> None:
    """A Server 2019 stock entry is INFO when Microsoft-signed and LOW when absent."""
    finding = Finding(value=value, signer=signer, check_id="app_paths")

    assert shipped_profile().policy_for("app_paths").classify(finding) is expected
