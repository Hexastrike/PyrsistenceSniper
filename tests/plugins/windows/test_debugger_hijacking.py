"""Tests for the AeDebug, WER and .NET debugger checks."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1546.debugger_hijacking import (
    AeDebug,
    AeDebugProtected,
    DotNetDbgManagedDebugger,
    WerDebugger,
    WerHangs,
    WerReflectDebugger,
    WerRuntimeException,
)

from .conftest import make_node, make_plugin, make_user_profiles, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_UNDECLARED_KEY = r"Microsoft\Windows NT\CurrentVersion\AeDebugArchive"

_WER_NATIVE_KEY = (
    r"Microsoft\Windows\Windows Error Reporting\RuntimeExceptionHelperModules"
)
_WER_REDIRECTED_KEY = (
    r"Wow6432Node\Microsoft\Windows\Windows Error Reporting"
    r"\RuntimeExceptionHelperModules"
)

_DEBUGGER_VALUE_CASES: list[tuple[type, str, str, str]] = [
    (
        AeDebug,
        r"Microsoft\Windows NT\CurrentVersion\AeDebug",
        "Debugger",
        "evil.exe",
    ),
    (
        AeDebugProtected,
        r"Microsoft\Windows NT\CurrentVersion\AeDebugProtected",
        "Debugger",
        "backdoor.exe",
    ),
    (
        WerDebugger,
        r"Microsoft\Windows\Windows Error Reporting",
        "Debugger",
        "wer_evil.exe",
    ),
    (
        WerReflectDebugger,
        r"Microsoft\Windows\Windows Error Reporting",
        "ReflectDebugger",
        "reflect_evil.exe",
    ),
    (
        WerHangs,
        r"Microsoft\Windows\Windows Error Reporting\Hangs",
        "Debugger",
        "hang_evil.exe",
    ),
    (
        DotNetDbgManagedDebugger,
        r"Microsoft\.NETFramework",
        "DbgManagedDebugger",
        "dotnet_evil.exe",
    ),
]

_IDS = [case[0].__name__ for case in _DEBUGGER_VALUE_CASES]


@pytest.mark.parametrize(
    ("plugin_cls", "key_path", "value_name", "value_data"),
    _DEBUGGER_VALUE_CASES,
    ids=_IDS,
)
def test_native_view_value_is_reported(
    tmp_path: Path,
    plugin_cls: type,
    key_path: str,
    value_name: str,
    value_data: str,
) -> None:
    """Each check reports its value from the native machine view as SYSTEM."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {key_path: make_node(values={value_name: value_data})})
    findings = plugin.run()
    assert len(findings) == 1
    assert findings[0].value == value_data
    assert findings[0].path == f"HKLM\\SOFTWARE\\{key_path}\\{value_name}"
    assert findings[0].access_gained is AccessLevel.SYSTEM


@pytest.mark.parametrize(
    ("plugin_cls", "key_path", "value_name", "value_data"),
    _DEBUGGER_VALUE_CASES,
    ids=_IDS,
)
def test_wow6432node_view_value_is_reported(
    tmp_path: Path,
    plugin_cls: type,
    key_path: str,
    value_name: str,
    value_data: str,
) -> None:
    """32-bit code reaches these keys through the redirected view, so it is scanned."""
    redirected_key = f"Wow6432Node\\{key_path}"
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {redirected_key: make_node(values={value_name: value_data})})
    findings = plugin.run()
    assert len(findings) == 1
    assert findings[0].value == value_data
    assert findings[0].path == f"HKLM\\SOFTWARE\\{redirected_key}\\{value_name}"
    assert findings[0].access_gained is AccessLevel.SYSTEM


@pytest.mark.parametrize(
    ("plugin_cls", "key_path", "value_name", "value_data"),
    _DEBUGGER_VALUE_CASES,
    ids=_IDS,
)
def test_neighbouring_key_is_not_read(
    tmp_path: Path,
    plugin_cls: type,
    key_path: str,
    value_name: str,
    value_data: str,
) -> None:
    """The check with its 32-bit view added still ignores an undeclared key."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {_UNDECLARED_KEY: make_node(values={value_name: value_data})})
    assert plugin.run() == []


def test_dotnet_debugger_of_a_user_is_reported_under_that_user(
    tmp_path: Path,
) -> None:
    """A user's own DbgManagedDebugger needs no administrator and is read too."""
    plugin = make_plugin(
        DotNetDbgManagedDebugger, tmp_path, user_profiles=make_user_profiles("alice")
    )
    plugin.context.hive_path.return_value = None
    setup_keys(
        plugin,
        {
            r"SOFTWARE\Microsoft\.NETFramework": make_node(
                values={"DbgManagedDebugger": "user_evil.exe"}
            )
        },
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            r"HKU\alice\SOFTWARE\Microsoft\.NETFramework\DbgManagedDebugger",
            "user_evil.exe",
            AccessLevel.USER,
        )
    ]


class TestWerRuntimeException:
    """The helper-module list, whose value names are the DLL paths WER loads."""

    def test_module_is_reported_by_its_value_name(self, tmp_path: Path) -> None:
        """The DLL path is the value name, so the name is the path and the value."""
        plugin = make_plugin(WerRuntimeException, tmp_path)
        setup_keys(
            plugin,
            {_WER_NATIVE_KEY: make_node(values={"C:\\evil\\helper.dll": 0})},
        )
        findings = plugin.run()
        assert len(findings) == 1
        assert findings[0].value == "C:\\evil\\helper.dll"
        assert findings[0].access_gained is AccessLevel.SYSTEM
        assert findings[0].path == (
            r"HKLM\SOFTWARE\Microsoft\Windows\Windows Error Reporting"
            r"\RuntimeExceptionHelperModules\C:\evil\helper.dll"
        )

    def test_wow6432node_module_is_reported(self, tmp_path: Path) -> None:
        """WER keeps a separate 32-bit helper-module list that is equally abusable."""
        plugin = make_plugin(WerRuntimeException, tmp_path)
        setup_keys(
            plugin,
            {_WER_REDIRECTED_KEY: make_node(values={"C:\\evil\\wow64_helper.dll": 0})},
        )
        findings = plugin.run()
        assert [(finding.path, finding.value) for finding in findings] == [
            (
                r"HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\Windows Error Reporting"
                r"\RuntimeExceptionHelperModules\C:\evil\wow64_helper.dll",
                "C:\\evil\\wow64_helper.dll",
            )
        ]

    def test_both_views_are_reported_separately(self, tmp_path: Path) -> None:
        """The two helper-module lists are distinct keys holding distinct DLLs."""
        plugin = make_plugin(WerRuntimeException, tmp_path)
        setup_keys(
            plugin,
            {
                _WER_NATIVE_KEY: make_node(
                    values={"C:\\Windows\\System32\\msiwer.dll": 0}
                ),
                _WER_REDIRECTED_KEY: make_node(
                    values={"C:\\Windows\\SysWOW64\\msiwer.dll": 0}
                ),
            },
        )
        findings = plugin.run()
        assert [finding.value for finding in findings] == [
            "C:\\Windows\\System32\\msiwer.dll",
            "C:\\Windows\\SysWOW64\\msiwer.dll",
        ]

    def test_unnamed_default_value_is_not_a_module(self, tmp_path: Path) -> None:
        """The value name is the DLL path, so the unnamed value names nothing."""
        plugin = make_plugin(WerRuntimeException, tmp_path)
        setup_keys(
            plugin,
            {_WER_NATIVE_KEY: make_node(values={"(Default)": 0, "C:\\real.dll": 1})},
        )
        findings = plugin.run()
        assert [finding.value for finding in findings] == ["C:\\real.dll"]

    def test_neighbouring_key_is_not_read(self, tmp_path: Path) -> None:
        """A helper-module list under a neighbouring key yields no finding."""
        plugin = make_plugin(WerRuntimeException, tmp_path)
        setup_keys(
            plugin,
            {
                r"Microsoft\Windows\Windows Error Reporting\Hangs": make_node(
                    values={"C:\\evil\\helper.dll": 0}
                )
            },
        )
        assert plugin.run() == []
