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

_WER_KEY = r"Microsoft\Windows\Windows Error Reporting"
_WER_HANGS_KEY = rf"{_WER_KEY}\Hangs"
_HELPER_MODULES_KEY = rf"{_WER_KEY}\RuntimeExceptionHelperModules"

_DEBUGGER = r"C:\ProgramData\evil.exe"
_HELPER_MODULE = r"C:\evil\helper.dll"

_BOTH_VIEWS_CASES = [
    pytest.param(
        AeDebug,
        r"Microsoft\Windows NT\CurrentVersion\AeDebug",
        "Debugger",
        id="AeDebug",
    ),
    pytest.param(
        AeDebugProtected,
        r"Microsoft\Windows NT\CurrentVersion\AeDebugProtected",
        "ProtectedDebugger",
        id="AeDebugProtected",
    ),
    pytest.param(WerDebugger, _WER_KEY, "Debugger", id="WerDebugger"),
    pytest.param(
        WerReflectDebugger,
        _WER_HANGS_KEY,
        "ReflectDebugger",
        id="WerReflectDebugger",
    ),
    pytest.param(
        DotNetDbgManagedDebugger,
        r"Microsoft\.NETFramework",
        "DbgManagedDebugger",
        id="DotNetDbgManagedDebugger",
    ),
]
_DEBUGGER_VALUE_CASES = [
    *_BOTH_VIEWS_CASES,
    pytest.param(WerHangs, _WER_HANGS_KEY, "Debugger", id="WerHangs"),
]


@pytest.mark.parametrize(
    ("plugin_cls", "key_path", "value_name"), _DEBUGGER_VALUE_CASES
)
def test_native_view_value_is_reported(
    tmp_path: Path, plugin_cls: type, key_path: str, value_name: str
) -> None:
    """Each check reports its value from the native machine view as SYSTEM."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {key_path: make_node(values={value_name: _DEBUGGER})})

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [(rf"HKLM\SOFTWARE\{key_path}\{value_name}", _DEBUGGER, AccessLevel.SYSTEM)]


@pytest.mark.parametrize(("plugin_cls", "key_path", "value_name"), _BOTH_VIEWS_CASES)
def test_32_bit_view_value_is_reported(
    tmp_path: Path, plugin_cls: type, key_path: str, value_name: str
) -> None:
    """A value that 32-bit programs read from the Wow6432Node view is reported there."""
    redirected_key = rf"Wow6432Node\{key_path}"
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {redirected_key: make_node(values={value_name: _DEBUGGER})})

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            rf"HKLM\SOFTWARE\{redirected_key}\{value_name}",
            _DEBUGGER,
            AccessLevel.SYSTEM,
        )
    ]


def test_32_bit_view_of_the_hangs_debugger_yields_no_row(tmp_path: Path) -> None:
    """WerFault reads Debugger from the 64-bit Hangs key, so this copy is skipped."""
    plugin = make_plugin(WerHangs, tmp_path)
    setup_keys(
        plugin,
        {rf"Wow6432Node\{_WER_HANGS_KEY}": make_node(values={"Debugger": _DEBUGGER})},
    )

    assert plugin.run() == []


def test_reflect_debugger_above_the_hangs_key_yields_no_row(tmp_path: Path) -> None:
    """WerFault reads ReflectDebugger below Hangs, so a copy above it is skipped."""
    plugin = make_plugin(WerReflectDebugger, tmp_path)
    setup_keys(plugin, {_WER_KEY: make_node(values={"ReflectDebugger": _DEBUGGER})})

    assert plugin.run() == []


def test_debugger_value_of_the_protected_key_yields_no_row(tmp_path: Path) -> None:
    """Windows reads ProtectedDebugger from AeDebugProtected, so Debugger is skipped."""
    plugin = make_plugin(AeDebugProtected, tmp_path)
    setup_keys(
        plugin,
        {
            r"Microsoft\Windows NT\CurrentVersion\AeDebugProtected": make_node(
                values={"Debugger": _DEBUGGER}
            )
        },
    )

    assert plugin.run() == []


@pytest.mark.parametrize(
    ("plugin_cls", "key_path", "value_name"), _DEBUGGER_VALUE_CASES
)
def test_value_under_an_undeclared_key_yields_no_row(
    tmp_path: Path, plugin_cls: type, key_path: str, value_name: str
) -> None:
    """The value under a neighbouring key the check declares nowhere yields no row."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(
        plugin,
        {
            r"Microsoft\Windows NT\CurrentVersion\AeDebugArchive": make_node(
                values={value_name: _DEBUGGER}
            )
        },
    )

    assert plugin.run() == []


def test_dotnet_debugger_of_a_user_is_reported_under_that_user(
    tmp_path: Path,
) -> None:
    """A user's own DbgManagedDebugger is reported under that user as USER."""
    plugin = make_plugin(
        DotNetDbgManagedDebugger, tmp_path, user_profiles=make_user_profiles("alice")
    )
    plugin.context.hive_path.return_value = None
    setup_keys(
        plugin,
        {
            r"SOFTWARE\Microsoft\.NETFramework": make_node(
                values={"DbgManagedDebugger": _DEBUGGER}
            )
        },
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            r"HKU\alice\SOFTWARE\Microsoft\.NETFramework\DbgManagedDebugger",
            _DEBUGGER,
            AccessLevel.USER,
        )
    ]


def test_helper_module_is_reported_by_its_value_name(tmp_path: Path) -> None:
    """The DLL path is the value name, so it ends the reported path and is the value."""
    plugin = make_plugin(WerRuntimeException, tmp_path)
    setup_keys(plugin, {_HELPER_MODULES_KEY: make_node(values={_HELPER_MODULE: 0})})

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            rf"HKLM\SOFTWARE\{_HELPER_MODULES_KEY}\{_HELPER_MODULE}",
            _HELPER_MODULE,
            AccessLevel.SYSTEM,
        )
    ]


def test_32_bit_helper_module_list_is_reported(tmp_path: Path) -> None:
    """WER keeps a separate 32-bit helper module list in the Wow6432Node view."""
    plugin = make_plugin(WerRuntimeException, tmp_path)
    setup_keys(
        plugin,
        {rf"Wow6432Node\{_HELPER_MODULES_KEY}": make_node(values={_HELPER_MODULE: 0})},
    )

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (
            rf"HKLM\SOFTWARE\Wow6432Node\{_HELPER_MODULES_KEY}\{_HELPER_MODULE}",
            _HELPER_MODULE,
        )
    ]


def test_both_helper_module_lists_are_reported_separately(tmp_path: Path) -> None:
    """The native and the 32-bit list are distinct keys, each DLL reported once."""
    plugin = make_plugin(WerRuntimeException, tmp_path)
    setup_keys(
        plugin,
        {
            _HELPER_MODULES_KEY: make_node(
                values={r"C:\Windows\System32\msiwer.dll": 0}
            ),
            rf"Wow6432Node\{_HELPER_MODULES_KEY}": make_node(
                values={r"C:\Windows\SysWOW64\msiwer.dll": 0}
            ),
        },
    )

    findings = plugin.run()

    assert [finding.value for finding in findings] == [
        r"C:\Windows\System32\msiwer.dll",
        r"C:\Windows\SysWOW64\msiwer.dll",
    ]


def test_unnamed_default_value_names_no_helper_module(tmp_path: Path) -> None:
    """The unnamed value names no DLL, so the named values alone are reported."""
    plugin = make_plugin(WerRuntimeException, tmp_path)
    setup_keys(
        plugin,
        {_HELPER_MODULES_KEY: make_node(values={"(Default)": 0, _HELPER_MODULE: 1})},
    )

    findings = plugin.run()

    assert [finding.value for finding in findings] == [_HELPER_MODULE]


@pytest.mark.parametrize(
    "registration",
    [
        pytest.param("1", id="REG_SZ"),
        pytest.param(b"\x01\x00\x00\x00", id="REG_BINARY"),
    ],
)
def test_helper_module_registered_by_a_non_dword_value_yields_no_row(
    tmp_path: Path, registration: object
) -> None:
    """WerFault reads each entry as a DWORD, so the other value types are skipped."""
    plugin = make_plugin(WerRuntimeException, tmp_path)
    setup_keys(
        plugin,
        {
            _HELPER_MODULES_KEY: make_node(
                values={_HELPER_MODULE: registration, r"C:\evil\dword_helper.dll": 0}
            )
        },
    )

    findings = plugin.run()

    assert [finding.value for finding in findings] == [r"C:\evil\dword_helper.dll"]


def test_user_helper_module_registered_by_a_string_yields_no_row(
    tmp_path: Path,
) -> None:
    """A user's entry with string data is skipped like a machine entry."""
    plugin = make_plugin(
        WerRuntimeException, tmp_path, user_profiles=make_user_profiles("alice")
    )
    plugin.context.hive_path.return_value = None
    setup_keys(
        plugin,
        {rf"SOFTWARE\{_HELPER_MODULES_KEY}": make_node(values={_HELPER_MODULE: "0"})},
    )

    assert plugin.run() == []


def test_helper_module_list_of_a_user_is_reported_under_that_user(
    tmp_path: Path,
) -> None:
    """On build 26100 WerFault also accepts a DLL of a user's list, reported as USER."""
    plugin = make_plugin(
        WerRuntimeException, tmp_path, user_profiles=make_user_profiles("alice")
    )
    plugin.context.hive_path.return_value = None
    setup_keys(
        plugin,
        {rf"SOFTWARE\{_HELPER_MODULES_KEY}": make_node(values={_HELPER_MODULE: 0})},
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            rf"HKU\alice\SOFTWARE\{_HELPER_MODULES_KEY}\{_HELPER_MODULE}",
            _HELPER_MODULE,
            AccessLevel.USER,
        )
    ]


def test_helper_module_list_under_a_neighbouring_key_yields_no_row(
    tmp_path: Path,
) -> None:
    """A helper module list placed under the Hangs key yields no row."""
    plugin = make_plugin(WerRuntimeException, tmp_path)
    setup_keys(plugin, {_WER_HANGS_KEY: make_node(values={_HELPER_MODULE: 0})})

    assert plugin.run() == []
