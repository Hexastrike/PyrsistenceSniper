"""Tests for the dotnet_framework_profiler check (T1574.012)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel, Finding
from pyrsistencesniper.plugins.windows.T1574.dotnet_profiler_registry import (
    DotNetFrameworkProfiler,
)

from .conftest import make_node, make_plugin, make_user_profiles, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_MACHINE_KEY = r"Microsoft\.NETFramework"
_REDIRECTED_KEY = rf"Wow6432Node\{_MACHINE_KEY}"
_USER_KEY = rf"SOFTWARE\{_MACHINE_KEY}"

_PROFILER_CLASS = "{evil-clsid}"
_PROFILER_DLL = r"C:\evil_profiler.dll"
_PROFILER_DLL_32 = r"C:\evil_profiler32.dll"
_PROFILER_DLL_64 = r"C:\evil_profiler64.dll"
_PROFILER_VALUES: dict[str, object] = {
    "COR_ENABLE_PROFILING": 1,
    "COR_PROFILER_PATH": _PROFILER_DLL,
    "COR_PROFILER_PATH_32": _PROFILER_DLL_32,
    "COR_PROFILER_PATH_64": _PROFILER_DLL_64,
    "COR_PROFILER": _PROFILER_CLASS,
    "InstallRoot": r"C:\Windows\Microsoft.NET\Framework64",
}


def _rows(findings: list[Finding]) -> list[tuple[str, str, AccessLevel]]:
    """Return what a report row shows of each finding, in the order reported."""
    return [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ]


def _profiler_rows(key: str, access: AccessLevel) -> list[tuple[str, str, AccessLevel]]:
    """Return the five rows the profiler values of one key are reported as."""
    return [
        (rf"{key}\COR_PROFILER", _PROFILER_CLASS, access),
        (rf"{key}\COR_PROFILER_PATH", _PROFILER_DLL, access),
        (rf"{key}\COR_PROFILER_PATH_32", _PROFILER_DLL_32, access),
        (rf"{key}\COR_PROFILER_PATH_64", _PROFILER_DLL_64, access),
        (rf"{key}\COR_ENABLE_PROFILING", "1", access),
    ]


def test_machine_profiler_values_are_reported(tmp_path: Path) -> None:
    """The five COR_ values of the machine key are rows; InstallRoot is left out."""
    plugin = make_plugin(DotNetFrameworkProfiler, tmp_path)
    setup_keys(plugin, {_MACHINE_KEY: make_node(values=_PROFILER_VALUES)})

    assert _rows(plugin.run()) == _profiler_rows(
        rf"HKLM\SOFTWARE\{_MACHINE_KEY}", AccessLevel.SYSTEM
    )


def test_wow6432node_profiler_values_are_reported(tmp_path: Path) -> None:
    """The 32-bit CLR reads the redirected key, so a profiler there is persistence."""
    plugin = make_plugin(DotNetFrameworkProfiler, tmp_path)
    setup_keys(plugin, {_REDIRECTED_KEY: make_node(values=_PROFILER_VALUES)})

    assert _rows(plugin.run()) == _profiler_rows(
        rf"HKLM\SOFTWARE\{_REDIRECTED_KEY}", AccessLevel.SYSTEM
    )


def test_per_user_profiler_values_are_reported(tmp_path: Path) -> None:
    """The HKCU copy of the key needs no administrative rights and is checked."""
    plugin = make_plugin(
        DotNetFrameworkProfiler, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(plugin, {_USER_KEY: make_node(values=_PROFILER_VALUES)})

    assert _rows(plugin.run()) == _profiler_rows(
        rf"HKU\alice\{_USER_KEY}", AccessLevel.USER
    )


def test_profiler_values_of_a_version_subkey_yield_no_row(tmp_path: Path) -> None:
    """COR_ values under a version subkey of the .NETFramework key yield no row."""
    plugin = make_plugin(
        DotNetFrameworkProfiler, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin,
        {rf"{_MACHINE_KEY}\v4.0.30319": make_node(values=_PROFILER_VALUES)},
    )

    assert plugin.run() == []
