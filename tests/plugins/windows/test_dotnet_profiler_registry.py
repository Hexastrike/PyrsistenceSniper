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
_REDIRECTED_KEY = r"Wow6432Node\Microsoft\.NETFramework"
_USER_KEY = r"SOFTWARE\Microsoft\.NETFramework"

_PROFILER_VALUES: dict[str, object] = {
    "COR_ENABLE_PROFILING": 1,
    "COR_PROFILER_PATH": r"C:\evil_profiler.dll",
    "COR_PROFILER": "{evil-clsid}",
    "InstallRoot": r"C:\Windows\Microsoft.NET\Framework64",
}


def _rows(findings: list[Finding]) -> list[tuple[str, str, AccessLevel]]:
    """Return what a report row shows of each finding, in the order reported."""
    return [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ]


def _profiler_rows(key: str, access: AccessLevel) -> list[tuple[str, str, AccessLevel]]:
    """Return the three rows the profiler values of one key are reported as."""
    return [
        (rf"{key}\COR_PROFILER", "{evil-clsid}", access),
        (rf"{key}\COR_PROFILER_PATH", r"C:\evil_profiler.dll", access),
        (rf"{key}\COR_ENABLE_PROFILING", "1", access),
    ]


def test_machine_profiler_values_are_reported(tmp_path: Path) -> None:
    """The three COR_ values of the machine key are rows; InstallRoot is not."""
    plugin = make_plugin(DotNetFrameworkProfiler, tmp_path)
    setup_keys(plugin, {_MACHINE_KEY: make_node(values=_PROFILER_VALUES)})

    assert _rows(plugin.run()) == _profiler_rows(
        r"HKLM\SOFTWARE\Microsoft\.NETFramework", AccessLevel.SYSTEM
    )


def test_wow6432node_profiler_values_are_reported(tmp_path: Path) -> None:
    """The 32-bit CLR reads the redirected key, so a profiler there is persistence."""
    plugin = make_plugin(DotNetFrameworkProfiler, tmp_path)
    setup_keys(plugin, {_REDIRECTED_KEY: make_node(values=_PROFILER_VALUES)})

    assert _rows(plugin.run()) == _profiler_rows(
        r"HKLM\SOFTWARE\Wow6432Node\Microsoft\.NETFramework", AccessLevel.SYSTEM
    )


def test_per_user_profiler_values_are_reported(tmp_path: Path) -> None:
    """The HKCU copy of the key needs no administrative rights and is checked."""
    plugin = make_plugin(
        DotNetFrameworkProfiler, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(plugin, {_USER_KEY: make_node(values=_PROFILER_VALUES)})

    assert _rows(plugin.run()) == _profiler_rows(
        r"HKU\alice\SOFTWARE\Microsoft\.NETFramework", AccessLevel.USER
    )


def test_version_subkey_is_not_a_key_read(tmp_path: Path) -> None:
    """COR_ values under a version subkey the CLR never consults yield no finding."""
    plugin = make_plugin(
        DotNetFrameworkProfiler, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin,
        {r"Microsoft\.NETFramework\v4.0.30319": make_node(values=_PROFILER_VALUES)},
    )

    assert plugin.run() == []
