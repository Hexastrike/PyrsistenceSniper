"""Tests for the W32Time time provider check (T1547.003)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1547.time_providers import TimeProviders

from .conftest import make_node, make_plugin, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_PROVIDERS_KEY = r"ControlSet001\Services\W32Time\TimeProviders"


def _provider(values: dict[str, object]) -> object:
    """Build a TimeProviders key holding one provider subkey with the given values."""
    return make_node(children={"EvilTP": make_node("EvilTP", values)})


def test_dll_name_of_a_provider_is_reported(tmp_path: Path) -> None:
    """A DllName under a time provider subkey is loaded by W32Time, hence SYSTEM."""
    plugin = make_plugin(TimeProviders, tmp_path)
    setup_keys(plugin, {_PROVIDERS_KEY: _provider({"DllName": r"C:\evil_time.dll"})})

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"HKLM\SYSTEM\{_PROVIDERS_KEY}\EvilTP\DllName", r"C:\evil_time.dll")
    ]
    assert findings[0].access_gained is AccessLevel.SYSTEM
    assert findings[0].mitre_id == "T1547.003"


def test_provider_settings_are_not_reported(tmp_path: Path) -> None:
    """A provider's Enabled and InputProvider flags are settings and name no DLL."""
    plugin = make_plugin(TimeProviders, tmp_path)
    setup_keys(plugin, {_PROVIDERS_KEY: _provider({"Enabled": 1, "InputProvider": 1})})

    assert plugin.run() == []
