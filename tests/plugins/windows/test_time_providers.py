"""Tests for the W32Time time provider check (T1547.003)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel, Finding
from pyrsistencesniper.plugins.windows.T1547.time_providers import TimeProviders

from .conftest import make_node, make_plugin, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

    from pyrsistencesniper.windows.registry import RegistryNode

_PROVIDERS_KEY = r"ControlSet001\Services\W32Time\TimeProviders"
_PROVIDER_DLL = r"C:\evil_time.dll"


def _providers(values: dict[str, object]) -> RegistryNode:
    """Build a TimeProviders key holding the EvilTP subkey with the given values."""
    return make_node(children={"EvilTP": make_node(values=values)})


def _provider_dll_findings(tmp_path: Path) -> list[Finding]:
    """Return the rows of the check over a provider whose DllName names the DLL."""
    plugin = make_plugin(TimeProviders, tmp_path)
    setup_keys(plugin, {_PROVIDERS_KEY: _providers({"DllName": _PROVIDER_DLL})})
    return plugin.run()


def test_dll_name_of_a_provider_is_reported(tmp_path: Path) -> None:
    """The DllName of a time provider subkey is reported as a SYSTEM row."""
    findings = _provider_dll_findings(tmp_path)

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"HKLM\SYSTEM\{_PROVIDERS_KEY}\EvilTP\DllName", _PROVIDER_DLL)
    ]
    assert findings[0].access_gained is AccessLevel.SYSTEM
    assert findings[0].mitre_id == "T1547.003"


def test_description_says_w32time_loads_each_enabled_provider(tmp_path: Path) -> None:
    """W32Time loads the DLL of each enabled provider, and the row says so."""
    findings = _provider_dll_findings(tmp_path)

    assert [finding.description for finding in findings] == [
        "The W32Time service loads the DLL of each enabled time provider when it "
        "starts. The defaults are NtpClient, NtpServer and VMICTimeProvider "
        "(Hyper-V)."
    ]


def test_provider_settings_are_left_out(tmp_path: Path) -> None:
    """A provider's Enabled and InputProvider flags are settings and name no DLL."""
    plugin = make_plugin(TimeProviders, tmp_path)
    setup_keys(plugin, {_PROVIDERS_KEY: _providers({"Enabled": 1, "InputProvider": 1})})

    assert plugin.run() == []
