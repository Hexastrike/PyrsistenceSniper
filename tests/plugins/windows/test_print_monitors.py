"""Tests for the print monitor and print processor checks (T1547.010/.012)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1547.print_monitors import (
    PrintMonitors,
    PrintProcessors,
)
from pyrsistencesniper.windows.registry import RegistryNode

from .conftest import make_node, make_plugin, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_DRIVER_CASES: list[tuple[type, str, str]] = [
    (PrintMonitors, r"Control\Print\Monitors", "T1547.010"),
    (
        PrintProcessors,
        r"Control\Print\Environments\Windows x64\Print Processors",
        "T1547.012",
    ),
    (
        PrintProcessors,
        r"Control\Print\Environments\Windows NT x86\Print Processors",
        "T1547.012",
    ),
    (
        PrintProcessors,
        r"Control\Print\Environments\Windows ARM64\Print Processors",
        "T1547.012",
    ),
]
_DRIVER_IDS = ["monitors", "x64_processors", "x86_processors", "arm64_processors"]
_DRIVER_KEYS = [(plugin_cls, key) for plugin_cls, key, _mitre_id in _DRIVER_CASES]


def _registration(values: dict[str, object]) -> RegistryNode:
    """Build a key holding one registration subkey with the given values."""
    return make_node(children={"EvilEntry": make_node("EvilEntry", values)})


@pytest.mark.parametrize(
    ("plugin_cls", "key", "mitre_id"), _DRIVER_CASES, ids=_DRIVER_IDS
)
def test_driver_of_a_registration_is_reported(
    tmp_path: Path, plugin_cls: type, key: str, mitre_id: str
) -> None:
    """The Driver value of every subkey of a declared key is reported, as SYSTEM."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {rf"ControlSet001\{key}": _registration({"Driver": "evil.dll"})})

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"HKLM\SYSTEM\ControlSet001\{key}\EvilEntry\Driver", "evil.dll")
    ]
    assert findings[0].access_gained is AccessLevel.SYSTEM
    assert findings[0].mitre_id == mitre_id


@pytest.mark.parametrize(("plugin_cls", "key"), _DRIVER_KEYS, ids=_DRIVER_IDS)
def test_registration_without_a_driver_yields_no_row(
    tmp_path: Path, plugin_cls: type, key: str
) -> None:
    """A subkey without a Driver value loads no DLL."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {rf"ControlSet001\{key}": _registration({"Other": "data"})})

    assert plugin.run() == []


@pytest.mark.parametrize("environment", ["Windows IA64", "Windows 4.0"])
def test_processor_of_an_undeclared_environment_yields_no_row(
    tmp_path: Path, environment: str
) -> None:
    """Itanium and Windows 9x print processors serve other systems and are left out."""
    plugin = make_plugin(PrintProcessors, tmp_path)
    setup_keys(
        plugin,
        {
            rf"ControlSet001\Control\Print\Environments\{environment}"
            r"\Print Processors": _registration({"Driver": "evil.dll"})
        },
    )

    assert plugin.run() == []


def test_processor_description_names_the_environment_the_spooler_reads(
    tmp_path: Path,
) -> None:
    """A row says the spooler loads the processors of its own architecture alone."""
    plugin = make_plugin(PrintProcessors, tmp_path)
    setup_keys(
        plugin,
        {
            r"ControlSet001\Control\Print\Environments\Windows x64"
            r"\Print Processors": _registration({"Driver": "winprint.dll"})
        },
    )

    assert [finding.description for finding in plugin.run()] == [
        "The Print Spooler service loads at startup, as SYSTEM, the print processor "
        "DLLs of the environment that matches its architecture, such as Windows x64. "
        "The only default print processor is winprint (winprint.dll)."
    ]
