"""Tests for the print monitor and print processor checks (T1547.010/.012)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1547.print_monitors import (
    PrintMonitors,
    PrintProcessors,
)

from .conftest import make_node, make_plugin, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_PRINT = r"Control\Print"

_DRIVER_CASES: list[tuple[type, str, str]] = [
    (PrintMonitors, rf"{_PRINT}\Monitors", "T1547.010"),
    (
        PrintProcessors,
        rf"{_PRINT}\Environments\Windows x64\Print Processors",
        "T1547.012",
    ),
    (
        PrintProcessors,
        rf"{_PRINT}\Environments\Windows NT x86\Print Processors",
        "T1547.012",
    ),
]
_DRIVER_IDS = ["monitors", "x64_processors", "x86_processors"]


def _registration(values: dict[str, object]) -> object:
    """Build a key holding one registration subkey with the given values."""
    return make_node(children={"EvilEntry": make_node("EvilEntry", values)})


@pytest.mark.parametrize(
    ("plugin_cls", "key", "mitre_id"), _DRIVER_CASES, ids=_DRIVER_IDS
)
def test_driver_of_a_registration_is_reported(
    tmp_path: Path, plugin_cls: type, key: str, mitre_id: str
) -> None:
    """The spooler loads the Driver DLL of every subkey of the declared key."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {rf"ControlSet001\{key}": _registration({"Driver": "evil.dll"})})

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"HKLM\SYSTEM\ControlSet001\{key}\EvilEntry\Driver", "evil.dll")
    ]
    assert findings[0].access_gained is AccessLevel.SYSTEM
    assert findings[0].mitre_id == mitre_id


@pytest.mark.parametrize(
    ("plugin_cls", "key", "mitre_id"), _DRIVER_CASES, ids=_DRIVER_IDS
)
def test_registration_without_a_driver_is_not_reported(
    tmp_path: Path, plugin_cls: type, key: str, mitre_id: str
) -> None:
    """A subkey without a Driver value loads no DLL."""
    plugin = make_plugin(plugin_cls, tmp_path)
    setup_keys(plugin, {rf"ControlSet001\{key}": _registration({"Other": "data"})})

    assert plugin.run() == []
