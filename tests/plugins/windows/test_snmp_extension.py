"""Tests for the snmp_extension_agent check (T1574)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1574.snmp_extension import SnmpExtensionAgent

from .conftest import make_node, make_plugin, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_AGENTS_KEY = r"ControlSet001\Services\SNMP\Parameters\ExtensionAgents"
_AGENTS_PATH = r"HKLM\SYSTEM\ControlSet001\Services\SNMP\Parameters\ExtensionAgents"


def test_every_extension_agent_pointer_is_reported(tmp_path: Path) -> None:
    """Each numbered value points at the key of one agent the service loads."""
    plugin = make_plugin(SnmpExtensionAgent, tmp_path)
    setup_keys(
        plugin,
        {
            _AGENTS_KEY: make_node(
                values={
                    "1": r"SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion",
                    "2": r"SOFTWARE\EvilCorp\EvilAgent\CurrentVersion",
                }
            )
        },
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            _AGENTS_PATH + r"\1",
            r"SOFTWARE\Microsoft\RFC1156Agent\CurrentVersion",
            AccessLevel.SYSTEM,
        ),
        (
            _AGENTS_PATH + r"\2",
            r"SOFTWARE\EvilCorp\EvilAgent\CurrentVersion",
            AccessLevel.SYSTEM,
        ),
    ]


def test_parameters_key_is_not_the_key_read(tmp_path: Path) -> None:
    """Values on the SNMP Parameters key itself are settings and yield no finding."""
    plugin = make_plugin(SnmpExtensionAgent, tmp_path)
    setup_keys(
        plugin,
        {
            r"ControlSet001\Services\SNMP\Parameters": make_node(
                values={"1": r"SOFTWARE\EvilCorp\EvilAgent\CurrentVersion"}
            )
        },
    )

    assert plugin.run() == []
