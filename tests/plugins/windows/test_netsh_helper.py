"""Tests for the NetshHelper check."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1546.netsh_helper import NetshHelper

from .conftest import make_node, make_plugin, setup_hklm

if TYPE_CHECKING:
    from pathlib import Path


def test_registered_helper_is_reported_under_its_value_name(tmp_path: Path) -> None:
    """netsh.exe loads every registered helper DLL each time it is run."""
    plugin = make_plugin(NetshHelper, tmp_path)
    setup_hklm(
        plugin,
        make_node(values={"evilhelper": r"C:\evil_netsh.dll"}),
        key_path=r"Microsoft\NetSh",
    )

    findings = plugin.run()

    assert len(findings) == 1
    assert findings[0].path == r"HKLM\SOFTWARE\Microsoft\NetSh\evilhelper"
    assert findings[0].value == r"C:\evil_netsh.dll"
    assert findings[0].access_gained is AccessLevel.SYSTEM
    assert findings[0].check_id == "netsh_helper"
