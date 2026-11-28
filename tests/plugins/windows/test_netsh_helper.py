"""Tests for the NetshHelper check."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1546.netsh_helper import NetshHelper

from .conftest import make_node, make_plugin, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_NETSH_KEY = r"Microsoft\NetSh"
_NETSH_PATH = rf"HKLM\SOFTWARE\{_NETSH_KEY}"
_HELPER_NAME = "evilhelper"
_HELPER_DLL = r"C:\evil_netsh.dll"


def test_registered_helper_is_reported_under_its_value_name(tmp_path: Path) -> None:
    """netsh.exe loads every registered helper DLL each time it is run."""
    plugin = make_plugin(NetshHelper, tmp_path)
    setup_keys(plugin, {_NETSH_KEY: make_node(values={_HELPER_NAME: _HELPER_DLL})})

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained, finding.check_id)
        for finding in findings
    ] == [
        (
            rf"{_NETSH_PATH}\{_HELPER_NAME}",
            _HELPER_DLL,
            AccessLevel.SYSTEM,
            "netsh_helper",
        )
    ]


def test_helpers_of_both_views_are_reported(tmp_path: Path) -> None:
    """A 32-bit netsh.exe loads the helpers of the key's Wow6432Node copy."""
    plugin = make_plugin(NetshHelper, tmp_path)
    setup_keys(
        plugin,
        {
            _NETSH_KEY: make_node(values={_HELPER_NAME: _HELPER_DLL}),
            rf"Wow6432Node\{_NETSH_KEY}": make_node(
                values={"evilhelper32": r"C:\evil_netsh32.dll"}
            ),
        },
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (rf"{_NETSH_PATH}\{_HELPER_NAME}", _HELPER_DLL, AccessLevel.SYSTEM),
        (
            rf"HKLM\SOFTWARE\Wow6432Node\{_NETSH_KEY}\evilhelper32",
            r"C:\evil_netsh32.dll",
            AccessLevel.SYSTEM,
        ),
    ]


def test_description_names_the_32_bit_view(tmp_path: Path) -> None:
    """The row says that a 32-bit netsh.exe reads the key's Wow6432Node copy."""
    plugin = make_plugin(NetshHelper, tmp_path)
    setup_keys(plugin, {_NETSH_KEY: make_node(values={_HELPER_NAME: _HELPER_DLL})})

    assert [finding.description for finding in plugin.run()] == [
        "Netsh helper DLLs registered under the NetSh key are loaded every time "
        "netsh.exe runs. A 32-bit netsh.exe reads the key's Wow6432Node copy."
    ]
