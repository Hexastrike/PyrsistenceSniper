"""Tests for the vba_monitors check: VBA monitor CLSID servers (T1137)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1137.vba_monitors import VbaMonitors

from .conftest import (
    make_node,
    make_plugin,
    make_user_profiles,
    setup_keys,
    setup_usrclass_only,
)

if TYPE_CHECKING:
    from pathlib import Path

    from pyrsistencesniper.core.models import Finding
    from pyrsistencesniper.windows.registry import RegistryNode

_FIRST_SERVER_KEY = r"CLSID\{13B4E945-2B11-4B60-94A9-B6CDE52F6F93}\InprocServer32"
_SECOND_SERVER_KEY = r"CLSID\{0002E157-0000-0000-C000-000000000046}\InprocServer32"


def _server(dll: str) -> RegistryNode:
    """Build an InprocServer32 key whose unnamed value names a DLL."""
    return make_node(values={"(Default)": dll})


def _rows(findings: list[Finding]) -> list[tuple[str, str, AccessLevel]]:
    """Return the path, value and access of each finding, in report order."""
    return [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ]


def test_machine_registration_of_each_monitor_class_is_reported(tmp_path: Path) -> None:
    """The DLL of each monitor class in the machine's classes is reported as SYSTEM."""
    plugin = make_plugin(VbaMonitors, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Classes\{_FIRST_SERVER_KEY}": _server(r"C:\first.dll"),
            rf"Classes\{_SECOND_SERVER_KEY}": _server(r"C:\second.dll"),
        },
    )

    findings = plugin.run()

    assert _rows(findings) == [
        (
            rf"HKLM\SOFTWARE\Classes\{_FIRST_SERVER_KEY}",
            r"C:\first.dll",
            AccessLevel.SYSTEM,
        ),
        (
            rf"HKLM\SOFTWARE\Classes\{_SECOND_SERVER_KEY}",
            r"C:\second.dll",
            AccessLevel.SYSTEM,
        ),
    ]


def test_machine_registration_of_the_32_bit_view_is_reported(tmp_path: Path) -> None:
    """The 32-bit registration below Wow6432Node is a row beside the native one."""
    plugin = make_plugin(VbaMonitors, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Classes\{_FIRST_SERVER_KEY}": _server(r"C:\vba64.dll"),
            rf"Classes\Wow6432Node\{_FIRST_SERVER_KEY}": _server(r"C:\vba32.dll"),
        },
    )

    findings = plugin.run()

    assert _rows(findings) == [
        (
            rf"HKLM\SOFTWARE\Classes\{_FIRST_SERVER_KEY}",
            r"C:\vba64.dll",
            AccessLevel.SYSTEM,
        ),
        (
            rf"HKLM\SOFTWARE\Classes\Wow6432Node\{_FIRST_SERVER_KEY}",
            r"C:\vba32.dll",
            AccessLevel.SYSTEM,
        ),
    ]


def test_server_key_without_a_default_value_yields_no_row(tmp_path: Path) -> None:
    """An InprocServer32 key with no default value names no DLL to load."""
    plugin = make_plugin(VbaMonitors, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Classes\{_FIRST_SERVER_KEY}": make_node(
                values={"ThreadingModel": "Apartment"}
            )
        },
    )

    assert plugin.run() == []


def test_class_outside_the_monitor_list_yields_no_row(tmp_path: Path) -> None:
    """Only the known monitor classes are read, so another class yields no row."""
    plugin = make_plugin(VbaMonitors, tmp_path)
    setup_keys(
        plugin,
        {
            r"Classes\CLSID\{11111111-2222-3333-4444-555566667777}\InprocServer32": (
                _server(r"C:\other.dll")
            )
        },
    )

    assert plugin.run() == []


def test_per_user_registration_is_read_from_the_usrclass_root(tmp_path: Path) -> None:
    """A user's classes sit at the root of UsrClass.dat, with no classes prefix."""
    plugin = make_plugin(
        VbaMonitors, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_usrclass_only(plugin, {_FIRST_SERVER_KEY: _server("evil.dll")})

    findings = plugin.run()

    assert _rows(findings) == [
        (
            rf"HKU\alice\Software\Classes\{_FIRST_SERVER_KEY}",
            "evil.dll",
            AccessLevel.USER,
        )
    ]


def test_per_user_registration_of_the_32_bit_view_is_reported(tmp_path: Path) -> None:
    """A user's 32-bit registration below Wow6432Node of UsrClass.dat is reported."""
    plugin = make_plugin(
        VbaMonitors, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_usrclass_only(
        plugin, {rf"Wow6432Node\{_FIRST_SERVER_KEY}": _server("evil32.dll")}
    )

    findings = plugin.run()

    assert _rows(findings) == [
        (
            rf"HKU\alice\Software\Classes\Wow6432Node\{_FIRST_SERVER_KEY}",
            "evil32.dll",
            AccessLevel.USER,
        )
    ]


def test_prefixed_registration_in_usrclass_yields_no_row(tmp_path: Path) -> None:
    """A server key below Software\\Classes inside UsrClass.dat yields no row."""
    plugin = make_plugin(
        VbaMonitors, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_usrclass_only(
        plugin, {rf"Software\Classes\{_FIRST_SERVER_KEY}": _server("prefixed.dll")}
    )

    assert plugin.run() == []
