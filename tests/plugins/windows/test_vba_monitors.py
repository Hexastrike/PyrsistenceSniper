"""Tests for the vba_monitors check: VBA monitor CLSID servers (T1137)."""

from __future__ import annotations

from pathlib import Path

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1137.vba_monitors import VbaMonitors

from .conftest import (
    make_node,
    make_plugin,
    make_user_profiles,
    setup_keys,
    setup_usrclass_only,
)

_FIRST_MONITOR_CLSID = "{13B4E945-2B11-4B60-94A9-B6CDE52F6F93}"
_SECOND_MONITOR_CLSID = "{0002E157-0000-0000-C000-000000000046}"
_OTHER_CLSID = "{11111111-2222-3333-4444-555566667777}"


def _server(dll: str) -> object:
    """Build an InprocServer32 key whose unnamed value names a DLL."""
    return make_node(values={"(Default)": dll})


def test_machine_registration_of_each_monitor_class_is_reported(tmp_path: Path) -> None:
    """A monitor CLSID loads its DLL into every Office process on the host."""
    plugin = make_plugin(VbaMonitors, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Classes\CLSID\{_FIRST_MONITOR_CLSID}\InprocServer32": _server(
                r"C:\first.dll"
            ),
            rf"Classes\CLSID\{_SECOND_MONITOR_CLSID}\InprocServer32": _server(
                r"C:\second.dll"
            ),
        },
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            rf"HKLM\SOFTWARE\Classes\CLSID\{_FIRST_MONITOR_CLSID}\InprocServer32",
            r"C:\first.dll",
            AccessLevel.SYSTEM,
        ),
        (
            rf"HKLM\SOFTWARE\Classes\CLSID\{_SECOND_MONITOR_CLSID}\InprocServer32",
            r"C:\second.dll",
            AccessLevel.SYSTEM,
        ),
    ]


def test_server_key_without_a_default_value_is_not_reported(tmp_path: Path) -> None:
    """An InprocServer32 key with no default value names no DLL to load."""
    plugin = make_plugin(VbaMonitors, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Classes\CLSID\{_FIRST_MONITOR_CLSID}\InprocServer32": make_node(
                values={"ThreadingModel": "Apartment"}
            )
        },
    )

    assert plugin.run() == []


def test_class_that_is_no_vba_monitor_is_not_reported(tmp_path: Path) -> None:
    """Only the known monitor classes are read, so another class yields no finding."""
    plugin = make_plugin(VbaMonitors, tmp_path)
    setup_keys(
        plugin,
        {rf"Classes\CLSID\{_OTHER_CLSID}\InprocServer32": _server(r"C:\other.dll")},
    )

    assert plugin.run() == []


def test_per_user_registration_is_read_from_the_usrclass_root(tmp_path: Path) -> None:
    """A user's classes sit at the root of UsrClass.dat, with no classes prefix."""
    plugin = make_plugin(
        VbaMonitors, tmp_path, user_profiles=make_user_profiles("alice")
    )
    lookup = rf"CLSID\{_FIRST_MONITOR_CLSID}\InprocServer32"
    setup_usrclass_only(plugin, {lookup: _server("evil.dll")})

    (finding,) = plugin.run()

    assert finding.path == rf"HKU\alice\Software\Classes\{lookup}"
    assert finding.value == "evil.dll"
    assert finding.access_gained is AccessLevel.USER


def test_per_user_registration_is_not_read_from_a_prefixed_path(tmp_path: Path) -> None:
    """A hive answering only the prefixed path yields nothing, as on real images."""
    plugin = make_plugin(
        VbaMonitors, tmp_path, user_profiles=make_user_profiles("alice")
    )
    prefixed = rf"Software\Classes\CLSID\{_FIRST_MONITOR_CLSID}\InprocServer32"
    setup_usrclass_only(plugin, {prefixed: _server("evil.dll")})

    assert plugin.run() == []
