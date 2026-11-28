"""Tests for the Load value, Browser Helper Object and AppKey checks (T1547.001)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.plugins.windows.T1547.explorer import (
    ExplorerAppKey,
    ExplorerBrowserHelperObjects,
    ExplorerLoad,
)

from .conftest import (
    make_node,
    make_plugin,
    make_user_profiles,
    setup_keys,
    shipped_profile,
)

if TYPE_CHECKING:
    from pathlib import Path

    from pyrsistencesniper.windows.registry import RegistryNode

_WINDOWS_KEY = r"Microsoft\Windows NT\CurrentVersion\Windows"
_BHO_KEY = r"Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects"
_WOW64_BHO_KEY = rf"Wow6432Node\{_BHO_KEY}"
_BHO_PATH = rf"HKLM\SOFTWARE\{_BHO_KEY}"
_WOW64_BHO_PATH = rf"HKLM\SOFTWARE\{_WOW64_BHO_KEY}"
_NATIVE_CLASSES = "Classes"
_WOW64_CLASSES = r"Classes\Wow6432Node"
_BHO_CLSID = "{BHO-CLSID}"
_EDGE_HELPER_CLSID = "{1FD49718-1D00-4B19-AF5F-070AF6D5D54C}"
_EDGE_HELPER_FOLDER = (
    r"C:\Program Files (x86)\Microsoft\Edge\Application\158.0.4370.33\BHO"
)
_EDGE_HELPER_DLL = rf"{_EDGE_HELPER_FOLDER}\ie_to_edge_bho.dll"
_EDGE_HELPER_DLL_64 = rf"{_EDGE_HELPER_FOLDER}\ie_to_edge_bho_64.dll"
_APP_KEY = r"Microsoft\Windows\CurrentVersion\Explorer\AppKey"
_APP_KEY_PATH = rf"HKLM\SOFTWARE\{_APP_KEY}"
_PAYLOAD = r"C:\evil\payload.exe"


def _reported(findings: list[Finding]) -> list[tuple[str, str]]:
    """Return the path and value of every finding, in the order reported."""
    return [(finding.path, finding.value) for finding in findings]


def _helper_list(clsid: str = _BHO_CLSID) -> RegistryNode:
    """Build a Browser Helper Objects key registering one helper class."""
    return make_node(children={clsid: make_node()})


def _server_key(class_root: str, clsid: str = _BHO_CLSID) -> str:
    """Return the InprocServer32 key of a CLSID below one machine class root."""
    return rf"{class_root}\CLSID\{clsid}\InprocServer32"


def _inproc_server(dll_path: str) -> RegistryNode:
    """Build an InprocServer32 key whose default value names a DLL."""
    return make_node(values={"(Default)": dll_path})


def test_machine_load_value_yields_no_row(tmp_path: Path) -> None:
    """Explorer reads Load from the user's hive alone, so a machine value is skipped."""
    plugin = make_plugin(
        ExplorerLoad, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(plugin, {_WINDOWS_KEY: make_node(values={"Load": _PAYLOAD})})

    assert plugin.run() == []


@pytest.mark.parametrize("value_name", ["Load", "Run"])
def test_user_load_and_run_values_are_reported(tmp_path: Path, value_name: str) -> None:
    """A user can set Load and Run in the user's own hive without elevation."""
    plugin = make_plugin(
        ExplorerLoad, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin,
        {rf"SOFTWARE\{_WINDOWS_KEY}": make_node(values={value_name: _PAYLOAD})},
    )

    findings = plugin.run()

    assert _reported(findings) == [
        (rf"HKU\alice\SOFTWARE\{_WINDOWS_KEY}\{value_name}", _PAYLOAD)
    ]
    assert findings[0].access_gained is AccessLevel.USER


def test_helper_is_reported_by_the_dll_its_class_loads(tmp_path: Path) -> None:
    """A helper whose CLSID resolves is reported by the DLL its class registers."""
    plugin = make_plugin(ExplorerBrowserHelperObjects, tmp_path)
    setup_keys(
        plugin,
        {
            _BHO_KEY: _helper_list(),
            _server_key(_NATIVE_CLASSES): _inproc_server(r"C:\bho.dll"),
        },
    )

    findings = plugin.run()

    assert _reported(findings) == [(rf"{_BHO_PATH}\{_BHO_CLSID}", r"C:\bho.dll")]
    assert findings[0].access_gained is AccessLevel.SYSTEM


def test_helper_of_the_32_bit_list_is_reported_by_its_32_bit_class(
    tmp_path: Path,
) -> None:
    """A 32-bit helper is listed, and its class registered, in the Wow6432Node view."""
    plugin = make_plugin(ExplorerBrowserHelperObjects, tmp_path)
    setup_keys(
        plugin,
        {
            _WOW64_BHO_KEY: _helper_list(),
            _server_key(_WOW64_CLASSES): _inproc_server(r"C:\bho32.dll"),
        },
    )

    findings = plugin.run()

    assert _reported(findings) == [
        (rf"{_WOW64_BHO_PATH}\{_BHO_CLSID}", r"C:\bho32.dll")
    ]
    assert findings[0].access_gained is AccessLevel.SYSTEM


def test_helper_listed_in_both_views_names_the_dll_of_each_view(tmp_path: Path) -> None:
    """Edge's IE-to-Edge helper is reported from each list with that view's DLL."""
    plugin = make_plugin(ExplorerBrowserHelperObjects, tmp_path)
    setup_keys(
        plugin,
        {
            _BHO_KEY: _helper_list(_EDGE_HELPER_CLSID),
            _WOW64_BHO_KEY: _helper_list(_EDGE_HELPER_CLSID),
            _server_key(_NATIVE_CLASSES, _EDGE_HELPER_CLSID): _inproc_server(
                _EDGE_HELPER_DLL_64
            ),
            _server_key(_WOW64_CLASSES, _EDGE_HELPER_CLSID): _inproc_server(
                _EDGE_HELPER_DLL
            ),
        },
    )

    assert _reported(plugin.run()) == [
        (rf"{_BHO_PATH}\{_EDGE_HELPER_CLSID}", _EDGE_HELPER_DLL_64),
        (rf"{_WOW64_BHO_PATH}\{_EDGE_HELPER_CLSID}", _EDGE_HELPER_DLL),
    ]


def test_native_helper_is_reported_by_clsid_with_a_32_bit_class_alone(
    tmp_path: Path,
) -> None:
    """A 64-bit browser looks up the native list's CLSID in the native classes only."""
    plugin = make_plugin(ExplorerBrowserHelperObjects, tmp_path)
    setup_keys(
        plugin,
        {
            _BHO_KEY: _helper_list(),
            _server_key(_WOW64_CLASSES): _inproc_server(r"C:\bho32.dll"),
        },
    )

    assert _reported(plugin.run()) == [(rf"{_BHO_PATH}\{_BHO_CLSID}", _BHO_CLSID)]


def test_helper_without_a_registered_class_is_reported_by_clsid(tmp_path: Path) -> None:
    """An unresolvable CLSID is still reported; a dangling BHO is itself suspect."""
    plugin = make_plugin(ExplorerBrowserHelperObjects, tmp_path)
    setup_keys(plugin, {_BHO_KEY: _helper_list()})

    assert _reported(plugin.run()) == [(rf"{_BHO_PATH}\{_BHO_CLSID}", _BHO_CLSID)]


def test_image_without_a_software_hive_yields_no_helper(tmp_path: Path) -> None:
    """Without a SOFTWARE hive to open, the check reads no helper list."""
    plugin = make_plugin(ExplorerBrowserHelperObjects, tmp_path)

    assert plugin.run() == []


@pytest.mark.parametrize(
    "dll_path", [_EDGE_HELPER_DLL_64, _EDGE_HELPER_DLL], ids=["native", "wow64"]
)
def test_shipped_profile_rates_the_signed_edge_helper_info(dll_path: str) -> None:
    """The Microsoft-signed IE-to-Edge helper DLL of either view rates INFO."""
    policy = shipped_profile().policy_for("explorer_bho")
    finding = Finding(
        value=dll_path, signer="Microsoft Corporation", check_id="explorer_bho"
    )

    assert policy.classify(finding) is Severity.INFO


def test_shell_execute_value_is_reported(tmp_path: Path) -> None:
    """ShellExecute binds a keyboard key to a command line, which is execution."""
    child = make_node(values={"ShellExecute": r"C:\evil.exe"})
    plugin = make_plugin(ExplorerAppKey, tmp_path)
    setup_keys(plugin, {_APP_KEY: make_node(children={"18": child})})

    findings = plugin.run()

    assert _reported(findings) == [
        (rf"{_APP_KEY_PATH}\18\ShellExecute", r"C:\evil.exe")
    ]
    assert findings[0].access_gained is AccessLevel.SYSTEM


def test_association_value_is_reported(tmp_path: Path) -> None:
    """An Association value launches the handler of the file type it names."""
    child = make_node(values={"Association": "evilapp"})
    plugin = make_plugin(ExplorerAppKey, tmp_path)
    setup_keys(plugin, {_APP_KEY: make_node(children={"7": child})})

    assert _reported(plugin.run()) == [(rf"{_APP_KEY_PATH}\7\Association", "evilapp")]


def test_both_values_of_one_app_key_are_reported(tmp_path: Path) -> None:
    """The two values are independent launch paths, so each is its own finding."""
    child = make_node(values={"Association": "myapp", "ShellExecute": r"C:\app.exe"})
    plugin = make_plugin(ExplorerAppKey, tmp_path)
    setup_keys(plugin, {_APP_KEY: make_node(children={"15": child})})

    assert _reported(plugin.run()) == [
        (rf"{_APP_KEY_PATH}\15\ShellExecute", r"C:\app.exe"),
        (rf"{_APP_KEY_PATH}\15\Association", "myapp"),
    ]


def test_user_app_key_is_reported(tmp_path: Path) -> None:
    """Explorer reads a user's AppKey entry before the machine's, without elevation."""
    child = make_node(values={"ShellExecute": _PAYLOAD})
    plugin = make_plugin(
        ExplorerAppKey, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(plugin, {rf"SOFTWARE\{_APP_KEY}": make_node(children={"18": child})})

    findings = plugin.run()

    assert _reported(findings) == [
        (rf"HKU\alice\SOFTWARE\{_APP_KEY}\18\ShellExecute", _PAYLOAD)
    ]
    assert findings[0].access_gained is AccessLevel.USER


def test_registered_app_value_of_an_app_key_is_left_out(tmp_path: Path) -> None:
    """A RegisteredApp value names a client category, which yields no row."""
    child = make_node(values={"RegisteredApp": "Media"})
    plugin = make_plugin(ExplorerAppKey, tmp_path)
    setup_keys(plugin, {_APP_KEY: make_node(children={"16": child})})

    assert plugin.run() == []
