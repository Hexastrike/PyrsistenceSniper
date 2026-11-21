"""Tests for the Load value, Browser Helper Object and AppKey checks (T1547.001)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1547.explorer import (
    ExplorerAppKey,
    ExplorerBrowserHelperObjects,
    ExplorerLoad,
)

from .conftest import make_node, make_plugin, make_user_profiles, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

    from pyrsistencesniper.core.models import Finding

_BHO_KEY = r"Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects"
_BHO_PATH = (
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects"
)
_BHO_CLSID = "{BHO-CLSID}"
_APP_KEY = r"Microsoft\Windows\CurrentVersion\Explorer\AppKey"
_APP_KEY_PATH = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\AppKey"
_PAYLOAD = r"C:\evil\payload.exe"


def _reported(findings: list[Finding]) -> list[tuple[str, str]]:
    """Return the path and value of every finding, in the order reported."""
    return [(finding.path, finding.value) for finding in findings]


def _helper_objects() -> object:
    """Build a Browser Helper Objects key registering one helper class."""
    return make_node(children={_BHO_CLSID: make_node(name=_BHO_CLSID)})


class TestExplorerLoad:
    """Cases for the Load value of the Windows NT CurrentVersion\\Windows key."""

    def test_machine_load_value_is_reported(self, tmp_path: Path) -> None:
        """The machine Load value starts its program at every user's logon."""
        plugin = make_plugin(ExplorerLoad, tmp_path)
        setup_keys(
            plugin,
            {
                r"Microsoft\Windows NT\CurrentVersion\Windows": make_node(
                    values={"Load": _PAYLOAD}
                )
            },
        )

        findings = plugin.run()

        assert _reported(findings) == [
            (
                r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\Load",
                _PAYLOAD,
            )
        ]
        assert findings[0].access_gained is AccessLevel.SYSTEM

    def test_user_load_value_is_reported(self, tmp_path: Path) -> None:
        """A user can set the Load value of the user's own hive without elevation."""
        plugin = make_plugin(
            ExplorerLoad, tmp_path, user_profiles=make_user_profiles("alice")
        )
        setup_keys(
            plugin,
            {
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows": make_node(
                    values={"Load": _PAYLOAD}
                )
            },
        )

        findings = plugin.run()

        assert _reported(findings) == [
            (
                r"HKU\alice\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows\Load",
                _PAYLOAD,
            )
        ]
        assert findings[0].access_gained is AccessLevel.USER


class TestBrowserHelperObjects:
    """Cases for browser helper objects, named by DLL once the CLSID resolves."""

    def test_helper_is_reported_by_the_dll_its_class_loads(
        self, tmp_path: Path
    ) -> None:
        """A BHO whose CLSID resolves is reported by the DLL Explorer loads."""
        plugin = make_plugin(ExplorerBrowserHelperObjects, tmp_path)
        setup_keys(
            plugin,
            {
                _BHO_KEY: _helper_objects(),
                rf"Classes\CLSID\{_BHO_CLSID}\InprocServer32": make_node(
                    values={"(Default)": r"C:\bho.dll"}
                ),
            },
        )

        findings = plugin.run()

        assert _reported(findings) == [(rf"{_BHO_PATH}\{_BHO_CLSID}", r"C:\bho.dll")]
        assert findings[0].access_gained is AccessLevel.SYSTEM

    def test_helper_class_of_the_32_bit_view_is_resolved(self, tmp_path: Path) -> None:
        """A 32-bit helper registers its class under Classes\\Wow6432Node only."""
        plugin = make_plugin(ExplorerBrowserHelperObjects, tmp_path)
        setup_keys(
            plugin,
            {
                _BHO_KEY: _helper_objects(),
                rf"Classes\Wow6432Node\CLSID\{_BHO_CLSID}\InprocServer32": make_node(
                    values={"(Default)": r"C:\bho32.dll"}
                ),
            },
        )

        assert _reported(plugin.run()) == [
            (rf"{_BHO_PATH}\{_BHO_CLSID}", r"C:\bho32.dll")
        ]

    def test_helper_without_a_registered_class_is_reported_by_clsid(
        self, tmp_path: Path
    ) -> None:
        """An unresolvable CLSID is still reported; a dangling BHO is itself suspect."""
        plugin = make_plugin(ExplorerBrowserHelperObjects, tmp_path)
        setup_keys(plugin, {_BHO_KEY: _helper_objects()})

        assert _reported(plugin.run()) == [(rf"{_BHO_PATH}\{_BHO_CLSID}", _BHO_CLSID)]


class TestAppKeys:
    """Cases for AppKey children, each carrying two independent launch values."""

    def test_shell_execute_value_is_reported(self, tmp_path: Path) -> None:
        """ShellExecute binds a keyboard key to a command line, which is execution."""
        child = make_node(name="18", values={"ShellExecute": r"C:\evil.exe"})
        plugin = make_plugin(ExplorerAppKey, tmp_path)
        setup_keys(plugin, {_APP_KEY: make_node(children={"18": child})})

        findings = plugin.run()

        assert _reported(findings) == [
            (rf"{_APP_KEY_PATH}\18\ShellExecute", r"C:\evil.exe")
        ]
        assert findings[0].access_gained is AccessLevel.SYSTEM

    def test_association_value_is_reported(self, tmp_path: Path) -> None:
        """Association reaches the same execution through a file-type handler."""
        child = make_node(name="7", values={"Association": "evilapp"})
        plugin = make_plugin(ExplorerAppKey, tmp_path)
        setup_keys(plugin, {_APP_KEY: make_node(children={"7": child})})

        assert _reported(plugin.run()) == [
            (rf"{_APP_KEY_PATH}\7\Association", "evilapp")
        ]

    def test_both_values_of_one_key_are_reported(self, tmp_path: Path) -> None:
        """The two values are independent launch paths, so each is its own finding."""
        child = make_node(
            name="15",
            values={"Association": "myapp", "ShellExecute": r"C:\app.exe"},
        )
        plugin = make_plugin(ExplorerAppKey, tmp_path)
        setup_keys(plugin, {_APP_KEY: make_node(children={"15": child})})

        assert _reported(plugin.run()) == [
            (rf"{_APP_KEY_PATH}\15\ShellExecute", r"C:\app.exe"),
            (rf"{_APP_KEY_PATH}\15\Association", "myapp"),
        ]

    def test_other_values_of_an_app_key_are_not_reported(self, tmp_path: Path) -> None:
        """Only the two launch values run anything; the rest describe the key."""
        child = make_node(name="16", values={"RegisteredApp": "Media"})
        plugin = make_plugin(ExplorerAppKey, tmp_path)
        setup_keys(plugin, {_APP_KEY: make_node(children={"16": child})})

        assert plugin.run() == []
