"""Tests for the ExplorerClsidHijack check."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1546.explorer_clsid_hijack import (
    ExplorerClsidHijack,
)

from .conftest import (
    make_node,
    make_plugin,
    make_user_profiles,
    setup_keys,
    setup_usrclass_only,
)

if TYPE_CHECKING:
    from pathlib import Path

_THIS_PC_COMMAND = r"CLSID\{20D04FE0-3AEA-1069-A2D8-08002B30309D}\shell\open\command"
_PAYLOAD = r"C:\Users\bob\AppData\Roaming\x.exe"


def test_machine_command_on_each_class_is_reported(tmp_path: Path) -> None:
    """A (Default) shell command on each of the three classes is a row of its own."""
    command_by_key = {
        r"CLSID\{52205fd8-5dfb-447d-801a-d0b52f2e83e1}\shell\opennewwindow\command": (
            r"C:\one.exe"
        ),
        _THIS_PC_COMMAND: r"C:\two.exe",
        r"CLSID\{450D8FBA-AD25-11D0-98A8-0800361B1103}\shell\open\command": (
            r"C:\three.exe"
        ),
    }
    plugin = make_plugin(ExplorerClsidHijack, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Classes\{key}": make_node(values={"(Default)": command})
            for key, command in command_by_key.items()
        },
    )

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"HKLM\SOFTWARE\Classes\{key}", command)
        for key, command in command_by_key.items()
    ]
    assert all(finding.check_id == "explorer_clsid_hijack" for finding in findings)
    assert all(finding.access_gained is AccessLevel.SYSTEM for finding in findings)


def test_user_command_is_read_from_the_usrclass_root(tmp_path: Path) -> None:
    """A user's command is read below the UsrClass.dat root, with no classes prefix."""
    plugin = make_plugin(
        ExplorerClsidHijack, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(plugin, {_THIS_PC_COMMAND: make_node(values={"(Default)": _PAYLOAD})})

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            rf"HKU\alice\SOFTWARE\Classes\{_THIS_PC_COMMAND}",
            _PAYLOAD,
            AccessLevel.USER,
        )
    ]


def test_user_command_is_read_out_of_usrclass_alone(tmp_path: Path) -> None:
    """A user's class registrations live in UsrClass.dat, so NTUSER.DAT is unread."""
    plugin = make_plugin(
        ExplorerClsidHijack, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_usrclass_only(
        plugin, {_THIS_PC_COMMAND: make_node(values={"(Default)": _PAYLOAD})}
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            rf"HKU\alice\SOFTWARE\Classes\{_THIS_PC_COMMAND}",
            _PAYLOAD,
            AccessLevel.USER,
        )
    ]


def test_user_command_on_an_undeclared_class_yields_no_row(tmp_path: Path) -> None:
    """A user's shell command on a CLSID outside the three classes yields no row."""
    plugin = make_plugin(
        ExplorerClsidHijack, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin,
        {
            r"CLSID\{11111111-2222-3333-4444-555555555555}\shell\open\command": (
                make_node(values={"(Default)": _PAYLOAD})
            )
        },
    )

    assert plugin.run() == []
