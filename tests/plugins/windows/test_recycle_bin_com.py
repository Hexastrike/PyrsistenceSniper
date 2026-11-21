"""Tests for the RecycleBinComExtension check."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1546.recycle_bin_com import (
    RecycleBinComExtension,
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

_RECYCLE_BIN = r"CLSID\{645FF040-5081-101B-9F08-00AA002F954E}"
_MACHINE = rf"HKLM\SOFTWARE\Classes\{_RECYCLE_BIN}"
_ALICE = rf"HKU\alice\Software\Classes\{_RECYCLE_BIN}"
_HANDLER_CLSID = "{deadbeef-0000-0000-0000-000000000000}"


def _command(command: str) -> object:
    """Build a verb command key holding one command line."""
    return make_node(name="command", values={"(Default)": command})


def _handlers(name: str, default_value: object = None) -> object:
    """Build a handlers key holding one handler subkey, with or without a default."""
    values = {} if default_value is None else {"(Default)": default_value}
    return make_node(children={name: make_node(name=name, values=values)})


def _server(dll_path: str) -> object:
    """Build an InprocServer32 key naming one DLL."""
    return make_node(name="InprocServer32", values={"(Default)": dll_path})


def test_each_machine_verb_command_is_reported(tmp_path: Path) -> None:
    """Explorer runs the verb command, so each hijacked verb is its own hit."""
    plugin = make_plugin(RecycleBinComExtension, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Classes\{_RECYCLE_BIN}\shell\open\command": _command("open.exe"),
            rf"Classes\{_RECYCLE_BIN}\shell\empty\command": _command("empty.exe"),
            rf"Classes\{_RECYCLE_BIN}\shell\explore\command": _command("explore.exe"),
        },
    )

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"{_MACHINE}\shell\open\command", "open.exe"),
        (rf"{_MACHINE}\shell\empty\command", "empty.exe"),
        (rf"{_MACHINE}\shell\explore\command", "explore.exe"),
    ]
    assert all(finding.check_id == "recycle_bin_com_extension" for finding in findings)
    assert all(finding.access_gained is AccessLevel.SYSTEM for finding in findings)


def test_handler_named_by_its_default_value_is_reported_with_its_dll(
    tmp_path: Path,
) -> None:
    """A handler subkey pointing at a CLSID is reported, resolved to its server."""
    plugin = make_plugin(RecycleBinComExtension, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Classes\{_RECYCLE_BIN}\shellex\ContextMenuHandlers": _handlers(
                "EvilHandler", _HANDLER_CLSID
            ),
            rf"Classes\CLSID\{_HANDLER_CLSID}\InprocServer32": _server(
                r"%SystemRoot%\system32\evil.dll"
            ),
        },
    )

    findings = plugin.run()

    assert len(findings) == 1
    assert findings[0].path == (
        rf"{_MACHINE}\shellex\ContextMenuHandlers\EvilHandler\(Default)"
    )
    assert findings[0].value == _HANDLER_CLSID
    assert findings[0].resolve_target == r"Windows\system32\evil.dll"


def test_drag_drop_handler_is_reported(tmp_path: Path) -> None:
    """DragDropHandlers is read beside ContextMenuHandlers."""
    plugin = make_plugin(RecycleBinComExtension, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Classes\{_RECYCLE_BIN}\shellex\DragDropHandlers": _handlers(
                "EvilHandler", _HANDLER_CLSID
            )
        },
    )

    assert [(finding.path, finding.value) for finding in plugin.run()] == [
        (rf"{_MACHINE}\shellex\DragDropHandlers\EvilHandler\(Default)", _HANDLER_CLSID)
    ]


def test_handler_registered_by_key_name_alone_is_reported(tmp_path: Path) -> None:
    """A handler subkey named by its CLSID with no value at all is still a handler."""
    plugin = make_plugin(RecycleBinComExtension, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Classes\{_RECYCLE_BIN}\shellex\ContextMenuHandlers": _handlers(
                _HANDLER_CLSID
            ),
            rf"Classes\CLSID\{_HANDLER_CLSID}\InprocServer32": _server(r"C:\evil.dll"),
        },
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.resolve_target) for finding in findings
    ] == [
        (
            rf"{_MACHINE}\shellex\ContextMenuHandlers\{_HANDLER_CLSID}",
            _HANDLER_CLSID,
            r"C:\evil.dll",
        )
    ]


def test_caption_beside_a_key_named_handler_is_not_reported_as_the_handler(
    tmp_path: Path,
) -> None:
    """The class is the key name; a caption in the default value names nothing."""
    plugin = make_plugin(RecycleBinComExtension, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Classes\{_RECYCLE_BIN}\shellex\ContextMenuHandlers": _handlers(
                _HANDLER_CLSID, "Some caption"
            )
        },
    )

    assert [(finding.path, finding.value) for finding in plugin.run()] == [
        (rf"{_MACHINE}\shellex\ContextMenuHandlers\{_HANDLER_CLSID}", _HANDLER_CLSID)
    ]


def test_handler_naming_no_class_is_not_reported(tmp_path: Path) -> None:
    """A subkey whose name and default value both name no class loads nothing."""
    plugin = make_plugin(RecycleBinComExtension, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Classes\{_RECYCLE_BIN}\shellex\ContextMenuHandlers": _handlers(
                "Leftover", "Some caption"
            )
        },
    )

    assert plugin.run() == []


def test_per_user_verb_command_is_reported_as_that_user(tmp_path: Path) -> None:
    """A user's own shadow of the Recycle Bin class needs no administrator."""
    plugin = make_plugin(
        RecycleBinComExtension, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_usrclass_only(
        plugin, {rf"{_RECYCLE_BIN}\shell\open\command": _command(r"C:\evil.exe")}
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [(rf"{_ALICE}\shell\open\command", r"C:\evil.exe", AccessLevel.USER)]


def test_per_user_handler_resolves_the_users_own_class_first(tmp_path: Path) -> None:
    """A handler class only the user registered is resolved from the user's hive."""
    plugin = make_plugin(
        RecycleBinComExtension, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_usrclass_only(
        plugin,
        {
            rf"{_RECYCLE_BIN}\shellex\ContextMenuHandlers": _handlers(_HANDLER_CLSID),
            rf"CLSID\{_HANDLER_CLSID}\InprocServer32": _server(
                r"%LOCALAPPDATA%\evil.dll"
            ),
        },
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.resolve_target) for finding in findings
    ] == [
        (
            rf"{_ALICE}\shellex\ContextMenuHandlers\{_HANDLER_CLSID}",
            _HANDLER_CLSID,
            r"Users\alice\AppData\Local\evil.dll",
        )
    ]
