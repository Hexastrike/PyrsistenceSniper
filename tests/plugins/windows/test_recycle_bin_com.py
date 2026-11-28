"""Tests for the RecycleBinComExtension check."""

from __future__ import annotations

from pathlib import Path

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1546.recycle_bin_com import (
    RecycleBinComExtension,
)
from pyrsistencesniper.windows.registry import RegistryNode

from .conftest import (
    key_lookup,
    make_node,
    make_plugin,
    make_user_profiles,
    setup_keys,
    setup_usrclass_only,
)

_MACHINE = r"HKLM\SOFTWARE\Classes"
_ALICE = r"HKU\alice\Software\Classes"
_RECYCLE_BIN = r"CLSID\{645FF040-5081-101B-9F08-00AA002F954E}"
_OPEN_COMMAND = rf"{_RECYCLE_BIN}\shell\open\command"
_EMPTY_COMMAND = rf"{_RECYCLE_BIN}\shell\empty\command"
_EXPLORE_COMMAND = rf"{_RECYCLE_BIN}\shell\explore\command"
_CONTEXT_MENU_HANDLERS = rf"{_RECYCLE_BIN}\shellex\ContextMenuHandlers"
_DRAG_DROP_HANDLERS = rf"{_RECYCLE_BIN}\shellex\DragDropHandlers"
_HANDLER_CLSID = "{deadbeef-0000-0000-0000-000000000000}"
_HANDLER_SERVER = rf"CLSID\{_HANDLER_CLSID}\InprocServer32"


def _command_key(command: str) -> RegistryNode:
    """Build a verb command key holding one command line."""
    return make_node(name="command", values={"(Default)": command})


def _handler_type_key(name: str, default_value: object = None) -> RegistryNode:
    """Build a handler type key holding one handler, with or without a default value."""
    values = {} if default_value is None else {"(Default)": default_value}
    return make_node(children={name: make_node(name=name, values=values)})


def _inproc_server(dll_path: str) -> RegistryNode:
    """Build an InprocServer32 key naming one DLL."""
    return make_node(name="InprocServer32", values={"(Default)": dll_path})


def _alice_plugin(tmp_path: Path) -> object:
    """Build the check over a context holding one user profile, alice."""
    return make_plugin(
        RecycleBinComExtension, tmp_path, user_profiles=make_user_profiles("alice")
    )


def test_each_machine_verb_command_is_reported(tmp_path: Path) -> None:
    """Explorer runs the verb command, so each hijacked verb is a row of its own."""
    plugin = make_plugin(RecycleBinComExtension, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Classes\{_OPEN_COMMAND}": _command_key("open.exe"),
            rf"Classes\{_EMPTY_COMMAND}": _command_key("empty.exe"),
            rf"Classes\{_EXPLORE_COMMAND}": _command_key("explore.exe"),
        },
    )

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"{_MACHINE}\{_OPEN_COMMAND}", "open.exe"),
        (rf"{_MACHINE}\{_EMPTY_COMMAND}", "empty.exe"),
        (rf"{_MACHINE}\{_EXPLORE_COMMAND}", "explore.exe"),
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
            rf"Classes\{_CONTEXT_MENU_HANDLERS}": _handler_type_key(
                "EvilHandler", _HANDLER_CLSID
            ),
            rf"Classes\{_HANDLER_SERVER}": _inproc_server(
                r"%SystemRoot%\system32\evil.dll"
            ),
        },
    )

    assert [
        (finding.path, finding.value, finding.resolve_target)
        for finding in plugin.run()
    ] == [
        (
            rf"{_MACHINE}\{_CONTEXT_MENU_HANDLERS}\EvilHandler\(Default)",
            _HANDLER_CLSID,
            r"Windows\system32\evil.dll",
        )
    ]


def test_drag_drop_handler_is_reported(tmp_path: Path) -> None:
    """DragDropHandlers is read beside ContextMenuHandlers."""
    plugin = make_plugin(RecycleBinComExtension, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Classes\{_DRAG_DROP_HANDLERS}": _handler_type_key(
                "EvilHandler", _HANDLER_CLSID
            )
        },
    )

    assert [(finding.path, finding.value) for finding in plugin.run()] == [
        (
            rf"{_MACHINE}\{_DRAG_DROP_HANDLERS}\EvilHandler\(Default)",
            _HANDLER_CLSID,
        )
    ]


def test_handler_registered_by_key_name_alone_is_reported(tmp_path: Path) -> None:
    """A handler subkey named by its CLSID with no value at all is still a handler."""
    plugin = make_plugin(RecycleBinComExtension, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Classes\{_CONTEXT_MENU_HANDLERS}": _handler_type_key(_HANDLER_CLSID),
            rf"Classes\{_HANDLER_SERVER}": _inproc_server(r"C:\evil.dll"),
        },
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.resolve_target) for finding in findings
    ] == [
        (
            rf"{_MACHINE}\{_CONTEXT_MENU_HANDLERS}\{_HANDLER_CLSID}",
            _HANDLER_CLSID,
            r"C:\evil.dll",
        )
    ]


def test_caption_beside_a_key_named_handler_is_left_out(tmp_path: Path) -> None:
    """The class is the key name; a caption in the default value names nothing."""
    plugin = make_plugin(RecycleBinComExtension, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Classes\{_CONTEXT_MENU_HANDLERS}": _handler_type_key(
                _HANDLER_CLSID, "Some caption"
            )
        },
    )

    assert [(finding.path, finding.value) for finding in plugin.run()] == [
        (rf"{_MACHINE}\{_CONTEXT_MENU_HANDLERS}\{_HANDLER_CLSID}", _HANDLER_CLSID)
    ]


def test_handler_naming_no_class_yields_no_row(tmp_path: Path) -> None:
    """A subkey whose name and default value both name no class loads nothing."""
    plugin = make_plugin(RecycleBinComExtension, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Classes\{_CONTEXT_MENU_HANDLERS}": _handler_type_key(
                "Leftover", "Some caption"
            )
        },
    )

    assert plugin.run() == []


def test_handler_naming_a_file_by_default_value_is_reported(tmp_path: Path) -> None:
    """A handler default value holding a path is reported with no class to resolve."""
    plugin = make_plugin(RecycleBinComExtension, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Classes\{_CONTEXT_MENU_HANDLERS}": _handler_type_key(
                "EvilHandler", r"C:\ProgramData\evil.dll"
            )
        },
    )

    assert [
        (finding.path, finding.value, finding.resolve_target)
        for finding in plugin.run()
    ] == [
        (
            rf"{_MACHINE}\{_CONTEXT_MENU_HANDLERS}\EvilHandler\(Default)",
            r"C:\ProgramData\evil.dll",
            "",
        )
    ]


def test_key_named_handler_naming_another_class_by_value_yields_both(
    tmp_path: Path,
) -> None:
    """A handler key named by one CLSID whose default names another yields both rows."""
    plugin = make_plugin(RecycleBinComExtension, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Classes\{_CONTEXT_MENU_HANDLERS}": _handler_type_key(
                _HANDLER_CLSID, "{0badf00d-0000-0000-0000-000000000000}"
            )
        },
    )

    assert [(finding.path, finding.value) for finding in plugin.run()] == [
        (rf"{_MACHINE}\{_CONTEXT_MENU_HANDLERS}\{_HANDLER_CLSID}", _HANDLER_CLSID),
        (
            rf"{_MACHINE}\{_CONTEXT_MENU_HANDLERS}\{_HANDLER_CLSID}\(Default)",
            "{0badf00d-0000-0000-0000-000000000000}",
        ),
    ]


def test_key_named_handler_repeating_its_class_by_value_counts_once(
    tmp_path: Path,
) -> None:
    """A default value repeating the key's CLSID in other letter case counts once."""
    plugin = make_plugin(RecycleBinComExtension, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Classes\{_CONTEXT_MENU_HANDLERS}": _handler_type_key(
                _HANDLER_CLSID, _HANDLER_CLSID.upper()
            )
        },
    )

    assert [(finding.path, finding.value) for finding in plugin.run()] == [
        (
            rf"{_MACHINE}\{_CONTEXT_MENU_HANDLERS}\{_HANDLER_CLSID}\(Default)",
            _HANDLER_CLSID.upper(),
        )
    ]


def test_per_user_verb_command_is_reported_as_that_user(tmp_path: Path) -> None:
    """A user's own shadow of the Recycle Bin class needs no administrator."""
    plugin = _alice_plugin(tmp_path)
    setup_usrclass_only(plugin, {_OPEN_COMMAND: _command_key(r"C:\evil.exe")})

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [(rf"{_ALICE}\{_OPEN_COMMAND}", r"C:\evil.exe", AccessLevel.USER)]


def test_per_user_handler_resolves_the_users_own_class_first(tmp_path: Path) -> None:
    """A handler class only the user registered is resolved from the user's hive."""
    plugin = _alice_plugin(tmp_path)
    setup_usrclass_only(
        plugin,
        {
            _CONTEXT_MENU_HANDLERS: _handler_type_key(_HANDLER_CLSID),
            _HANDLER_SERVER: _inproc_server(r"%LOCALAPPDATA%\evil.dll"),
        },
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.resolve_target) for finding in findings
    ] == [
        (
            rf"{_ALICE}\{_CONTEXT_MENU_HANDLERS}\{_HANDLER_CLSID}",
            _HANDLER_CLSID,
            r"Users\alice\AppData\Local\evil.dll",
        )
    ]


def test_user_handler_resolves_in_a_scan_without_software(tmp_path: Path) -> None:
    """With no SOFTWARE hive, a user's handler resolves from the user's own classes."""
    plugin = _alice_plugin(tmp_path)
    plugin.context.hive_path.return_value = None
    setup_usrclass_only(
        plugin,
        {
            _CONTEXT_MENU_HANDLERS: _handler_type_key(_HANDLER_CLSID),
            _HANDLER_SERVER: _inproc_server(r"C:\evil.dll"),
        },
    )

    assert [
        (finding.path, finding.resolve_target, finding.access_gained)
        for finding in plugin.run()
    ] == [
        (
            rf"{_ALICE}\{_CONTEXT_MENU_HANDLERS}\{_HANDLER_CLSID}",
            r"C:\evil.dll",
            AccessLevel.USER,
        )
    ]


def test_verb_command_of_the_32_bit_view_is_reported_for_32_bit_programs(
    tmp_path: Path,
) -> None:
    """32-bit programs read the Recycle Bin class below Wow6432Node."""
    plugin = make_plugin(RecycleBinComExtension, tmp_path)
    setup_keys(
        plugin, {rf"Classes\Wow6432Node\{_EMPTY_COMMAND}": _command_key("empty32.exe")}
    )

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in plugin.run()
    ] == [
        (rf"{_MACHINE}\Wow6432Node\{_EMPTY_COMMAND}", "empty32.exe", AccessLevel.SYSTEM)
    ]


def test_users_32_bit_handler_resolves_in_the_machines_32_bit_classes(
    tmp_path: Path,
) -> None:
    """A 32-bit handler class resolves below Wow6432Node, past the native server."""
    plugin = _alice_plugin(tmp_path)
    user_keys = key_lookup(
        {rf"Wow6432Node\{_CONTEXT_MENU_HANDLERS}": _handler_type_key(_HANDLER_CLSID)}
    )
    machine_keys = key_lookup(
        {
            rf"Classes\{_HANDLER_SERVER}": _inproc_server(r"C:\a64.dll"),
            rf"Classes\Wow6432Node\{_HANDLER_SERVER}": _inproc_server(r"C:\a32.dll"),
        }
    )

    def _open_hive(hive_file: Path) -> str:
        """Name the hive file being opened, which the check passes onward."""
        return Path(hive_file).name.lower()

    def _open_key(hive: str, key_path: str) -> object | None:
        """Answer user keys out of UsrClass.dat and machine keys out of the rest."""
        return (user_keys if hive == "usrclass.dat" else machine_keys)(hive, key_path)

    plugin.registry.open_hive.side_effect = _open_hive
    plugin.registry.open_key.side_effect = _open_key

    assert [(finding.path, finding.resolve_target) for finding in plugin.run()] == [
        (
            rf"{_ALICE}\Wow6432Node\{_CONTEXT_MENU_HANDLERS}\{_HANDLER_CLSID}",
            r"C:\a32.dll",
        )
    ]


def test_handler_of_a_users_32_bit_view_resolves_in_that_view_first(
    tmp_path: Path,
) -> None:
    """A user's 32-bit handler class is resolved from the user's Wow6432Node CLSID."""
    plugin = _alice_plugin(tmp_path)
    setup_usrclass_only(
        plugin,
        {
            rf"Wow6432Node\{_CONTEXT_MENU_HANDLERS}": _handler_type_key(_HANDLER_CLSID),
            rf"Wow6432Node\{_HANDLER_SERVER}": _inproc_server(
                r"%LOCALAPPDATA%\evil32.dll"
            ),
        },
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.resolve_target, finding.access_gained)
        for finding in findings
    ] == [
        (
            rf"{_ALICE}\Wow6432Node\{_CONTEXT_MENU_HANDLERS}\{_HANDLER_CLSID}",
            r"Users\alice\AppData\Local\evil32.dll",
            AccessLevel.USER,
        )
    ]
