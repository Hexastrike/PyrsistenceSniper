"""Tests for the Explorer context menu handler check (T1547.001)."""

from __future__ import annotations

from pathlib import Path

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.plugins.windows.T1547.explorer_context_menu import (
    ExplorerContextMenu,
)
from pyrsistencesniper.windows.context import UserProfile
from pyrsistencesniper.windows.registry import RegistryNode

from .conftest import (
    make_node,
    make_plugin,
    make_user_profiles,
    setup_keys,
    setup_usrclass_only,
    shipped_profile,
)

_USER_HANDLERS_KEY = r"Directory\shellex\ContextMenuHandlers"
_MACHINE_HANDLERS_KEY = rf"Classes\{_USER_HANDLERS_KEY}"
_MACHINE_HANDLERS_PATH = rf"HKLM\SOFTWARE\{_MACHINE_HANDLERS_KEY}"
_USER_HANDLERS_PATH = rf"HKU\alice\Software\Classes\{_USER_HANDLERS_KEY}"
_HANDLER_CLSID = "{AAAA-BBBB}"
_TASKBAND_PIN_CLSID = "{90AA3A4E-1CBA-4233-B8BB-535773D48449}"
_USER_NATIVE_SERVER_KEY = rf"CLSID\{_HANDLER_CLSID}\InprocServer32"
_USER_WOW64_SERVER_KEY = rf"Wow6432Node\{_USER_NATIVE_SERVER_KEY}"
_NATIVE_SERVER_KEY = rf"Classes\{_USER_NATIVE_SERVER_KEY}"
_WOW64_SERVER_KEY = rf"Classes\{_USER_WOW64_SERVER_KEY}"
_TASKBAND_PIN_SERVER_KEY = rf"Classes\CLSID\{_TASKBAND_PIN_CLSID}\InprocServer32"
_EVIL_DLL = r"C:\Users\bob\AppData\Roaming\evil.dll"
_EVIL_32_BIT_DLL = r"C:\Users\bob\AppData\Roaming\evil32.dll"
_SHELL32 = r"C:\Windows\System32\shell32.dll"
_ONEDRIVE_FOLDER = r"C:\Users\alice\AppData\Local\Microsoft\OneDrive\26.150.0804.0011"
_SHIPPED_POLICY = shipped_profile().policy_for("explorer_context_menu")
_MACHINE_SEVEN_ZIP_HANDLER = (
    r"HKLM\SOFTWARE\Classes\*\shellex\ContextMenuHandlers\7-Zip"
)
_USER_SEVEN_ZIP_HANDLER = (
    r"HKU\alice\Software\Classes\*\shellex\ContextMenuHandlers\7-Zip"
)


def _handler_tree(handler_name: str, default_value: str | None) -> RegistryNode:
    """Build a ContextMenuHandlers key holding one handler subkey."""
    values = {} if default_value is None else {"(Default)": default_value}
    return make_node(children={handler_name: make_node(handler_name, values)})


def _inproc_server(dll_path: str) -> RegistryNode:
    """Build the InprocServer32 key of a class served by the given DLL."""
    return make_node(values={"(Default)": dll_path})


def _reported(findings: list[Finding]) -> list[tuple[str, str]]:
    """Return the path and value of every finding, in the order reported."""
    return [(finding.path, finding.value) for finding in findings]


def _alice_plugin(tmp_path: Path) -> object:
    """Build the check over a context holding one user profile, alice."""
    return make_plugin(
        ExplorerContextMenu, tmp_path, user_profiles=make_user_profiles("alice")
    )


def test_handler_clsid_is_resolved_to_its_dll(tmp_path: Path) -> None:
    """A machine handler is reported by the DLL its CLSID resolves to, as SYSTEM."""
    plugin = make_plugin(ExplorerContextMenu, tmp_path)
    setup_keys(
        plugin,
        {
            _MACHINE_HANDLERS_KEY: _handler_tree("EvilHandler", _HANDLER_CLSID),
            _NATIVE_SERVER_KEY: _inproc_server(_EVIL_DLL),
        },
    )

    findings = plugin.run()

    assert _reported(findings) == [
        (rf"{_MACHINE_HANDLERS_PATH}\EvilHandler", _EVIL_DLL)
    ]
    assert findings[0].access_gained is AccessLevel.SYSTEM
    assert findings[0].mitre_id == "T1547.001"


def test_description_names_both_programs_that_load_a_handler(tmp_path: Path) -> None:
    """Each row says Explorer reads the native view and 32-bit programs the other."""
    plugin = make_plugin(ExplorerContextMenu, tmp_path)
    setup_keys(plugin, {_MACHINE_HANDLERS_KEY: _handler_tree("Evil", _EVIL_DLL)})

    assert [finding.description for finding in plugin.run()] == [
        "ContextMenuHandlers are COM DLLs loaded on right-click: in Explorer from the "
        "native view of the class registration, and in 32-bit programs such as their "
        "file dialogs from the Wow6432Node view. A handler registered in a user's "
        "UsrClass.dat wins over the machine-wide SOFTWARE\\Classes entry and needs "
        "no administrator rights."
    ]


def test_handler_class_of_the_32_bit_view_alone_is_resolved(tmp_path: Path) -> None:
    """A 32-bit shell extension registers its DLL under Classes\\Wow6432Node."""
    plugin = make_plugin(ExplorerContextMenu, tmp_path)
    setup_keys(
        plugin,
        {
            _MACHINE_HANDLERS_KEY: _handler_tree("EvilHandler", _HANDLER_CLSID),
            _WOW64_SERVER_KEY: _inproc_server(_EVIL_32_BIT_DLL),
        },
    )

    assert _reported(plugin.run()) == [
        (rf"{_MACHINE_HANDLERS_PATH}\EvilHandler", _EVIL_32_BIT_DLL)
    ]


def test_server_of_each_view_is_reported_for_one_handler(tmp_path: Path) -> None:
    """Explorer loads the native server and 32-bit programs the Wow6432Node one."""
    plugin = make_plugin(ExplorerContextMenu, tmp_path)
    setup_keys(
        plugin,
        {
            _MACHINE_HANDLERS_KEY: _handler_tree("7-Zip", _HANDLER_CLSID),
            _NATIVE_SERVER_KEY: _inproc_server(_EVIL_DLL),
            _WOW64_SERVER_KEY: _inproc_server(_EVIL_32_BIT_DLL),
        },
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (rf"{_MACHINE_HANDLERS_PATH}\7-Zip", _EVIL_DLL, AccessLevel.SYSTEM),
        (rf"{_MACHINE_HANDLERS_PATH}\7-Zip", _EVIL_32_BIT_DLL, AccessLevel.SYSTEM),
    ]


@pytest.mark.parametrize(
    "wow64_server",
    [_SHELL32, _SHELL32.upper()],
    ids=["same_spelling", "other_letter_case"],
)
def test_server_both_views_name_is_reported_once(
    tmp_path: Path, wow64_server: str
) -> None:
    """Two views naming one file count once, in the native view's letter case."""
    plugin = make_plugin(ExplorerContextMenu, tmp_path)
    setup_keys(
        plugin,
        {
            _MACHINE_HANDLERS_KEY: _handler_tree("Sharing", _HANDLER_CLSID),
            _NATIVE_SERVER_KEY: _inproc_server(_SHELL32),
            _WOW64_SERVER_KEY: _inproc_server(wow64_server),
        },
    )

    assert _reported(plugin.run()) == [(rf"{_MACHINE_HANDLERS_PATH}\Sharing", _SHELL32)]


def test_handler_keyed_by_its_clsid_is_resolved(tmp_path: Path) -> None:
    """Windows registers its own handlers under the CLSID with a caption inside."""
    plugin = make_plugin(ExplorerContextMenu, tmp_path)
    setup_keys(
        plugin,
        {
            _MACHINE_HANDLERS_KEY: _handler_tree(_TASKBAND_PIN_CLSID, "Taskband Pin"),
            _TASKBAND_PIN_SERVER_KEY: _inproc_server(_SHELL32),
        },
    )

    assert _reported(plugin.run()) == [
        (rf"{_MACHINE_HANDLERS_PATH}\{_TASKBAND_PIN_CLSID}", _SHELL32)
    ]


def test_handler_keyed_by_an_unregistered_clsid_is_reported(tmp_path: Path) -> None:
    """A planted handler of the stock form is reported though its class is missing."""
    plugin = make_plugin(ExplorerContextMenu, tmp_path)
    setup_keys(
        plugin,
        {_MACHINE_HANDLERS_KEY: _handler_tree(_TASKBAND_PIN_CLSID, "Taskband Pin")},
    )

    assert _reported(plugin.run()) == [
        (rf"{_MACHINE_HANDLERS_PATH}\{_TASKBAND_PIN_CLSID}", _TASKBAND_PIN_CLSID)
    ]


def test_handler_keyed_by_its_clsid_needs_no_default_value(tmp_path: Path) -> None:
    """A CLSID key name is the registration; the caption beside it is optional."""
    plugin = make_plugin(ExplorerContextMenu, tmp_path)
    setup_keys(
        plugin,
        {
            _MACHINE_HANDLERS_KEY: _handler_tree(_HANDLER_CLSID, None),
            _NATIVE_SERVER_KEY: _inproc_server(_EVIL_DLL),
        },
    )

    assert _reported(plugin.run()) == [
        (rf"{_MACHINE_HANDLERS_PATH}\{_HANDLER_CLSID}", _EVIL_DLL)
    ]


def test_key_name_and_default_naming_two_classes_are_both_reported(
    tmp_path: Path,
) -> None:
    """Each class is reported, whichever of the two Explorer loads."""
    plugin = make_plugin(ExplorerContextMenu, tmp_path)
    setup_keys(
        plugin,
        {
            _MACHINE_HANDLERS_KEY: _handler_tree(_TASKBAND_PIN_CLSID, _HANDLER_CLSID),
            _NATIVE_SERVER_KEY: _inproc_server(_EVIL_DLL),
            _TASKBAND_PIN_SERVER_KEY: _inproc_server(_SHELL32),
        },
    )

    assert _reported(plugin.run()) == [
        (rf"{_MACHINE_HANDLERS_PATH}\{_TASKBAND_PIN_CLSID}", _SHELL32),
        (rf"{_MACHINE_HANDLERS_PATH}\{_TASKBAND_PIN_CLSID}", _EVIL_DLL),
    ]


def test_class_of_the_key_is_reported_beside_a_path_default(tmp_path: Path) -> None:
    """A planted key class is reported alongside a default naming a system DLL."""
    plugin = make_plugin(ExplorerContextMenu, tmp_path)
    setup_keys(
        plugin,
        {
            _MACHINE_HANDLERS_KEY: _handler_tree(_HANDLER_CLSID, _SHELL32),
            _NATIVE_SERVER_KEY: _inproc_server(_EVIL_DLL),
        },
    )

    assert _reported(plugin.run()) == [
        (rf"{_MACHINE_HANDLERS_PATH}\{_HANDLER_CLSID}", _EVIL_DLL),
        (rf"{_MACHINE_HANDLERS_PATH}\{_HANDLER_CLSID}", _SHELL32),
    ]


def test_default_repeating_the_key_name_is_reported_once(tmp_path: Path) -> None:
    """A key that states its CLSID twice, in any letter case, registers one handler."""
    plugin = make_plugin(ExplorerContextMenu, tmp_path)
    setup_keys(
        plugin,
        {
            _MACHINE_HANDLERS_KEY: _handler_tree(
                _HANDLER_CLSID, _HANDLER_CLSID.lower()
            ),
            _NATIVE_SERVER_KEY: _inproc_server(_EVIL_DLL),
        },
    )

    assert _reported(plugin.run()) == [
        (rf"{_MACHINE_HANDLERS_PATH}\{_HANDLER_CLSID}", _EVIL_DLL)
    ]


@pytest.mark.parametrize(
    "subject",
    [
        "Directory",
        r"Directory\Background",
        "Folder",
        "Drive",
        "AllFilesystemObjects",
        "*",
    ],
)
def test_every_explorer_subject_is_scanned(tmp_path: Path, subject: str) -> None:
    """Explorer loads handlers from each of these class subjects."""
    plugin = make_plugin(ExplorerContextMenu, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Classes\{subject}\shellex\ContextMenuHandlers": _handler_tree(
                "EvilHandler", _EVIL_DLL
            )
        },
    )

    assert _reported(plugin.run()) == [
        (
            rf"HKLM\SOFTWARE\Classes\{subject}\shellex\ContextMenuHandlers\EvilHandler",
            _EVIL_DLL,
        )
    ]


def test_handler_of_an_undeclared_subject_yields_no_row(tmp_path: Path) -> None:
    """A shellex key under a class outside the declared subjects yields no row."""
    plugin = make_plugin(ExplorerContextMenu, tmp_path)
    setup_keys(
        plugin,
        {
            r"Classes\Printers\shellex\ContextMenuHandlers": _handler_tree(
                "SomeHandler", _EVIL_DLL
            )
        },
    )

    assert plugin.run() == []


def test_unregistered_clsid_is_reported_as_itself(tmp_path: Path) -> None:
    """A handler whose CLSID resolves in neither view is reported by that CLSID."""
    plugin = make_plugin(ExplorerContextMenu, tmp_path)
    setup_keys(
        plugin, {_MACHINE_HANDLERS_KEY: _handler_tree("Handler", _HANDLER_CLSID)}
    )

    assert _reported(plugin.run()) == [
        (rf"{_MACHINE_HANDLERS_PATH}\Handler", _HANDLER_CLSID)
    ]


def test_handler_naming_neither_class_nor_file_yields_no_row(tmp_path: Path) -> None:
    """A handler naming neither a CLSID nor a file by key or default is left out."""
    plugin = make_plugin(ExplorerContextMenu, tmp_path)
    setup_keys(
        plugin,
        {_MACHINE_HANDLERS_KEY: _handler_tree("PlainHandler", "Start Menu Pin")},
    )

    assert plugin.run() == []


def test_image_without_software_yields_no_row(tmp_path: Path) -> None:
    """An image without a SOFTWARE hive and without users yields no row."""
    plugin = make_plugin(ExplorerContextMenu, tmp_path)
    plugin.context.hive_path.return_value = None

    assert plugin.run() == []


def test_per_user_handler_is_read_from_the_hive_root(tmp_path: Path) -> None:
    """UsrClass.dat's root is HKCU\\Software\\Classes, so the prefix is dropped."""
    plugin = _alice_plugin(tmp_path)
    setup_keys(
        plugin,
        {
            _USER_HANDLERS_KEY: _handler_tree("Evil", _HANDLER_CLSID),
            _USER_NATIVE_SERVER_KEY: _inproc_server(_EVIL_DLL),
        },
    )

    findings = plugin.run()

    assert _reported(findings) == [(rf"{_USER_HANDLERS_PATH}\Evil", _EVIL_DLL)]
    assert findings[0].access_gained is AccessLevel.USER


def test_per_user_handler_at_a_machine_shaped_path_yields_no_row(
    tmp_path: Path,
) -> None:
    """A user hive answering only the Software\\Classes path yields no row."""
    plugin = _alice_plugin(tmp_path)
    setup_keys(
        plugin,
        {rf"Software\Classes\{_USER_HANDLERS_KEY}": _handler_tree("Evil", _EVIL_DLL)},
    )

    assert plugin.run() == []


def test_per_user_handler_keyed_by_its_clsid_is_resolved(tmp_path: Path) -> None:
    """The CLSID key form needs no administrator rights in a user's own classes."""
    plugin = _alice_plugin(tmp_path)
    setup_keys(
        plugin,
        {
            _USER_HANDLERS_KEY: _handler_tree(_HANDLER_CLSID, "Pin to taskbar"),
            _USER_NATIVE_SERVER_KEY: _inproc_server(_EVIL_DLL),
        },
    )

    assert _reported(plugin.run()) == [
        (rf"{_USER_HANDLERS_PATH}\{_HANDLER_CLSID}", _EVIL_DLL)
    ]


def test_per_user_handler_class_of_the_32_bit_view_is_resolved(
    tmp_path: Path,
) -> None:
    """A user's 32-bit classes sit under Wow6432Node of the same hive."""
    plugin = _alice_plugin(tmp_path)
    setup_keys(
        plugin,
        {
            _USER_HANDLERS_KEY: _handler_tree("Evil", _HANDLER_CLSID),
            _USER_WOW64_SERVER_KEY: _inproc_server(_EVIL_32_BIT_DLL),
        },
    )

    assert _reported(plugin.run()) == [
        (rf"{_USER_HANDLERS_PATH}\Evil", _EVIL_32_BIT_DLL)
    ]


def test_per_user_handler_falls_back_to_the_machine_class(tmp_path: Path) -> None:
    """A per-user handler may point at a machine-wide CLSID registration."""
    plugin = _alice_plugin(tmp_path)
    setup_keys(
        plugin,
        {
            _USER_HANDLERS_KEY: _handler_tree("Evil", _HANDLER_CLSID),
            _NATIVE_SERVER_KEY: _inproc_server(_EVIL_DLL),
        },
    )

    findings = plugin.run()

    assert _reported(findings) == [(rf"{_USER_HANDLERS_PATH}\Evil", _EVIL_DLL)]
    assert findings[0].access_gained is AccessLevel.USER


def test_users_32_bit_server_is_reported_beside_the_machines_native_one(
    tmp_path: Path,
) -> None:
    """Explorer resolves the machine's native class, 32-bit programs the user's own."""
    plugin = _alice_plugin(tmp_path)
    setup_keys(
        plugin,
        {
            _USER_HANDLERS_KEY: _handler_tree("Evil", _HANDLER_CLSID),
            _USER_WOW64_SERVER_KEY: _inproc_server(_EVIL_32_BIT_DLL),
            _NATIVE_SERVER_KEY: _inproc_server(_SHELL32),
        },
    )

    assert _reported(plugin.run()) == [
        (rf"{_USER_HANDLERS_PATH}\Evil", _SHELL32),
        (rf"{_USER_HANDLERS_PATH}\Evil", _EVIL_32_BIT_DLL),
    ]


def test_users_32_bit_class_wins_over_the_machines_32_bit_class(
    tmp_path: Path,
) -> None:
    """In the 32-bit view the user's Wow6432Node is asked before the machine's."""
    plugin = _alice_plugin(tmp_path)
    setup_keys(
        plugin,
        {
            _USER_HANDLERS_KEY: _handler_tree("Evil", _HANDLER_CLSID),
            _USER_WOW64_SERVER_KEY: _inproc_server(_EVIL_32_BIT_DLL),
            _WOW64_SERVER_KEY: _inproc_server(_SHELL32),
        },
    )

    assert _reported(plugin.run()) == [
        (rf"{_USER_HANDLERS_PATH}\Evil", _EVIL_32_BIT_DLL)
    ]


def test_per_user_handler_resolves_without_the_machine_hive(tmp_path: Path) -> None:
    """With no SOFTWARE hive, a user's handler resolves from the user's own classes."""
    plugin = _alice_plugin(tmp_path)
    setup_keys(
        plugin,
        {
            _USER_HANDLERS_KEY: _handler_tree("Evil", _HANDLER_CLSID),
            _USER_NATIVE_SERVER_KEY: _inproc_server(_EVIL_DLL),
        },
    )
    plugin.context.hive_path.return_value = None

    assert _reported(plugin.run()) == [(rf"{_USER_HANDLERS_PATH}\Evil", _EVIL_DLL)]


def test_per_user_handler_is_read_out_of_usrclass(tmp_path: Path) -> None:
    """Per-user class registrations are read out of UsrClass.dat."""
    plugin = _alice_plugin(tmp_path)
    setup_usrclass_only(plugin, {_USER_HANDLERS_KEY: _handler_tree("Evil", _EVIL_DLL)})

    assert _reported(plugin.run()) == [(rf"{_USER_HANDLERS_PATH}\Evil", _EVIL_DLL)]


def test_profile_without_usrclass_is_skipped(tmp_path: Path) -> None:
    """A profile collected without its UsrClass.dat contributes nothing."""
    profile = UserProfile(
        username="alice",
        profile_path=tmp_path / "Users" / "alice",
        ntuser_path=tmp_path / "NTUSER.DAT",
        usrclass_path=None,
    )
    plugin = make_plugin(ExplorerContextMenu, tmp_path, user_profiles=[profile])
    setup_keys(plugin, {_USER_HANDLERS_KEY: _handler_tree("Evil", _EVIL_DLL)})

    assert plugin.run() == []


@pytest.mark.parametrize(
    ("value", "signer", "expected"),
    [
        (rf"{_ONEDRIVE_FOLDER}\FileSyncShell64.dll", "Microsoft", Severity.INFO),
        (rf"{_ONEDRIVE_FOLDER}\i386\FileSyncShell.dll", "Microsoft", Severity.INFO),
        (
            r"C:\Users\alice\AppData\Roaming\Eviler\OneDrive\x\FileSyncShell64.dll",
            "",
            Severity.MEDIUM,
        ),
        (r"C:\ProgramData\OneDrive\x\FileSyncShell.dll", "", Severity.MEDIUM),
        (r"C:\Temp\OneDrive\a\b\c\FileSyncShell64.dll", "", Severity.MEDIUM),
    ],
    ids=[
        "onedrive_64_bit",
        "onedrive_32_bit",
        "other_appdata_folder",
        "programdata",
        "deeper_folder",
    ],
)
def test_shipped_profile_allows_only_the_installed_onedrive_overlay(
    value: str, signer: str, expected: Severity
) -> None:
    """A FileSyncShell DLL outside the OneDrive install stays MEDIUM."""
    finding = Finding(value=value, signer=signer, check_id="explorer_context_menu")

    assert _SHIPPED_POLICY.classify(finding) is expected


@pytest.mark.parametrize(
    ("path", "value", "expected"),
    [
        (
            _MACHINE_SEVEN_ZIP_HANDLER,
            r"C:\Program Files\7-Zip\7-zip.dll",
            Severity.INFO,
        ),
        (
            _MACHINE_SEVEN_ZIP_HANDLER,
            r"C:\Users\alice\AppData\Roaming\7-Zip\7-zip.dll",
            Severity.MEDIUM,
        ),
        (_USER_SEVEN_ZIP_HANDLER, r"C:\Program Files\7-Zip\7-zip.dll", Severity.MEDIUM),
        (_USER_SEVEN_ZIP_HANDLER, r"E:\Program Files\7-Zip\7-zip.dll", Severity.MEDIUM),
        (
            _USER_SEVEN_ZIP_HANDLER,
            "C:\\Program F\N{LATIN SMALL LETTER DOTLESS I}les\\7-Zip\\7-zip.dll",
            Severity.MEDIUM,
        ),
    ],
    ids=[
        "machine-handler-in-program-files",
        "machine-handler-in-appdata",
        "user-handler-in-program-files",
        "user-handler-on-another-volume",
        "user-handler-in-lookalike-folder",
    ],
)
def test_7zip_handler_is_info_only_machine_wide_from_program_files(
    path: str, value: str, expected: Severity
) -> None:
    """A 7-Zip handler is INFO only machine-wide with the DLL in Program Files."""
    finding = Finding(path=path, value=value, check_id="explorer_context_menu")

    assert _SHIPPED_POLICY.classify(finding) is expected


@pytest.mark.parametrize(
    ("path", "value", "signer", "expected"),
    [
        (
            _MACHINE_HANDLERS_PATH,
            r"C:\Windows\SysWOW64\appresolver.dll",
            "Microsoft",
            Severity.INFO,
        ),
        (
            _MACHINE_HANDLERS_PATH,
            r"C:\Windows\SysWOW64\appresolver.dll",
            "",
            Severity.LOW,
        ),
        (
            _MACHINE_HANDLERS_PATH,
            r"C:\Program Files\7-Zip\7-zip32.dll",
            "",
            Severity.INFO,
        ),
        (
            _USER_HANDLERS_PATH,
            r"C:\Program Files\7-Zip\7-zip32.dll",
            "",
            Severity.MEDIUM,
        ),
        (
            _MACHINE_HANDLERS_PATH,
            r"C:\ProgramData\7-Zip\7-zip32.dll",
            "",
            Severity.MEDIUM,
        ),
    ],
    ids=[
        "syswow64_signed",
        "syswow64_file_absent",
        "7zip_32_bit_machine_wide",
        "7zip_32_bit_of_a_user",
        "7zip_32_bit_outside_program_files",
    ],
)
def test_shipped_profile_rates_the_stock_32_bit_servers_as_their_64_bit_twins(
    path: str, value: str, signer: str, expected: Severity
) -> None:
    """The SysWOW64 and 7-zip32.dll servers meet the rules of system32 and 7-zip.dll."""
    finding = Finding(
        path=path, value=value, signer=signer, check_id="explorer_context_menu"
    )

    assert _SHIPPED_POLICY.classify(finding) is expected
