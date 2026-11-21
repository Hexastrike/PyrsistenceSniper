"""Tests for the Explorer context menu handler check (T1547)."""

from __future__ import annotations

from pathlib import Path

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.core.profile import DetectionProfile
from pyrsistencesniper.plugins.windows.T1547.explorer_context_menu import (
    ExplorerContextMenu,
)
from pyrsistencesniper.windows.context import WINDOWS, UserProfile

from .conftest import (
    make_node,
    make_plugin,
    make_user_profiles,
    setup_keys,
    setup_usrclass_only,
)

_MACHINE_DIRECTORY = r"Classes\Directory\shellex\ContextMenuHandlers"
_MACHINE_DIRECTORY_PATH = r"HKLM\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers"
_USER_DIRECTORY = r"Directory\shellex\ContextMenuHandlers"
_USER_DIRECTORY_PATH = (
    r"HKU\alice\Software\Classes\Directory\shellex\ContextMenuHandlers"
)
_EVIL_DLL = r"C:\Users\bob\AppData\Roaming\evil.dll"
_CLSID = "{AAAA-BBBB}"
_TASKBAND_PIN_CLSID = "{90AA3A4E-1CBA-4233-B8BB-535773D48449}"
_SHELL32 = r"C:\Windows\System32\shell32.dll"
_ONEDRIVE = r"C:\Users\alice\AppData\Local\Microsoft\OneDrive\26.150.0804.0011"
_SHIPPED_POLICY = DetectionProfile.load(WINDOWS.default_profile).policy_for(
    "explorer_context_menu"
)


def _handler_tree(handler_name: str, value: str | None) -> object:
    """Build a ContextMenuHandlers subtree holding one handler subkey."""
    values = {} if value is None else {"(Default)": value}
    return make_node(children={handler_name: make_node(handler_name, values)})


def _inproc_server(dll_path: str) -> object:
    """Build the InprocServer32 key of a class served by the given DLL."""
    return make_node(values={"(Default)": dll_path})


def _reported(findings: list[Finding]) -> list[tuple[str, str]]:
    """Return the path and value of every finding, in the order reported."""
    return [(finding.path, finding.value) for finding in findings]


class TestMachineContextMenuHandlers:
    """Cases for the machine-wide SOFTWARE\\Classes half of HKCR."""

    def test_handler_clsid_is_resolved_to_its_dll(self, tmp_path: Path) -> None:
        """A handler is reported by the DLL its CLSID resolves to."""
        plugin = make_plugin(ExplorerContextMenu, tmp_path)
        setup_keys(
            plugin,
            {
                _MACHINE_DIRECTORY: _handler_tree("EvilHandler", _CLSID),
                rf"Classes\CLSID\{_CLSID}\InprocServer32": _inproc_server(_EVIL_DLL),
            },
        )

        findings = plugin.run()

        assert _reported(findings) == [
            (rf"{_MACHINE_DIRECTORY_PATH}\EvilHandler", _EVIL_DLL)
        ]
        assert findings[0].access_gained is AccessLevel.SYSTEM
        assert findings[0].mitre_id == "T1547.001"

    def test_handler_class_of_the_32_bit_view_is_resolved(self, tmp_path: Path) -> None:
        """A 32-bit shell extension registers its DLL under Classes\\Wow6432Node."""
        plugin = make_plugin(ExplorerContextMenu, tmp_path)
        setup_keys(
            plugin,
            {
                _MACHINE_DIRECTORY: _handler_tree("EvilHandler", _CLSID),
                rf"Classes\Wow6432Node\CLSID\{_CLSID}\InprocServer32": _inproc_server(
                    _EVIL_DLL
                ),
            },
        )

        assert _reported(plugin.run()) == [
            (rf"{_MACHINE_DIRECTORY_PATH}\EvilHandler", _EVIL_DLL)
        ]

    def test_handler_keyed_by_its_clsid_is_resolved(self, tmp_path: Path) -> None:
        """Windows registers its own handlers under the CLSID with a caption inside."""
        plugin = make_plugin(ExplorerContextMenu, tmp_path)
        setup_keys(
            plugin,
            {
                _MACHINE_DIRECTORY: _handler_tree(_TASKBAND_PIN_CLSID, "Taskband Pin"),
                rf"Classes\CLSID\{_TASKBAND_PIN_CLSID}\InprocServer32": _inproc_server(
                    _SHELL32
                ),
            },
        )

        assert _reported(plugin.run()) == [
            (rf"{_MACHINE_DIRECTORY_PATH}\{_TASKBAND_PIN_CLSID}", _SHELL32)
        ]

    def test_handler_keyed_by_an_unregistered_clsid_is_reported(
        self, tmp_path: Path
    ) -> None:
        """A planted handler of the stock form is found even when its class is not."""
        plugin = make_plugin(ExplorerContextMenu, tmp_path)
        setup_keys(
            plugin,
            {_MACHINE_DIRECTORY: _handler_tree(_TASKBAND_PIN_CLSID, "Taskband Pin")},
        )

        assert _reported(plugin.run()) == [
            (rf"{_MACHINE_DIRECTORY_PATH}\{_TASKBAND_PIN_CLSID}", _TASKBAND_PIN_CLSID)
        ]

    def test_handler_keyed_by_its_clsid_needs_no_default_value(
        self, tmp_path: Path
    ) -> None:
        """A CLSID key name is the registration; the caption beside it is optional."""
        plugin = make_plugin(ExplorerContextMenu, tmp_path)
        setup_keys(
            plugin,
            {
                _MACHINE_DIRECTORY: _handler_tree(_CLSID, None),
                rf"Classes\CLSID\{_CLSID}\InprocServer32": _inproc_server(_EVIL_DLL),
            },
        )

        assert _reported(plugin.run()) == [
            (rf"{_MACHINE_DIRECTORY_PATH}\{_CLSID}", _EVIL_DLL)
        ]

    def test_key_name_and_default_naming_two_classes_are_both_reported(
        self, tmp_path: Path
    ) -> None:
        """Neither class may hide the other, whichever of the two Explorer loads."""
        plugin = make_plugin(ExplorerContextMenu, tmp_path)
        setup_keys(
            plugin,
            {
                _MACHINE_DIRECTORY: _handler_tree(_TASKBAND_PIN_CLSID, _CLSID),
                rf"Classes\CLSID\{_CLSID}\InprocServer32": _inproc_server(_EVIL_DLL),
                rf"Classes\CLSID\{_TASKBAND_PIN_CLSID}\InprocServer32": _inproc_server(
                    _SHELL32
                ),
            },
        )

        assert _reported(plugin.run()) == [
            (rf"{_MACHINE_DIRECTORY_PATH}\{_TASKBAND_PIN_CLSID}", _SHELL32),
            (rf"{_MACHINE_DIRECTORY_PATH}\{_TASKBAND_PIN_CLSID}", _EVIL_DLL),
        ]

    def test_benign_path_default_does_not_hide_the_class_of_the_key(
        self, tmp_path: Path
    ) -> None:
        """A planted key class is reported alongside a default naming a system DLL."""
        plugin = make_plugin(ExplorerContextMenu, tmp_path)
        setup_keys(
            plugin,
            {
                _MACHINE_DIRECTORY: _handler_tree(_CLSID, _SHELL32),
                rf"Classes\CLSID\{_CLSID}\InprocServer32": _inproc_server(_EVIL_DLL),
            },
        )

        assert _reported(plugin.run()) == [
            (rf"{_MACHINE_DIRECTORY_PATH}\{_CLSID}", _EVIL_DLL),
            (rf"{_MACHINE_DIRECTORY_PATH}\{_CLSID}", _SHELL32),
        ]

    def test_default_repeating_the_key_name_is_reported_once(
        self, tmp_path: Path
    ) -> None:
        """A key that states its CLSID twice still registers one handler."""
        plugin = make_plugin(ExplorerContextMenu, tmp_path)
        setup_keys(
            plugin,
            {
                _MACHINE_DIRECTORY: _handler_tree(_CLSID, _CLSID.lower()),
                rf"Classes\CLSID\{_CLSID}\InprocServer32": _inproc_server(_EVIL_DLL),
            },
        )

        assert _reported(plugin.run()) == [
            (rf"{_MACHINE_DIRECTORY_PATH}\{_CLSID}", _EVIL_DLL)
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
    def test_every_explorer_subject_is_scanned(
        self, subject: str, tmp_path: Path
    ) -> None:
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
                rf"HKLM\SOFTWARE\Classes\{subject}\shellex"
                r"\ContextMenuHandlers\EvilHandler",
                _EVIL_DLL,
            )
        ]

    def test_undeclared_subject_stays_quiet(self, tmp_path: Path) -> None:
        """A shellex key under a class Explorer never consults yields no finding."""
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

    def test_unregistered_clsid_is_reported_as_itself(self, tmp_path: Path) -> None:
        """A handler whose CLSID resolves nowhere is reported by that CLSID."""
        plugin = make_plugin(ExplorerContextMenu, tmp_path)
        setup_keys(plugin, {_MACHINE_DIRECTORY: _handler_tree("Handler", _CLSID)})

        assert _reported(plugin.run()) == [
            (rf"{_MACHINE_DIRECTORY_PATH}\Handler", _CLSID)
        ]

    def test_handler_naming_neither_class_nor_file_stays_quiet(
        self, tmp_path: Path
    ) -> None:
        """Naming neither a CLSID nor a file leaves no code to report."""
        plugin = make_plugin(ExplorerContextMenu, tmp_path)
        setup_keys(
            plugin,
            {_MACHINE_DIRECTORY: _handler_tree("PlainHandler", "Start Menu Pin")},
        )

        assert plugin.run() == []

    def test_uncollected_hive_returns_empty(self, tmp_path: Path) -> None:
        """An image without a SOFTWARE hive yields no findings."""
        plugin = make_plugin(ExplorerContextMenu, tmp_path)
        plugin.context.hive_path.return_value = None

        assert plugin.run() == []


class TestPerUserContextMenuHandlers:
    """Cases for the user-writable UsrClass.dat half of HKCR."""

    def test_per_user_handler_is_read_from_the_hive_root(self, tmp_path: Path) -> None:
        """UsrClass.dat's root is HKCU\\Software\\Classes, so the prefix is dropped."""
        plugin = make_plugin(
            ExplorerContextMenu, tmp_path, user_profiles=make_user_profiles("alice")
        )
        setup_keys(
            plugin,
            {
                _USER_DIRECTORY: _handler_tree("Evil", _CLSID),
                rf"CLSID\{_CLSID}\InprocServer32": _inproc_server(_EVIL_DLL),
            },
        )

        findings = plugin.run()

        assert _reported(findings) == [(rf"{_USER_DIRECTORY_PATH}\Evil", _EVIL_DLL)]
        assert findings[0].access_gained is AccessLevel.USER

    def test_per_user_handler_is_not_read_from_a_prefixed_path(
        self, tmp_path: Path
    ) -> None:
        """A hive answering only the machine-shaped path yields nothing per user."""
        plugin = make_plugin(
            ExplorerContextMenu, tmp_path, user_profiles=make_user_profiles("alice")
        )
        setup_keys(
            plugin,
            {
                r"Software\Classes\Directory\shellex\ContextMenuHandlers": (
                    _handler_tree("Evil", _EVIL_DLL)
                )
            },
        )

        assert plugin.run() == []

    def test_per_user_handler_keyed_by_its_clsid_is_resolved(
        self, tmp_path: Path
    ) -> None:
        """The CLSID key form needs no administrator rights in a user's own classes."""
        plugin = make_plugin(
            ExplorerContextMenu, tmp_path, user_profiles=make_user_profiles("alice")
        )
        setup_keys(
            plugin,
            {
                _USER_DIRECTORY: _handler_tree(_CLSID, "Pin to taskbar"),
                rf"CLSID\{_CLSID}\InprocServer32": _inproc_server(_EVIL_DLL),
            },
        )

        assert _reported(plugin.run()) == [
            (rf"{_USER_DIRECTORY_PATH}\{_CLSID}", _EVIL_DLL)
        ]

    def test_per_user_handler_class_of_the_32_bit_view_is_resolved(
        self, tmp_path: Path
    ) -> None:
        """A user's 32-bit classes sit under Wow6432Node of the same hive."""
        plugin = make_plugin(
            ExplorerContextMenu, tmp_path, user_profiles=make_user_profiles("alice")
        )
        setup_keys(
            plugin,
            {
                _USER_DIRECTORY: _handler_tree("Evil", _CLSID),
                rf"Wow6432Node\CLSID\{_CLSID}\InprocServer32": _inproc_server(
                    _EVIL_DLL
                ),
            },
        )

        assert _reported(plugin.run()) == [(rf"{_USER_DIRECTORY_PATH}\Evil", _EVIL_DLL)]

    def test_per_user_handler_falls_back_to_the_machine_class(
        self, tmp_path: Path
    ) -> None:
        """A per-user handler may point at a machine-wide CLSID registration."""
        plugin = make_plugin(
            ExplorerContextMenu, tmp_path, user_profiles=make_user_profiles("alice")
        )
        setup_keys(
            plugin,
            {
                _USER_DIRECTORY: _handler_tree("Evil", _CLSID),
                rf"Classes\CLSID\{_CLSID}\InprocServer32": _inproc_server(_EVIL_DLL),
            },
        )

        findings = plugin.run()

        assert _reported(findings) == [(rf"{_USER_DIRECTORY_PATH}\Evil", _EVIL_DLL)]
        assert findings[0].access_gained is AccessLevel.USER

    def test_per_user_handler_is_read_out_of_usrclass_not_ntuser(
        self, tmp_path: Path
    ) -> None:
        """Per-user class registrations live in UsrClass.dat and nowhere else."""
        plugin = make_plugin(
            ExplorerContextMenu, tmp_path, user_profiles=make_user_profiles("alice")
        )
        setup_usrclass_only(plugin, {_USER_DIRECTORY: _handler_tree("Evil", _EVIL_DLL)})

        assert _reported(plugin.run()) == [(rf"{_USER_DIRECTORY_PATH}\Evil", _EVIL_DLL)]

    def test_profile_without_usrclass_is_skipped(self, tmp_path: Path) -> None:
        """A profile whose UsrClass.dat was never collected contributes nothing."""
        profile = UserProfile(
            username="alice",
            profile_path=tmp_path / "Users" / "alice",
            ntuser_path=tmp_path / "NTUSER.DAT",
            usrclass_path=None,
        )
        plugin = make_plugin(ExplorerContextMenu, tmp_path, user_profiles=[profile])
        setup_keys(plugin, {_USER_DIRECTORY: _handler_tree("Evil", _EVIL_DLL)})

        assert plugin.run() == []


@pytest.mark.parametrize(
    ("value", "signer", "expected"),
    [
        (rf"{_ONEDRIVE}\FileSyncShell64.dll", "Microsoft", Severity.INFO),
        (rf"{_ONEDRIVE}\i386\FileSyncShell.dll", "Microsoft", Severity.INFO),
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
