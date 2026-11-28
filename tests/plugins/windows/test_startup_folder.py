"""Tests for the startup_folder and shell_folders_startup checks (T1547.001)."""

from __future__ import annotations

from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel, Finding
from pyrsistencesniper.plugins.windows.T1547.startup_folder import (
    ShellFoldersStartup,
    StartupFolder,
)
from pyrsistencesniper.windows.context import UserProfile

from ...windows.test_shortcut import build_shell_link
from .conftest import (
    make_node,
    make_plugin,
    make_user_profiles,
    setup_filesystem,
    setup_keys,
)

_STARTUP_TAIL = r"Microsoft\Windows\Start Menu\Programs\Startup"
_COMMON_STARTUP = rf"ProgramData\{_STARTUP_TAIL}"
_ALICE_STARTUP = rf"Users\alice\AppData\Roaming\{_STARTUP_TAIL}"
_BOB_STARTUP = rf"Users\bob\AppData\Roaming\{_STARTUP_TAIL}"
_COMMON_REDIRECT = r"ProgramData\Updater\Startup"
_ALICE_REDIRECT = r"Users\alice\AppData\Local\Updater\Startup"
_STORED_COMMON_STARTUP = rf"C:\{_COMMON_STARTUP}"
_STORED_COMMON_REDIRECT = rf"C:\{_COMMON_REDIRECT}"
_STORED_ALICE_REDIRECT = rf"C:\{_ALICE_REDIRECT}"
_STORED_ALICE_STARTUP = rf"C:\{_ALICE_STARTUP}"
_OTHER_DRIVE_STARTUPS = [
    rf"D:\{_COMMON_STARTUP}",
    rf"\\?\D:\{_COMMON_STARTUP}",
    rf"'D:\{_COMMON_STARTUP}'",
]
_OTHER_DRIVE_IDS = ["drive", "device_drive", "apostrophes"]

_HKLM_USER_SHELL_FOLDERS = (
    r"Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
)
_HKLM_SHELL_FOLDERS = r"Microsoft\Windows\CurrentVersion\Explorer\Shell Folders"
_HKU_USER_SHELL_FOLDERS = rf"Software\{_HKLM_USER_SHELL_FOLDERS}"
_HKU_SHELL_FOLDERS = rf"Software\{_HKLM_SHELL_FOLDERS}"
_COMMON_STARTUP_PATH = rf"HKLM\SOFTWARE\{_HKLM_USER_SHELL_FOLDERS}\Common Startup"
_ALICE_STARTUP_PATH = rf"HKU\alice\{_HKU_USER_SHELL_FOLDERS}\Startup"
_REPORTED_PATH_CHARS = 260
_LONG_SHARE_STARTUP = r"\\fileserver\share\Startup" + "x" * 400
_PLANTED_FILE_COUNT = 300
_ORDINARY_FOLDER_FILE_COUNT = 24
_FILES_EXAMINED = 256
_UNMAPPED_FOLDER_ERROR = (
    "the Startup folder maps to no folder below the image root, so the files that "
    "run from it were left unexamined"
)


def _common_startup_key(folder: object) -> object:
    """Build a shell folders key whose Common Startup value names a folder."""
    return make_node(values={"Common Startup": folder})


def _user_startup_key(folder: object) -> object:
    """Build a shell folders key whose Startup value names a folder."""
    return make_node(values={"Startup": folder})


def _reported(findings: list[Finding]) -> list[tuple[str, str]]:
    """Return the path and value of every finding, in the order reported."""
    return [(finding.path, finding.value) for finding in findings]


def _common_startup_findings(
    tmp_path: Path, files: dict[str, bytes | str]
) -> list[Finding]:
    """Run the walk over a machine-wide Startup folder holding the given files."""
    plugin = make_plugin(StartupFolder, tmp_path)
    setup_filesystem(
        plugin, {rf"{_COMMON_STARTUP}\{name}": data for name, data in files.items()}
    )
    return plugin.run()


def test_files_of_the_common_startup_folder_are_reported(tmp_path: Path) -> None:
    """The all-users Startup folder grants SYSTEM, and desktop.ini is left out."""
    findings = _common_startup_findings(
        tmp_path, {"evil1.bat": "echo 1", "desktop.ini": "[.ShellClassInfo]"}
    )

    assert _reported(findings) == [(rf"{_COMMON_STARTUP}\evil1.bat", "evil1.bat")]
    assert findings[0].access_gained is AccessLevel.SYSTEM
    assert findings[0].resolve_target == findings[0].path


def test_each_file_is_its_own_finding(tmp_path: Path) -> None:
    """Every file of the folder runs at logon, so every file is reported."""
    findings = _common_startup_findings(
        tmp_path, {"evil2.exe": b"\x00", "evil1.bat": "echo 1"}
    )

    assert _reported(findings) == [
        (rf"{_COMMON_STARTUP}\evil1.bat", "evil1.bat"),
        (rf"{_COMMON_STARTUP}\evil2.exe", "evil2.exe"),
    ]


def test_files_of_a_user_startup_folder_are_reported(tmp_path: Path) -> None:
    """A file in a per-user Startup folder is reported with that user's access."""
    plugin = make_plugin(
        StartupFolder, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(plugin, {})
    setup_filesystem(plugin, {rf"{_ALICE_STARTUP}\payload.exe": b"\x00"})

    findings = plugin.run()

    assert _reported(findings) == [(rf"{_ALICE_STARTUP}\payload.exe", "payload.exe")]
    assert findings[0].access_gained is AccessLevel.USER


def test_profile_without_a_hive_is_walked_at_the_default_folder(tmp_path: Path) -> None:
    """A profile without NTUSER.DAT is walked at its default Startup folder."""
    profile = UserProfile(username="bob", profile_path=tmp_path / "Users" / "bob")
    plugin = make_plugin(StartupFolder, tmp_path, user_profiles=[profile])
    setup_filesystem(plugin, {rf"{_BOB_STARTUP}\payload.exe": b"\x00"})

    assert _reported(plugin.run()) == [(rf"{_BOB_STARTUP}\payload.exe", "payload.exe")]


def test_redirected_common_startup_folder_is_walked(tmp_path: Path) -> None:
    """The redirect target runs at logon, so it is the one folder walked."""
    plugin = make_plugin(StartupFolder, tmp_path)
    setup_keys(
        plugin,
        {_HKLM_USER_SHELL_FOLDERS: _common_startup_key(_STORED_COMMON_REDIRECT)},
    )
    setup_filesystem(
        plugin,
        {
            rf"{_COMMON_REDIRECT}\implant.exe": b"\x00",
            rf"{_COMMON_STARTUP}\unused.bat": "echo unused",
        },
    )

    assert _reported(plugin.run()) == [
        (rf"{_COMMON_REDIRECT}\implant.exe", "implant.exe")
    ]


def test_redirected_user_startup_folder_is_walked(tmp_path: Path) -> None:
    """A user's redirect is read below Software and expanded for that user."""
    plugin = make_plugin(
        StartupFolder, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin,
        {
            _HKU_USER_SHELL_FOLDERS: _user_startup_key(
                r"%USERPROFILE%\AppData\Local\Updater\Startup"
            )
        },
    )
    setup_filesystem(
        plugin,
        {
            rf"{_ALICE_REDIRECT}\beacon.exe": "MZ",
            rf"{_ALICE_STARTUP}\unused.bat": "echo unused",
        },
    )

    findings = plugin.run()

    assert _reported(findings) == [(rf"{_ALICE_REDIRECT}\beacon.exe", "beacon.exe")]
    assert findings[0].access_gained is AccessLevel.USER


def test_machine_shaped_key_in_a_user_hive_is_ignored(tmp_path: Path) -> None:
    """NTUSER.DAT keeps the key below Software, so a key without it is ignored."""
    plugin = make_plugin(
        StartupFolder, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin, {_HKLM_USER_SHELL_FOLDERS: _user_startup_key(_STORED_ALICE_REDIRECT)}
    )
    setup_filesystem(
        plugin,
        {
            rf"{_ALICE_REDIRECT}\beacon.exe": "MZ",
            rf"{_ALICE_STARTUP}\payload.exe": "MZ",
        },
    )

    assert _reported(plugin.run()) == [
        (rf"{_ALICE_STARTUP}\payload.exe", "payload.exe")
    ]


def test_redirect_is_walked_whatever_shell_folders_holds(tmp_path: Path) -> None:
    """The folder comes from User Shell Folders, whatever Shell Folders holds."""
    plugin = make_plugin(StartupFolder, tmp_path)
    setup_keys(
        plugin,
        {
            _HKLM_USER_SHELL_FOLDERS: _common_startup_key(_STORED_COMMON_REDIRECT),
            _HKLM_SHELL_FOLDERS: _common_startup_key(_STORED_COMMON_STARTUP),
        },
    )
    setup_filesystem(
        plugin,
        {
            rf"{_COMMON_REDIRECT}\implant.exe": b"\x00",
            rf"{_COMMON_STARTUP}\unused.bat": "echo unused",
        },
    )

    assert _reported(plugin.run()) == [
        (rf"{_COMMON_REDIRECT}\implant.exe", "implant.exe")
    ]


@pytest.mark.parametrize(
    ("key_path", "value_name", "default_folder", "named_folder"),
    [
        (_HKLM_SHELL_FOLDERS, "Common Startup", _COMMON_STARTUP, _COMMON_REDIRECT),
        (_HKU_SHELL_FOLDERS, "Startup", _ALICE_STARTUP, _ALICE_REDIRECT),
    ],
    ids=["machine", "user"],
)
def test_shell_folders_value_leaves_the_default_folder_in_use(
    tmp_path: Path,
    key_path: str,
    value_name: str,
    default_folder: str,
    named_folder: str,
) -> None:
    """Windows leaves Shell Folders unread, so the default folder stays in use."""
    plugin = make_plugin(
        StartupFolder, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin, {key_path: make_node(values={value_name: rf"C:\{named_folder}"})}
    )
    setup_filesystem(
        plugin,
        {
            rf"{named_folder}\decoy.exe": b"\x00",
            rf"{default_folder}\implant.exe": b"\x00",
        },
    )

    assert _reported(plugin.run()) == [
        (rf"{default_folder}\implant.exe", "implant.exe")
    ]


def test_blank_value_leaves_the_default_folder_in_use(tmp_path: Path) -> None:
    """A blank Startup value names no folder, so the default one is walked."""
    plugin = make_plugin(StartupFolder, tmp_path)
    setup_keys(plugin, {_HKLM_USER_SHELL_FOLDERS: _common_startup_key("  ")})
    setup_filesystem(plugin, {rf"{_COMMON_STARTUP}\evil.bat": "echo 1"})

    assert _reported(plugin.run()) == [(rf"{_COMMON_STARTUP}\evil.bat", "evil.bat")]


@pytest.mark.parametrize(
    ("stored", "recorded"),
    [
        (r"\\fileserver\share\Startup", r"\\fileserver\share\Startup"),
        ("C:\\", "C:\\"),
        (_LONG_SHARE_STARTUP, _LONG_SHARE_STARTUP[:_REPORTED_PATH_CHARS]),
    ],
    ids=["share", "image_root", "long_share"],
)
def test_redirect_out_of_the_image_is_recorded_and_lists_nothing(
    tmp_path: Path, stored: str, recorded: str
) -> None:
    """A redirect to no folder below the image root lists nothing and is recorded."""
    plugin = make_plugin(StartupFolder, tmp_path)
    setup_keys(plugin, {_HKLM_USER_SHELL_FOLDERS: _common_startup_key(stored)})
    setup_filesystem(plugin, {"pagefile.sys": b"\x00"})

    assert plugin.run() == []
    (failure,) = ledger.failures()
    assert (failure.label, failure.error) == (
        f"startup_folder artifact {recorded}",
        _UNMAPPED_FOLDER_ERROR,
    )


def test_profile_name_leading_out_of_the_image_is_recorded(tmp_path: Path) -> None:
    """The default folder is contained like any other path taken from the image."""
    image_root = tmp_path / "image"
    image_root.mkdir()
    profile = UserProfile(username=r"..\..", profile_path=image_root / "Users")
    plugin = make_plugin(StartupFolder, image_root, user_profiles=[profile])
    outside = tmp_path / "AppData" / "Roaming" / Path(*_STARTUP_TAIL.split("\\"))
    outside.mkdir(parents=True)
    (outside / "host.exe").write_bytes(b"\x00")

    assert plugin.run() == []
    (failure,) = ledger.failures()
    assert failure.label == (
        rf"startup_folder artifact Users\..\..\AppData\Roaming\{_STARTUP_TAIL}"
    )


def test_redirected_folder_is_bounded_and_the_cut_is_recorded(tmp_path: Path) -> None:
    """A redirect to a crowded folder yields 256 rows and records the cut."""
    plugin = make_plugin(StartupFolder, tmp_path)
    setup_keys(
        plugin,
        {_HKLM_USER_SHELL_FOLDERS: _common_startup_key(_STORED_COMMON_REDIRECT)},
    )
    setup_filesystem(
        plugin,
        {
            rf"{_COMMON_REDIRECT}\planted{index:04d}.exe": b"\x00"
            for index in range(_PLANTED_FILE_COUNT)
        },
    )

    findings = plugin.run()

    assert len(findings) == _FILES_EXAMINED
    assert findings[-1].path == (
        rf"{_COMMON_REDIRECT}\planted{_FILES_EXAMINED - 1:04d}.exe"
    )
    (failure,) = ledger.failures()
    assert failure.label == f"startup_folder artifact {_COMMON_REDIRECT}"
    assert f"{_PLANTED_FILE_COUNT} files" in failure.error
    assert f"first {_FILES_EXAMINED}" in failure.error


def test_ordinary_startup_folder_is_listed_whole(tmp_path: Path) -> None:
    """The bound sits far above any real Startup folder, so nothing is capped."""
    findings = _common_startup_findings(
        tmp_path,
        {
            f"vendor{index:02d}.lnk": build_shell_link(
                local_base_path=rf"C:\Program Files\Vendor{index}\app.exe"
            )
            for index in range(_ORDINARY_FOLDER_FILE_COUNT)
        },
    )

    assert len(findings) == _ORDINARY_FOLDER_FILE_COUNT
    assert ledger.failures() == ()


def test_shortcut_is_reported_by_the_target_it_launches(tmp_path: Path) -> None:
    """A .lnk dropped in Startup resolves to the binary it launches."""
    payload = r"Users\bob\AppData\Local\Temp\svchost.exe"
    findings = _common_startup_findings(
        tmp_path,
        {"OneDrive.lnk": build_shell_link(local_base_path=rf"C:\{payload}")},
    )

    assert _reported(findings) == [(rf"{_COMMON_STARTUP}\OneDrive.lnk", payload)]
    assert findings[0].resolve_target == payload
    assert ledger.failures() == ()


def test_shortcut_arguments_are_reported_with_the_target(tmp_path: Path) -> None:
    """A LOLBin shortcut persists through its arguments, so they are reported."""
    findings = _common_startup_findings(
        tmp_path,
        {
            "updater.lnk": build_shell_link(
                local_base_path=r"C:\Windows\System32\cmd.exe",
                arguments=r"/c C:\ProgramData\stage.bat",
            )
        },
    )

    assert [finding.value for finding in findings] == [
        r"Windows\System32\cmd.exe /c C:\ProgramData\stage.bat"
    ]
    assert findings[0].resolve_target == r"Windows\System32\cmd.exe"


def test_shortcut_relative_target_is_joined_onto_its_folder(tmp_path: Path) -> None:
    """A link with only RELATIVE_PATH still names the launcher and its arguments."""
    powershell = r"Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    findings = _common_startup_findings(
        tmp_path,
        {
            "disable-defender.lnk": build_shell_link(
                relative_path=rf"..\..\..\..\..\..\{powershell}",
                arguments=r"-ExecutionPolicy Bypass -File C:\evil.ps1",
            )
        },
    )

    assert [finding.value for finding in findings] == [
        rf"{powershell} -ExecutionPolicy Bypass -File C:\evil.ps1"
    ]
    assert findings[0].resolve_target == powershell


def test_shortcut_environment_target_is_expanded(tmp_path: Path) -> None:
    """A target recorded as %windir%\\... resolves to an image-relative path."""
    findings = _common_startup_findings(
        tmp_path,
        {
            "rdp.lnk": build_shell_link(
                environment_target=r"%windir%\system32\mstsc.exe"
            )
        },
    )

    assert [finding.resolve_target for finding in findings] == [
        r"Windows\system32\mstsc.exe"
    ]


def test_user_shortcut_expands_against_the_owning_profile(tmp_path: Path) -> None:
    """A per-user shortcut names %USERPROFILE%, which only its owner expands."""
    plugin = make_plugin(
        StartupFolder, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_filesystem(
        plugin,
        {
            rf"{_ALICE_STARTUP}\sync.lnk": build_shell_link(
                environment_target=r"%USERPROFILE%\AppData\Local\beacon.exe"
            )
        },
    )

    findings = plugin.run()

    payload = r"Users\alice\AppData\Local\beacon.exe"
    assert _reported(findings) == [(rf"{_ALICE_STARTUP}\sync.lnk", payload)]
    assert findings[0].resolve_target == payload


def test_shortcut_without_a_file_target_keeps_its_own_name(tmp_path: Path) -> None:
    """A link to a virtual folder parses fine, so it claims no lost coverage."""
    findings = _common_startup_findings(
        tmp_path,
        {
            "Control Panel.lnk": build_shell_link(
                id_list=b"\x08\x00\x00\x00\x00\x00\x00\x00"
            )
        },
    )

    assert [finding.value for finding in findings] == ["Control Panel.lnk"]
    assert findings[0].resolve_target == findings[0].path
    assert ledger.failures() == ()


def test_unreadable_shortcut_is_reported_as_lost_coverage(tmp_path: Path) -> None:
    """A .lnk that fails to parse keeps its finding and is recorded as lost."""
    findings = _common_startup_findings(tmp_path, {"broken.lnk": b"\xff" * 128})

    assert [finding.value for finding in findings] == ["broken.lnk"]
    assert findings[0].resolve_target == findings[0].path
    (failure,) = ledger.failures()
    assert failure.label.startswith("startup_folder artifact ")
    assert failure.label.endswith("broken.lnk")
    assert "ValueError" in failure.error


def test_executable_in_startup_is_resolved_to_itself(tmp_path: Path) -> None:
    """A dropped executable is its own payload and is resolved to itself."""
    findings = _common_startup_findings(tmp_path, {"payload.exe": b"\x00" * 64})

    assert [finding.value for finding in findings] == ["payload.exe"]
    assert findings[0].resolve_target == findings[0].path
    assert ledger.failures() == ()


def test_redirected_common_startup_is_reported(tmp_path: Path) -> None:
    """A Common Startup redirect is one SYSTEM row that carries no command."""
    plugin = make_plugin(ShellFoldersStartup, tmp_path)
    setup_keys(
        plugin,
        {_HKLM_USER_SHELL_FOLDERS: _common_startup_key(_STORED_COMMON_REDIRECT)},
    )

    findings = plugin.run()

    assert _reported(findings) == [(_COMMON_STARTUP_PATH, _STORED_COMMON_REDIRECT)]
    assert findings[0].access_gained is AccessLevel.SYSTEM
    assert findings[0].command == ""


def test_files_of_a_redirected_folder_are_left_to_startup_folder(
    tmp_path: Path,
) -> None:
    """Each file is reported once, by the check that walks the folder in use."""
    plugin = make_plugin(ShellFoldersStartup, tmp_path)
    setup_keys(
        plugin,
        {_HKLM_USER_SHELL_FOLDERS: _common_startup_key(_STORED_COMMON_REDIRECT)},
    )
    setup_filesystem(
        plugin,
        {
            rf"{_COMMON_REDIRECT}\planted{index:04d}.exe": b"\x00"
            for index in range(_PLANTED_FILE_COUNT)
        },
    )

    assert [finding.path for finding in plugin.run()] == [_COMMON_STARTUP_PATH]
    assert ledger.failures() == ()


def test_redirect_written_with_a_variable_is_reported_as_stored(
    tmp_path: Path,
) -> None:
    """A redirect written with an environment variable is still a redirect."""
    stored = r"%SYSTEMDRIVE%\ProgramData\Updater\Startup"
    plugin = make_plugin(ShellFoldersStartup, tmp_path)
    setup_keys(plugin, {_HKLM_USER_SHELL_FOLDERS: _common_startup_key(stored)})

    assert _reported(plugin.run()) == [(_COMMON_STARTUP_PATH, stored)]


@pytest.mark.parametrize(
    "stored",
    [
        _STORED_COMMON_STARTUP,
        rf"%ProgramData%\{_STARTUP_TAIL}",
        _STORED_COMMON_STARTUP + "\\",
        rf"c:\{_COMMON_STARTUP}".upper(),
        _STORED_COMMON_STARTUP.replace("\\", "/"),
        rf"\\?\{_STORED_COMMON_STARTUP}",
        _STORED_COMMON_STARTUP + ".",
        _STORED_COMMON_STARTUP.replace(r"\Programs", r"\.\Programs"),
        _STORED_COMMON_STARTUP.replace(r"\Programs", r"\Programs\..\Programs"),
        "",
        "   ",
    ],
    ids=[
        "literal",
        "variable",
        "trailing_backslash",
        "other_case",
        "forward_slashes",
        "device_system_drive",
        "trailing_period",
        "current_folder_step",
        "parent_step",
        "empty",
        "blank",
    ],
)
def test_common_startup_at_its_default_yields_no_row(
    tmp_path: Path, stored: str
) -> None:
    """Another spelling of the default folder, or no folder, redirects nothing."""
    plugin = make_plugin(ShellFoldersStartup, tmp_path)
    setup_keys(plugin, {_HKLM_USER_SHELL_FOLDERS: _common_startup_key(stored)})
    setup_filesystem(plugin, {rf"{_COMMON_STARTUP}\evil.bat": "echo pwned"})

    assert plugin.run() == []


@pytest.mark.parametrize(
    "stored",
    [
        _STORED_COMMON_STARTUP.replace(
            "Start Menu", "\N{LATIN SMALL LETTER LONG S}tart Menu"
        ),
        _STORED_COMMON_STARTUP.replace(
            "Start Menu", "\N{LATIN SMALL LIGATURE ST}art Menu"
        ),
    ],
    ids=["long_s", "ligature_st"],
)
def test_common_startup_spelled_with_a_unicode_fold_is_reported(
    tmp_path: Path, stored: str
) -> None:
    """A name that casefolds to the default folder is a folder of its own on NTFS."""
    plugin = make_plugin(ShellFoldersStartup, tmp_path)
    setup_keys(plugin, {_HKLM_USER_SHELL_FOLDERS: _common_startup_key(stored)})

    assert _reported(plugin.run()) == [(_COMMON_STARTUP_PATH, stored)]


def test_user_startup_ending_in_a_period_yields_no_row(tmp_path: Path) -> None:
    """The user's default Startup folder with a trailing period redirects nothing."""
    stored = rf"C:\{_ALICE_STARTUP}."
    plugin = make_plugin(
        ShellFoldersStartup, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(plugin, {_HKU_USER_SHELL_FOLDERS: _user_startup_key(stored)})

    assert plugin.run() == []


def test_user_startup_under_a_kelvin_sign_profile_is_reported(tmp_path: Path) -> None:
    """A profile folder spelled with KELVIN SIGN is apart from the user's own."""
    kelvin_profile = "\N{KELVIN SIGN}im"
    stored = rf"C:\Users\{kelvin_profile}\AppData\Roaming\{_STARTUP_TAIL}"
    plugin = make_plugin(
        ShellFoldersStartup, tmp_path, user_profiles=make_user_profiles("kim")
    )
    setup_keys(plugin, {_HKU_USER_SHELL_FOLDERS: _user_startup_key(stored)})

    assert _reported(plugin.run()) == [
        (rf"HKU\kim\{_HKU_USER_SHELL_FOLDERS}\Startup", stored)
    ]


@pytest.mark.parametrize("stored", _OTHER_DRIVE_STARTUPS, ids=_OTHER_DRIVE_IDS)
def test_common_startup_on_another_drive_is_reported(
    tmp_path: Path, stored: str
) -> None:
    """The default folder path on a drive other than C: is another folder."""
    plugin = make_plugin(ShellFoldersStartup, tmp_path)
    setup_keys(plugin, {_HKLM_USER_SHELL_FOLDERS: _common_startup_key(stored)})

    assert _reported(plugin.run()) == [(_COMMON_STARTUP_PATH, stored)]


@pytest.mark.parametrize("stored", _OTHER_DRIVE_STARTUPS, ids=_OTHER_DRIVE_IDS)
def test_startup_folder_on_another_drive_is_recorded_and_lists_nothing(
    tmp_path: Path, stored: str
) -> None:
    """A folder on another drive is recorded as unexamined, and C: yields no row."""
    plugin = make_plugin(StartupFolder, tmp_path)
    setup_keys(plugin, {_HKLM_USER_SHELL_FOLDERS: _common_startup_key(stored)})
    setup_filesystem(plugin, {rf"{_COMMON_STARTUP}\unused.exe": b"\x00"})

    assert plugin.run() == []
    (failure,) = ledger.failures()
    assert (failure.label, failure.error) == (
        f"startup_folder artifact {stored}",
        _UNMAPPED_FOLDER_ERROR,
    )


@pytest.mark.parametrize(
    "stored",
    [
        _STORED_ALICE_STARTUP,
        rf"%USERPROFILE%\AppData\Roaming\{_STARTUP_TAIL}",
        rf"%APPDATA%\{_STARTUP_TAIL}" + "\\",
    ],
    ids=["literal", "userprofile", "appdata_trailing_backslash"],
)
def test_user_startup_at_its_default_yields_no_row(tmp_path: Path, stored: str) -> None:
    """A clean profile holds its default folder in both keys and yields no row."""
    plugin = make_plugin(
        ShellFoldersStartup, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin,
        {
            _HKU_SHELL_FOLDERS: _user_startup_key(stored),
            _HKU_USER_SHELL_FOLDERS: _user_startup_key(stored),
        },
    )

    assert plugin.run() == []


def test_redirected_user_startup_is_reported(tmp_path: Path) -> None:
    """A per-user redirect under User Shell Folders is reported with user access."""
    plugin = make_plugin(
        ShellFoldersStartup, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin,
        {
            _HKU_SHELL_FOLDERS: _user_startup_key(_STORED_ALICE_STARTUP),
            _HKU_USER_SHELL_FOLDERS: _user_startup_key(_STORED_ALICE_REDIRECT),
        },
    )

    findings = plugin.run()

    assert _reported(findings) == [(_ALICE_STARTUP_PATH, _STORED_ALICE_REDIRECT)]
    assert findings[0].access_gained is AccessLevel.USER


@pytest.mark.parametrize(
    ("key_path", "value_name", "named_folder"),
    [
        (_HKLM_SHELL_FOLDERS, "Common Startup", _COMMON_REDIRECT),
        (_HKU_SHELL_FOLDERS, "Startup", _ALICE_REDIRECT),
    ],
    ids=["machine", "user"],
)
def test_shell_folders_value_yields_no_redirect(
    tmp_path: Path, key_path: str, value_name: str, named_folder: str
) -> None:
    """Windows leaves Shell Folders unread, so its Startup value redirects nothing."""
    plugin = make_plugin(
        ShellFoldersStartup, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin, {key_path: make_node(values={value_name: rf"C:\{named_folder}"})}
    )

    assert plugin.run() == []


def test_default_folder_of_another_profile_is_a_redirect(tmp_path: Path) -> None:
    """A Startup value naming another user's folder runs that user's files."""
    other = rf"C:\{_BOB_STARTUP}"
    plugin = make_plugin(
        ShellFoldersStartup, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(plugin, {_HKU_USER_SHELL_FOLDERS: _user_startup_key(other)})

    assert _reported(plugin.run()) == [(_ALICE_STARTUP_PATH, other)]


def test_machine_shaped_key_in_a_user_hive_yields_no_row(tmp_path: Path) -> None:
    """A user's Startup value lives below Software, and nowhere else is read."""
    plugin = make_plugin(
        ShellFoldersStartup, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin, {_HKLM_USER_SHELL_FOLDERS: _user_startup_key(_STORED_ALICE_REDIRECT)}
    )

    assert plugin.run() == []
