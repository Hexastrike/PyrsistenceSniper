"""Tests for the Startup folder walk and the Startup redirect check (T1547.001)."""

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
_COMMON_REDIRECT = r"ProgramData\Updater\Startup"
_ALICE_REDIRECT = r"Users\alice\AppData\Local\Updater\Startup"

_EXPLORER_KEY = r"Microsoft\Windows\CurrentVersion\Explorer"
_HKLM_USER_SHELL_FOLDERS = rf"{_EXPLORER_KEY}\User Shell Folders"
_HKLM_SHELL_FOLDERS = rf"{_EXPLORER_KEY}\Shell Folders"
_HKU_USER_SHELL_FOLDERS = rf"Software\{_EXPLORER_KEY}\User Shell Folders"
_HKU_SHELL_FOLDERS = rf"Software\{_EXPLORER_KEY}\Shell Folders"
_COMMON_STARTUP_PATH = rf"HKLM\SOFTWARE\{_HKLM_USER_SHELL_FOLDERS}\Common Startup"


def _startup_value(value_name: str, folder: object) -> object:
    """Build a shell folders key whose Startup value names the given folder."""
    return make_node(values={value_name: folder})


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


class TestStartupFolderWalk:
    """Cases for startup_folder, which owns the files of the folder in use."""

    def test_files_of_the_common_startup_folder_are_reported(
        self, tmp_path: Path
    ) -> None:
        """The all-users Startup folder grants SYSTEM, and desktop.ini is left out."""
        findings = _common_startup_findings(
            tmp_path, {"evil1.bat": "echo 1", "desktop.ini": "[.ShellClassInfo]"}
        )

        assert _reported(findings) == [(rf"{_COMMON_STARTUP}\evil1.bat", "evil1.bat")]
        assert findings[0].access_gained is AccessLevel.SYSTEM
        assert findings[0].resolve_target == findings[0].path

    def test_each_file_is_its_own_finding(self, tmp_path: Path) -> None:
        """Every file of the folder runs at logon, so every file is reported."""
        findings = _common_startup_findings(
            tmp_path, {"evil2.exe": b"\x00", "evil1.bat": "echo 1"}
        )

        assert _reported(findings) == [
            (rf"{_COMMON_STARTUP}\evil1.bat", "evil1.bat"),
            (rf"{_COMMON_STARTUP}\evil2.exe", "evil2.exe"),
        ]

    def test_files_of_a_user_startup_folder_are_reported(self, tmp_path: Path) -> None:
        """A file in a per-user Startup folder is reported with that user's access."""
        plugin = make_plugin(
            StartupFolder, tmp_path, user_profiles=make_user_profiles("alice")
        )
        setup_keys(plugin, {})
        setup_filesystem(plugin, {rf"{_ALICE_STARTUP}\payload.exe": b"\x00"})

        findings = plugin.run()

        assert _reported(findings) == [
            (rf"{_ALICE_STARTUP}\payload.exe", "payload.exe")
        ]
        assert findings[0].access_gained is AccessLevel.USER

    def test_profile_without_a_hive_is_walked_at_the_default_folder(
        self, tmp_path: Path
    ) -> None:
        """A profile without NTUSER.DAT is walked at its default Startup folder."""
        profile = UserProfile(username="bob", profile_path=tmp_path / "Users" / "bob")
        plugin = make_plugin(StartupFolder, tmp_path, user_profiles=[profile])
        startup = rf"Users\bob\AppData\Roaming\{_STARTUP_TAIL}"
        setup_filesystem(plugin, {rf"{startup}\payload.exe": b"\x00"})

        assert _reported(plugin.run()) == [(rf"{startup}\payload.exe", "payload.exe")]

    def test_redirected_common_startup_folder_is_walked(self, tmp_path: Path) -> None:
        """The redirect target runs at logon, so it is the one folder walked."""
        plugin = make_plugin(StartupFolder, tmp_path)
        setup_keys(
            plugin,
            {
                _HKLM_USER_SHELL_FOLDERS: _startup_value(
                    "Common Startup", rf"C:\{_COMMON_REDIRECT}"
                )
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

    def test_redirected_user_startup_folder_is_walked(self, tmp_path: Path) -> None:
        """A user's redirect is read below Software and expanded for that user."""
        plugin = make_plugin(
            StartupFolder, tmp_path, user_profiles=make_user_profiles("alice")
        )
        setup_keys(
            plugin,
            {
                _HKU_USER_SHELL_FOLDERS: _startup_value(
                    "Startup", r"%USERPROFILE%\AppData\Local\Updater\Startup"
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

    def test_user_value_is_not_read_from_the_machine_shaped_key(
        self, tmp_path: Path
    ) -> None:
        """NTUSER.DAT keeps the key below Software, so a key without it is ignored."""
        plugin = make_plugin(
            StartupFolder, tmp_path, user_profiles=make_user_profiles("alice")
        )
        setup_keys(
            plugin,
            {
                _HKLM_USER_SHELL_FOLDERS: _startup_value(
                    "Startup", rf"C:\{_ALICE_REDIRECT}"
                )
            },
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

    def test_user_shell_folders_value_wins_over_shell_folders(
        self, tmp_path: Path
    ) -> None:
        """Windows reads User Shell Folders first, so its value names the folder."""
        plugin = make_plugin(StartupFolder, tmp_path)
        setup_keys(
            plugin,
            {
                _HKLM_USER_SHELL_FOLDERS: _startup_value(
                    "Common Startup", rf"C:\{_COMMON_REDIRECT}"
                ),
                _HKLM_SHELL_FOLDERS: _startup_value(
                    "Common Startup", rf"C:\{_COMMON_STARTUP}"
                ),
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

    def test_shell_folders_value_is_followed_without_the_other(
        self, tmp_path: Path
    ) -> None:
        """With no User Shell Folders value the Shell Folders one names the folder."""
        plugin = make_plugin(StartupFolder, tmp_path)
        setup_keys(
            plugin,
            {
                _HKLM_SHELL_FOLDERS: _startup_value(
                    "Common Startup", rf"C:\{_COMMON_REDIRECT}"
                )
            },
        )
        setup_filesystem(plugin, {rf"{_COMMON_REDIRECT}\implant.exe": b"\x00"})

        assert _reported(plugin.run()) == [
            (rf"{_COMMON_REDIRECT}\implant.exe", "implant.exe")
        ]

    def test_blank_value_leaves_the_default_folder_in_use(self, tmp_path: Path) -> None:
        """A blank Startup value names no folder, so the default one is walked."""
        plugin = make_plugin(StartupFolder, tmp_path)
        setup_keys(
            plugin, {_HKLM_USER_SHELL_FOLDERS: _startup_value("Common Startup", "  ")}
        )
        setup_filesystem(plugin, {rf"{_COMMON_STARTUP}\evil.bat": "echo 1"})

        assert _reported(plugin.run()) == [(rf"{_COMMON_STARTUP}\evil.bat", "evil.bat")]

    def test_redirect_out_of_the_image_is_recorded_and_lists_nothing(
        self, tmp_path: Path
    ) -> None:
        """A redirect to a folder outside the image lists nothing and is recorded."""
        plugin = make_plugin(StartupFolder, tmp_path)
        setup_keys(
            plugin,
            {
                _HKLM_USER_SHELL_FOLDERS: _startup_value(
                    "Common Startup", r"\\fileserver\share\Startup"
                )
            },
        )
        setup_filesystem(plugin, {"pagefile.sys": b"\x00"})

        assert plugin.run() == []
        (failure,) = ledger.failures()
        assert failure.label == r"startup_folder artifact \\fileserver\share\Startup"
        assert "not a path inside the image" in failure.error

    def test_profile_name_cannot_lead_the_default_folder_out_of_the_image(
        self, tmp_path: Path
    ) -> None:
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

    def test_redirected_folder_is_bounded_and_the_cut_is_recorded(
        self, tmp_path: Path
    ) -> None:
        """A redirect cannot turn one registry string into a flood of rows."""
        plugin = make_plugin(StartupFolder, tmp_path)
        setup_keys(
            plugin,
            {
                _HKLM_USER_SHELL_FOLDERS: _startup_value(
                    "Common Startup", rf"C:\{_COMMON_REDIRECT}"
                )
            },
        )
        setup_filesystem(
            plugin,
            {
                rf"{_COMMON_REDIRECT}\planted{index:04d}.exe": b"\x00"
                for index in range(300)
            },
        )

        findings = plugin.run()

        assert len(findings) == 256
        assert findings[-1].path == rf"{_COMMON_REDIRECT}\planted0255.exe"
        (failure,) = ledger.failures()
        assert failure.label == f"startup_folder artifact {_COMMON_REDIRECT}"
        assert "300 files" in failure.error
        assert "first 256" in failure.error

    def test_ordinary_startup_folder_is_never_truncated(self, tmp_path: Path) -> None:
        """The bound sits far above any real Startup folder, so nothing is capped."""
        findings = _common_startup_findings(
            tmp_path,
            {
                f"vendor{index:02d}.lnk": build_shell_link(
                    local_base_path=rf"C:\Program Files\Vendor{index}\app.exe"
                )
                for index in range(24)
            },
        )

        assert len(findings) == 24
        assert ledger.failures() == ()


class TestStartupShortcuts:
    """Cases for shortcuts in a Startup folder, reported by what they launch."""

    def test_shortcut_reports_its_target_not_the_shortcut(self, tmp_path: Path) -> None:
        """A .lnk dropped in Startup must resolve to the binary it launches."""
        payload = r"Users\bob\AppData\Local\Temp\svchost.exe"
        findings = _common_startup_findings(
            tmp_path,
            {"OneDrive.lnk": build_shell_link(local_base_path=rf"C:\{payload}")},
        )

        assert _reported(findings) == [(rf"{_COMMON_STARTUP}\OneDrive.lnk", payload)]
        assert findings[0].resolve_target == payload
        assert ledger.failures() == ()

    def test_shortcut_arguments_are_reported_with_the_target(
        self, tmp_path: Path
    ) -> None:
        """A LOLBin shortcut persists through its arguments, which must be shown."""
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

    def test_shortcut_relative_target_is_joined_onto_its_folder(
        self, tmp_path: Path
    ) -> None:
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

    def test_shortcut_environment_target_is_expanded(self, tmp_path: Path) -> None:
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

    def test_user_shortcut_expands_against_the_owning_profile(
        self, tmp_path: Path
    ) -> None:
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

    def test_shortcut_without_a_file_target_keeps_its_own_name(
        self, tmp_path: Path
    ) -> None:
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

    def test_unreadable_shortcut_is_reported_as_lost_coverage(
        self, tmp_path: Path
    ) -> None:
        """A .lnk that will not parse keeps its finding and is recorded as lost."""
        findings = _common_startup_findings(tmp_path, {"broken.lnk": b"\xff" * 128})

        assert [finding.value for finding in findings] == ["broken.lnk"]
        assert findings[0].resolve_target == findings[0].path
        (failure,) = ledger.failures()
        assert failure.label.startswith("startup_folder artifact ")
        assert failure.label.endswith("broken.lnk")
        assert "ValueError" in failure.error

    def test_file_that_is_no_shortcut_is_not_parsed_as_one(
        self, tmp_path: Path
    ) -> None:
        """A dropped executable is its own payload and is resolved to itself."""
        findings = _common_startup_findings(tmp_path, {"payload.exe": b"\x00" * 64})

        assert [finding.value for finding in findings] == ["payload.exe"]
        assert findings[0].resolve_target == findings[0].path
        assert ledger.failures() == ()


class TestStartupRedirect:
    """Cases for shell_folders_startup, which owns the redirect and no file."""

    def test_redirected_common_startup_is_reported(self, tmp_path: Path) -> None:
        """Repointing Common Startup hides persistence from a reader of the folder."""
        plugin = make_plugin(ShellFoldersStartup, tmp_path)
        setup_keys(
            plugin,
            {
                _HKLM_USER_SHELL_FOLDERS: _startup_value(
                    "Common Startup", rf"C:\{_COMMON_REDIRECT}"
                )
            },
        )

        findings = plugin.run()

        assert _reported(findings) == [
            (_COMMON_STARTUP_PATH, rf"C:\{_COMMON_REDIRECT}")
        ]
        assert findings[0].access_gained is AccessLevel.SYSTEM
        assert findings[0].command == ""

    def test_files_of_a_redirected_folder_are_left_to_startup_folder(
        self, tmp_path: Path
    ) -> None:
        """Each file is reported once, by the check that walks the folder in use."""
        plugin = make_plugin(ShellFoldersStartup, tmp_path)
        setup_keys(
            plugin,
            {
                _HKLM_USER_SHELL_FOLDERS: _startup_value(
                    "Common Startup", rf"C:\{_COMMON_REDIRECT}"
                )
            },
        )
        setup_filesystem(
            plugin,
            {
                rf"{_COMMON_REDIRECT}\planted{index:04d}.exe": b"\x00"
                for index in range(300)
            },
        )

        assert [finding.path for finding in plugin.run()] == [_COMMON_STARTUP_PATH]
        assert ledger.failures() == ()

    def test_redirect_written_with_a_variable_is_reported_as_stored(
        self, tmp_path: Path
    ) -> None:
        """A redirect written with an environment variable is still a redirect."""
        stored = r"%SYSTEMDRIVE%\ProgramData\Updater\Startup"
        plugin = make_plugin(ShellFoldersStartup, tmp_path)
        setup_keys(
            plugin, {_HKLM_USER_SHELL_FOLDERS: _startup_value("Common Startup", stored)}
        )

        assert _reported(plugin.run()) == [(_COMMON_STARTUP_PATH, stored)]

    @pytest.mark.parametrize(
        "stored",
        [
            rf"C:\{_COMMON_STARTUP}",
            rf"%ProgramData%\{_STARTUP_TAIL}",
            rf"C:\{_COMMON_STARTUP}" + "\\",
            rf"c:\{_COMMON_STARTUP}".upper(),
            rf"C:\{_COMMON_STARTUP}".replace("\\", "/"),
            "",
            "   ",
        ],
        ids=[
            "literal",
            "variable",
            "trailing_backslash",
            "other_case",
            "forward_slashes",
            "empty",
            "blank",
        ],
    )
    def test_common_startup_at_its_default_is_not_a_redirect(
        self, tmp_path: Path, stored: str
    ) -> None:
        """Another spelling of the default folder, or no folder, redirects nothing."""
        plugin = make_plugin(ShellFoldersStartup, tmp_path)
        setup_keys(
            plugin, {_HKLM_USER_SHELL_FOLDERS: _startup_value("Common Startup", stored)}
        )
        setup_filesystem(plugin, {rf"{_COMMON_STARTUP}\evil.bat": "echo pwned"})

        assert plugin.run() == []

    @pytest.mark.parametrize(
        "stored",
        [
            rf"C:\{_ALICE_STARTUP}",
            rf"%USERPROFILE%\AppData\Roaming\{_STARTUP_TAIL}",
            rf"%APPDATA%\{_STARTUP_TAIL}" + "\\",
        ],
        ids=["literal", "userprofile", "appdata_trailing_backslash"],
    )
    def test_user_startup_at_its_default_is_not_a_redirect(
        self, tmp_path: Path, stored: str
    ) -> None:
        """Both per-user keys at their default is the state of every clean profile."""
        plugin = make_plugin(
            ShellFoldersStartup, tmp_path, user_profiles=make_user_profiles("alice")
        )
        setup_keys(
            plugin,
            {
                _HKU_SHELL_FOLDERS: _startup_value("Startup", stored),
                _HKU_USER_SHELL_FOLDERS: _startup_value("Startup", stored),
            },
        )

        assert plugin.run() == []

    def test_redirected_user_startup_is_reported_for_the_key_that_holds_it(
        self, tmp_path: Path
    ) -> None:
        """A per-user redirect fires once, for the key whose value left the default."""
        plugin = make_plugin(
            ShellFoldersStartup, tmp_path, user_profiles=make_user_profiles("alice")
        )
        setup_keys(
            plugin,
            {
                _HKU_SHELL_FOLDERS: _startup_value("Startup", rf"C:\{_ALICE_STARTUP}"),
                _HKU_USER_SHELL_FOLDERS: _startup_value(
                    "Startup", rf"C:\{_ALICE_REDIRECT}"
                ),
            },
        )

        findings = plugin.run()

        assert _reported(findings) == [
            (rf"HKU\alice\{_HKU_USER_SHELL_FOLDERS}\Startup", rf"C:\{_ALICE_REDIRECT}")
        ]
        assert findings[0].access_gained is AccessLevel.USER

    def test_default_folder_of_another_profile_is_a_redirect(
        self, tmp_path: Path
    ) -> None:
        """A Startup value naming another user's folder runs that user's files."""
        other = rf"C:\Users\bob\AppData\Roaming\{_STARTUP_TAIL}"
        plugin = make_plugin(
            ShellFoldersStartup, tmp_path, user_profiles=make_user_profiles("alice")
        )
        setup_keys(plugin, {_HKU_SHELL_FOLDERS: _startup_value("Startup", other)})

        assert _reported(plugin.run()) == [
            (rf"HKU\alice\{_HKU_SHELL_FOLDERS}\Startup", other)
        ]

    def test_machine_shaped_key_is_not_read_from_a_user_hive(
        self, tmp_path: Path
    ) -> None:
        """A user's Startup value lives below Software, and nowhere else is read."""
        plugin = make_plugin(
            ShellFoldersStartup, tmp_path, user_profiles=make_user_profiles("alice")
        )
        setup_keys(
            plugin,
            {
                _HKLM_USER_SHELL_FOLDERS: _startup_value(
                    "Startup", rf"C:\{_ALICE_REDIRECT}"
                )
            },
        )

        assert plugin.run() == []
