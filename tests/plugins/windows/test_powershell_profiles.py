"""Tests for the PowerShellProfiles check."""

from __future__ import annotations

from pathlib import Path

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1546.powershell_profiles import (
    PowerShellProfiles,
)

from ...windows.conftest import link_directory
from .conftest import (
    make_node,
    make_plugin,
    make_user_profiles,
    setup_filesystem,
    setup_keys,
)

_USER_SHELL_FOLDERS_KEY = (
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
)
_SHELL_FOLDERS_KEY = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders"


def test_system_profile_is_reported_as_system(tmp_path: Path) -> None:
    """The $PSHOME profile runs for every user, so it is a SYSTEM-level hit."""
    plugin = make_plugin(PowerShellProfiles, tmp_path)
    script = r"Windows\System32\WindowsPowerShell\v1.0\profile.ps1"
    setup_filesystem(plugin, {script: "evil-code"})

    findings = plugin.run()

    assert len(findings) == 1
    assert findings[0].path == script
    assert findings[0].value == script
    assert findings[0].resolve_target == script
    assert findings[0].access_gained is AccessLevel.SYSTEM


def test_32_bit_system_profile_is_reported(tmp_path: Path) -> None:
    """The 32-bit Windows PowerShell has its own $PSHOME under SysWOW64."""
    plugin = make_plugin(PowerShellProfiles, tmp_path)
    script = r"Windows\SysWOW64\WindowsPowerShell\v1.0\profile.ps1"
    setup_filesystem(plugin, {script: "evil-code"})

    assert [finding.path for finding in plugin.run()] == [script]


def test_user_profile_is_reported_as_that_user(tmp_path: Path) -> None:
    """A profile under a user Documents folder runs only for that user."""
    plugin = make_plugin(
        PowerShellProfiles, tmp_path, user_profiles=make_user_profiles("alice")
    )
    script = r"Users\alice\Documents\WindowsPowerShell\profile.ps1"
    setup_filesystem(plugin, {script: "evil-code"})

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [(script, script, AccessLevel.USER)]


def test_all_hosts_and_host_specific_system_profiles(tmp_path: Path) -> None:
    """$PSHOME holds an all-hosts and a host-specific profile, both executed."""
    plugin = make_plugin(PowerShellProfiles, tmp_path)
    setup_filesystem(
        plugin,
        {
            r"Windows\System32\WindowsPowerShell\v1.0\profile.ps1": "x",
            r"Windows\System32\WindowsPowerShell\v1.0"
            r"\Microsoft.PowerShell_profile.ps1": "y",
        },
    )

    findings = plugin.run()

    assert [finding.path for finding in findings] == [
        r"Windows\System32\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1",
        r"Windows\System32\WindowsPowerShell\v1.0\profile.ps1",
    ]
    assert all(finding.access_gained is AccessLevel.SYSTEM for finding in findings)


def test_powershell_core_system_profile_found(tmp_path: Path) -> None:
    """A profile beside pwsh.exe in $PSHOME runs for every user and is reported."""
    plugin = make_plugin(PowerShellProfiles, tmp_path)
    setup_filesystem(
        plugin,
        {
            r"Program Files\PowerShell\7\pwsh.exe": b"MZ",
            r"Program Files\PowerShell\7\profile.ps1": "downloader",
        },
    )

    findings = plugin.run()

    assert [finding.path for finding in findings] == [
        r"Program Files\PowerShell\7\profile.ps1"
    ]
    assert findings[0].access_gained is AccessLevel.SYSTEM
    assert findings[0].resolve_target == findings[0].path


def test_powershell_core_version_directories_are_enumerated(tmp_path: Path) -> None:
    """$PSHOME is versioned, so every directory of the install root is walked."""
    plugin = make_plugin(PowerShellProfiles, tmp_path)
    setup_filesystem(
        plugin,
        {
            r"Program Files\PowerShell\7-preview\profile.ps1": "preview payload",
            r"Program Files (x86)\PowerShell\7\Microsoft.PowerShell_profile.ps1": "x86",
        },
    )

    findings = plugin.run()

    assert sorted(finding.path for finding in findings) == [
        r"Program Files (x86)\PowerShell\7\Microsoft.PowerShell_profile.ps1",
        r"Program Files\PowerShell\7-preview\profile.ps1",
    ]


def test_populated_pshome_without_a_profile_stays_quiet(tmp_path: Path) -> None:
    """A stock $PSHOME ships no profile script, so a real install reports nothing."""
    plugin = make_plugin(PowerShellProfiles, tmp_path)
    setup_filesystem(
        plugin,
        {
            r"Windows\System32\WindowsPowerShell\v1.0\powershell.exe": b"MZ",
            r"Windows\System32\WindowsPowerShell\v1.0\types.ps1xml": "<Types/>",
            r"Windows\System32\WindowsPowerShell\v1.0\Modules\Foo\Foo.psm1": "module",
            r"Program Files\PowerShell\7\pwsh.exe": b"MZ",
            r"Program Files\PowerShell\7\pwsh.dll": b"MZ",
        },
    )

    assert plugin.run() == []


def test_host_specific_profiles_found(tmp_path: Path) -> None:
    """The ISE and VSCode host profiles auto-execute too and must be reported."""
    plugin = make_plugin(
        PowerShellProfiles, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_filesystem(
        plugin,
        {
            r"Users\alice\Documents\WindowsPowerShell"
            r"\Microsoft.PowerShellISE_profile.ps1": "ise payload",
            r"Users\alice\Documents\PowerShell\Microsoft.VSCode_profile.ps1": "vsc",
        },
    )

    findings = plugin.run()

    assert sorted(finding.path for finding in findings) == [
        r"Users\alice\Documents\PowerShell\Microsoft.VSCode_profile.ps1",
        r"Users\alice\Documents\WindowsPowerShell"
        r"\Microsoft.PowerShellISE_profile.ps1",
    ]
    assert all(finding.access_gained is AccessLevel.USER for finding in findings)


def test_module_and_script_files_stay_quiet(tmp_path: Path) -> None:
    """A stocked profile directory holds modules and scripts that never auto-execute."""
    plugin = make_plugin(
        PowerShellProfiles, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_filesystem(
        plugin,
        {
            r"Users\alice\Documents\WindowsPowerShell\Modules\Foo\Foo.psm1": "mod",
            r"Users\alice\Documents\WindowsPowerShell\Scripts\helper.ps1": "helper",
            r"Users\alice\Documents\PowerShell\PSReadLine\history.txt": "h",
        },
    )

    assert plugin.run() == []


def test_onedrive_documents_profile_found_without_a_hive(tmp_path: Path) -> None:
    """A OneDrive sync root on disk keeps a redirected profile reachable hive-less."""
    plugin = make_plugin(
        PowerShellProfiles, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_filesystem(
        plugin,
        {
            r"Users\alice\OneDrive - Contoso\Documents\WindowsPowerShell"
            r"\Microsoft.PowerShell_profile.ps1": "kfm payload",
        },
    )

    findings = plugin.run()

    assert [finding.path for finding in findings] == [
        r"Users\alice\OneDrive - Contoso\Documents\WindowsPowerShell"
        r"\Microsoft.PowerShell_profile.ps1"
    ]
    assert findings[0].resolve_target == findings[0].path


def test_redirected_documents_read_from_user_shell_folders(tmp_path: Path) -> None:
    """$PROFILE follows the recorded MyDocuments location, so the check must too."""
    plugin = make_plugin(
        PowerShellProfiles, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin,
        {
            _USER_SHELL_FOLDERS_KEY: make_node(
                values={"Personal": r"%USERPROFILE%\Redirected\Docs"}
            )
        },
    )
    setup_filesystem(
        plugin,
        {
            r"Users\alice\Redirected\Docs\PowerShell\profile.ps1": "redirected",
        },
    )

    findings = plugin.run()

    assert [finding.path for finding in findings] == [
        r"Users\alice\Redirected\Docs\PowerShell\profile.ps1"
    ]


def test_redirection_falls_back_to_shell_folders(tmp_path: Path) -> None:
    """User Shell Folders can be absent while Shell Folders still records the path."""
    plugin = make_plugin(
        PowerShellProfiles, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin,
        {
            _SHELL_FOLDERS_KEY: make_node(
                values={"Personal": r"C:\Users\alice\Redirected\Docs"}
            )
        },
    )
    setup_filesystem(
        plugin,
        {
            r"Users\alice\Redirected\Docs\PowerShell\profile.ps1": "redirected",
        },
    )

    findings = plugin.run()

    assert [finding.path for finding in findings] == [
        r"Users\alice\Redirected\Docs\PowerShell\profile.ps1"
    ]


def test_redirection_ignores_an_undeclared_key(tmp_path: Path) -> None:
    """A Personal value under a key the check never names redirects nothing."""
    plugin = make_plugin(
        PowerShellProfiles, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin,
        {
            r"Software\Decoy\Never\Read": make_node(
                values={"Personal": r"%USERPROFILE%\Redirected\Docs"}
            )
        },
    )
    setup_filesystem(
        plugin,
        {
            r"Users\alice\Redirected\Docs\PowerShell\profile.ps1": "redirected",
        },
    )

    assert plugin.run() == []


def test_one_script_reached_by_two_routes_is_reported_once(tmp_path: Path) -> None:
    """A script behind a redirect back to the default folder is reported once."""
    plugin = make_plugin(
        PowerShellProfiles, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin,
        {
            _USER_SHELL_FOLDERS_KEY: make_node(
                values={"Personal": r"%USERPROFILE%\Documents"}
            )
        },
    )
    setup_filesystem(
        plugin,
        {r"Users\alice\Documents\WindowsPowerShell\profile.ps1": "payload"},
    )

    findings = plugin.run()

    assert [finding.path for finding in findings] == [
        r"Users\alice\Documents\WindowsPowerShell\profile.ps1"
    ]


def test_redirection_to_a_network_share_is_not_resolved(tmp_path: Path) -> None:
    """A Documents folder on a share is outside the image and is treated as absent."""
    plugin = make_plugin(
        PowerShellProfiles, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin,
        {_USER_SHELL_FOLDERS_KEY: make_node(values={"Personal": r"\\fs01\home\alice"})},
    )
    script = r"Users\alice\Documents\PowerShell\profile.ps1"
    setup_filesystem(plugin, {script: "local"})

    assert [finding.path for finding in plugin.run()] == [script]


def test_documents_linked_out_of_the_image_is_not_walked(tmp_path: Path) -> None:
    """A Documents folder that is a link onto the analyst's disk yields nothing."""
    image = tmp_path / "image"
    outside = tmp_path / "host" / "Documents"
    (outside / "WindowsPowerShell").mkdir(parents=True)
    (outside / "WindowsPowerShell" / "profile.ps1").write_text("host file")
    (image / "Users" / "alice").mkdir(parents=True)
    link_directory(image / "Users" / "alice" / "Documents", outside)
    plugin = make_plugin(
        PowerShellProfiles, image, user_profiles=make_user_profiles("alice")
    )

    assert plugin.run() == []


def test_profile_directory_linked_out_of_the_image_is_not_walked(
    tmp_path: Path,
) -> None:
    """A WindowsPowerShell folder that is a link out of the image is not listed."""
    image = tmp_path / "image"
    outside = tmp_path / "host" / "WindowsPowerShell"
    outside.mkdir(parents=True)
    (outside / "profile.ps1").write_text("host file")
    documents = image / "Users" / "alice" / "OneDrive" / "Documents"
    documents.mkdir(parents=True)
    link_directory(documents / "WindowsPowerShell", outside)
    plugin = make_plugin(
        PowerShellProfiles, image, user_profiles=make_user_profiles("alice")
    )

    assert plugin.run() == []
