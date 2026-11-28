"""Tests for the PowerShellProfiles check."""

from __future__ import annotations

from pathlib import Path

import pytest
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1546.powershell_profiles import (
    PowerShellProfiles,
)

from ...conftest import link_directory
from .conftest import (
    make_node,
    make_plugin,
    make_user_profiles,
    setup_filesystem,
    setup_keys,
)

_PSHOME = r"Windows\System32\WindowsPowerShell\v1.0"
_POWERSHELL_INSTALL_ROOT = r"Program Files\PowerShell"
_DOCUMENTS = r"Users\alice\Documents"
_DOCUMENTS_SCRIPT = rf"{_DOCUMENTS}\WindowsPowerShell\profile.ps1"
_REDIRECTED_SCRIPT = r"Users\alice\Redirected\Docs\PowerShell\profile.ps1"
_ONEDRIVE_SCRIPT = (
    r"Users\alice\OneDrive - Contoso\Documents"
    r"\WindowsPowerShell\Microsoft.PowerShell_profile.ps1"
)
_USER_SHELL_FOLDERS_KEY = (
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
)
_SHELL_FOLDERS_KEY = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders"


def _plugin(image: Path, *usernames: str) -> object:
    """Build the check over an image whose user profiles are these users'."""
    profiles = make_user_profiles(*usernames) if usernames else []
    return make_plugin(PowerShellProfiles, image, user_profiles=profiles)


def _paths(plugin: object) -> list[str]:
    """Run the check and return the path of every finding, in report order."""
    return [finding.path for finding in plugin.run()]


def test_all_hosts_profile_in_pshome_is_a_system_row(tmp_path: Path) -> None:
    """The $PSHOME profile runs for every user, so it is reported as SYSTEM."""
    plugin = _plugin(tmp_path)
    script = rf"{_PSHOME}\profile.ps1"
    setup_filesystem(plugin, {script: "evil-code"})

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.resolve_target, finding.access_gained)
        for finding in findings
    ] == [(script, script, script, AccessLevel.SYSTEM)]


def test_32_bit_pshome_profile_is_reported(tmp_path: Path) -> None:
    """The 32-bit Windows PowerShell has its own $PSHOME under SysWOW64."""
    plugin = _plugin(tmp_path)
    script = r"Windows\SysWOW64\WindowsPowerShell\v1.0\profile.ps1"
    setup_filesystem(plugin, {script: "evil-code"})

    assert _paths(plugin) == [script]


def test_user_profile_is_reported_as_that_user(tmp_path: Path) -> None:
    """A profile under a user's Documents folder runs for that user alone."""
    plugin = _plugin(tmp_path, "alice")
    setup_filesystem(plugin, {_DOCUMENTS_SCRIPT: "evil-code"})

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [(_DOCUMENTS_SCRIPT, _DOCUMENTS_SCRIPT, AccessLevel.USER)]


def test_all_hosts_and_host_profiles_in_pshome_are_reported(tmp_path: Path) -> None:
    """$PSHOME holds an all-hosts and a host profile, and both run."""
    plugin = _plugin(tmp_path)
    setup_filesystem(
        plugin,
        {
            rf"{_PSHOME}\profile.ps1": "x",
            rf"{_PSHOME}\Microsoft.PowerShell_profile.ps1": "y",
        },
    )

    findings = plugin.run()

    assert [(finding.path, finding.access_gained) for finding in findings] == [
        (rf"{_PSHOME}\Microsoft.PowerShell_profile.ps1", AccessLevel.SYSTEM),
        (rf"{_PSHOME}\profile.ps1", AccessLevel.SYSTEM),
    ]


def test_powershell_7_pshome_profile_is_reported(tmp_path: Path) -> None:
    """A profile beside pwsh.exe in $PSHOME runs for every user and is reported."""
    plugin = _plugin(tmp_path)
    script = rf"{_POWERSHELL_INSTALL_ROOT}\7\profile.ps1"
    setup_filesystem(
        plugin,
        {rf"{_POWERSHELL_INSTALL_ROOT}\7\pwsh.exe": b"MZ", script: "downloader"},
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.resolve_target, finding.access_gained)
        for finding in findings
    ] == [(script, script, AccessLevel.SYSTEM)]


def test_every_folder_of_a_powershell_install_root_is_searched(
    tmp_path: Path,
) -> None:
    """$PSHOME of PowerShell 7 is versioned, so each install root folder is walked."""
    plugin = _plugin(tmp_path)
    setup_filesystem(
        plugin,
        {
            rf"{_POWERSHELL_INSTALL_ROOT}\7-preview\profile.ps1": "preview payload",
            r"Program Files (x86)\PowerShell\7\Microsoft.PowerShell_profile.ps1": "x86",
        },
    )

    assert sorted(_paths(plugin)) == [
        r"Program Files (x86)\PowerShell\7\Microsoft.PowerShell_profile.ps1",
        rf"{_POWERSHELL_INSTALL_ROOT}\7-preview\profile.ps1",
    ]


def test_stock_pshome_yields_no_row(tmp_path: Path) -> None:
    """A stock $PSHOME ships no profile script, so a real install yields no row."""
    plugin = _plugin(tmp_path)
    setup_filesystem(
        plugin,
        {
            rf"{_PSHOME}\powershell.exe": b"MZ",
            rf"{_PSHOME}\types.ps1xml": "<Types/>",
            rf"{_PSHOME}\Modules\Foo\Foo.psm1": "module",
            rf"{_POWERSHELL_INSTALL_ROOT}\7\pwsh.exe": b"MZ",
            rf"{_POWERSHELL_INSTALL_ROOT}\7\pwsh.dll": b"MZ",
        },
    )

    assert _paths(plugin) == []


def test_ise_and_vscode_profiles_of_a_user_are_reported(tmp_path: Path) -> None:
    """The ISE and VS Code host profiles in a user's Documents run for that user."""
    plugin = _plugin(tmp_path, "alice")
    setup_filesystem(
        plugin,
        {
            rf"{_DOCUMENTS}\WindowsPowerShell\Microsoft.PowerShellISE_profile.ps1": "i",
            rf"{_DOCUMENTS}\PowerShell\Microsoft.VSCode_profile.ps1": "vsc",
        },
    )

    findings = plugin.run()

    assert sorted((finding.path, finding.access_gained) for finding in findings) == [
        (rf"{_DOCUMENTS}\PowerShell\Microsoft.VSCode_profile.ps1", AccessLevel.USER),
        (
            rf"{_DOCUMENTS}\WindowsPowerShell\Microsoft.PowerShellISE_profile.ps1",
            AccessLevel.USER,
        ),
    ]


def test_host_profile_name_needs_a_shell_id_and_an_underscore(tmp_path: Path) -> None:
    """A host profile name holds a ShellId and an underscore before profile.ps1."""
    plugin = _plugin(tmp_path, "alice")
    setup_filesystem(
        plugin,
        {
            rf"{_PSHOME}\myprofile.ps1": "x",
            rf"{_PSHOME}\_profile.ps1": "x",
            rf"{_PSHOME}\Contoso.Shell_profile.ps1": "y",
            rf"{_DOCUMENTS}\WindowsPowerShell\oldprofile.ps1": "z",
        },
    )

    assert _paths(plugin) == [rf"{_PSHOME}\Contoso.Shell_profile.ps1"]


@pytest.mark.parametrize(
    "file_name",
    [
        "pro\N{LATIN SMALL LIGATURE FI}le.ps1",
        "profile.p\N{LATIN SMALL LETTER LONG S}1",
    ],
    ids=["fi-ligature", "long-s"],
)
def test_name_that_casefolds_to_profile_ps1_yields_no_row(
    tmp_path: Path, file_name: str
) -> None:
    """NTFS folds A to Z alone, so these names are files other than profile.ps1."""
    plugin = _plugin(tmp_path)
    setup_filesystem(plugin, {rf"{_PSHOME}\{file_name}": "x"})

    assert _paths(plugin) == []


def test_modules_scripts_and_history_in_a_profile_folder_yield_no_row(
    tmp_path: Path,
) -> None:
    """Modules, scripts and history below a profile folder are skipped."""
    plugin = _plugin(tmp_path, "alice")
    setup_filesystem(
        plugin,
        {
            rf"{_DOCUMENTS}\WindowsPowerShell\Modules\Foo\Foo.psm1": "mod",
            rf"{_DOCUMENTS}\WindowsPowerShell\Scripts\helper.ps1": "helper",
            rf"{_DOCUMENTS}\PowerShell\PSReadLine\history.txt": "h",
        },
    )

    assert _paths(plugin) == []


def test_onedrive_documents_profile_is_reported_without_a_hive(tmp_path: Path) -> None:
    """A profile in OneDrive's Documents folder is reported without the user's hive."""
    plugin = _plugin(tmp_path, "alice")
    setup_filesystem(plugin, {_ONEDRIVE_SCRIPT: "kfm payload"})

    findings = plugin.run()

    assert [(finding.path, finding.resolve_target) for finding in findings] == [
        (_ONEDRIVE_SCRIPT, _ONEDRIVE_SCRIPT)
    ]


def test_documents_folder_recorded_in_user_shell_folders_is_searched(
    tmp_path: Path,
) -> None:
    """$PROFILE follows the recorded MyDocuments location, and so does the check."""
    plugin = _plugin(tmp_path, "alice")
    setup_keys(
        plugin,
        {
            _USER_SHELL_FOLDERS_KEY: make_node(
                values={"Personal": r"%USERPROFILE%\Redirected\Docs"}
            )
        },
    )
    setup_filesystem(plugin, {_REDIRECTED_SCRIPT: "redirected"})

    assert _paths(plugin) == [_REDIRECTED_SCRIPT]


def test_documents_moved_to_onedrive_leaves_the_default_folder_out(
    tmp_path: Path,
) -> None:
    """A Documents folder moved to OneDrive leaves the default folder's script out."""
    plugin = _plugin(tmp_path, "alice")
    setup_keys(
        plugin,
        {
            _USER_SHELL_FOLDERS_KEY: make_node(
                values={"Personal": r"%USERPROFILE%\OneDrive - Contoso\Documents"}
            )
        },
    )
    setup_filesystem(plugin, {_ONEDRIVE_SCRIPT: "moved", _DOCUMENTS_SCRIPT: "stale"})

    assert _paths(plugin) == [_ONEDRIVE_SCRIPT]


def test_onedrive_folder_the_hive_leaves_unnamed_yields_no_row(tmp_path: Path) -> None:
    """A OneDrive folder that User Shell Folders leaves unnamed yields no row."""
    plugin = _plugin(tmp_path, "alice")
    setup_keys(
        plugin,
        {
            _USER_SHELL_FOLDERS_KEY: make_node(
                values={"Personal": r"%USERPROFILE%\Documents"}
            )
        },
    )
    setup_filesystem(plugin, {_ONEDRIVE_SCRIPT: "unread"})

    assert _paths(plugin) == []


def test_shell_folders_record_leaves_the_default_folder_searched(
    tmp_path: Path,
) -> None:
    """Windows resolves Documents without Shell Folders, so the default is searched."""
    plugin = _plugin(tmp_path, "alice")
    setup_keys(
        plugin,
        {
            _SHELL_FOLDERS_KEY: make_node(
                values={"Personal": r"C:\Users\alice\Redirected\Docs"}
            )
        },
    )
    setup_filesystem(
        plugin, {_REDIRECTED_SCRIPT: "redirected", _DOCUMENTS_SCRIPT: "default"}
    )

    assert _paths(plugin) == [_DOCUMENTS_SCRIPT]


def test_user_shell_folders_without_personal_leaves_the_default_folder_searched(
    tmp_path: Path,
) -> None:
    """User Shell Folders without Personal leaves Documents at its default folder."""
    plugin = _plugin(tmp_path, "alice")
    setup_keys(
        plugin,
        {
            _USER_SHELL_FOLDERS_KEY: make_node(
                values={"Desktop": r"%USERPROFILE%\Desktop"}
            ),
            _SHELL_FOLDERS_KEY: make_node(
                values={"Personal": r"C:\Users\alice\Redirected\Docs"}
            ),
        },
    )
    setup_filesystem(
        plugin, {_REDIRECTED_SCRIPT: "redirected", _DOCUMENTS_SCRIPT: "default"}
    )

    assert _paths(plugin) == [_DOCUMENTS_SCRIPT]


def test_personal_value_under_another_key_redirects_nothing(tmp_path: Path) -> None:
    """A Personal value outside User Shell Folders moves no Documents folder."""
    plugin = _plugin(tmp_path, "alice")
    setup_keys(
        plugin,
        {
            r"Software\Decoy\Unread": make_node(
                values={"Personal": r"%USERPROFILE%\Redirected\Docs"}
            )
        },
    )
    setup_filesystem(plugin, {_REDIRECTED_SCRIPT: "redirected"})

    assert _paths(plugin) == []


def test_personal_naming_the_default_folder_reports_its_script(tmp_path: Path) -> None:
    """A Personal value naming the default Documents folder reports its script once."""
    plugin = _plugin(tmp_path, "alice")
    setup_keys(
        plugin,
        {
            _USER_SHELL_FOLDERS_KEY: make_node(
                values={"Personal": r"%USERPROFILE%\Documents"}
            )
        },
    )
    setup_filesystem(plugin, {_DOCUMENTS_SCRIPT: "payload"})

    assert _paths(plugin) == [_DOCUMENTS_SCRIPT]


def test_documents_redirected_to_a_share_leaves_the_default_folder_out(
    tmp_path: Path,
) -> None:
    """With Documents on a share, a script in the default folder yields no row."""
    plugin = _plugin(tmp_path, "alice")
    setup_keys(
        plugin,
        {_USER_SHELL_FOLDERS_KEY: make_node(values={"Personal": r"\\fs01\home\alice"})},
    )
    setup_filesystem(plugin, {_DOCUMENTS_SCRIPT: "local"})

    assert _paths(plugin) == []


def test_documents_linked_out_of_the_image_is_left_out(tmp_path: Path) -> None:
    """A Documents folder that is a link onto the analyst's disk yields nothing."""
    image = tmp_path / "image"
    outside = tmp_path / "host" / "Documents"
    (outside / "WindowsPowerShell").mkdir(parents=True)
    (outside / "WindowsPowerShell" / "profile.ps1").write_text("host file")
    (image / "Users" / "alice").mkdir(parents=True)
    link_directory(image / "Users" / "alice" / "Documents", outside)

    assert _paths(_plugin(image, "alice")) == []


def test_profile_folder_linked_out_of_the_image_is_left_out(tmp_path: Path) -> None:
    """A WindowsPowerShell folder that is a link out of the image yields no row."""
    image = tmp_path / "image"
    outside = tmp_path / "host" / "WindowsPowerShell"
    outside.mkdir(parents=True)
    (outside / "profile.ps1").write_text("host file")
    documents = image / "Users" / "alice" / "OneDrive" / "Documents"
    documents.mkdir(parents=True)
    link_directory(documents / "WindowsPowerShell", outside)

    assert _paths(_plugin(image, "alice")) == []


def test_home_folder_linked_out_of_the_image_is_left_out(tmp_path: Path) -> None:
    """A home folder that is a link out of the image yields no OneDrive folder."""
    image = tmp_path / "image"
    outside = tmp_path / "host" / "alice"
    onedrive_profiles = outside / "OneDrive" / "Documents" / "WindowsPowerShell"
    onedrive_profiles.mkdir(parents=True)
    (onedrive_profiles / "profile.ps1").write_text("host file")
    (image / "Users").mkdir(parents=True)
    link_directory(image / "Users" / "alice", outside)

    assert _paths(_plugin(image, "alice")) == []


def test_install_root_linked_out_of_the_image_is_left_out(tmp_path: Path) -> None:
    """A PowerShell install root that is a link out of the image yields no row."""
    image = tmp_path / "image"
    outside = tmp_path / "host" / "PowerShell"
    (outside / "7").mkdir(parents=True)
    (outside / "7" / "profile.ps1").write_text("host file")
    (image / "Program Files").mkdir(parents=True)
    link_directory(image / "Program Files" / "PowerShell", outside)

    assert _paths(_plugin(image)) == []
