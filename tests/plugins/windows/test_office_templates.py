"""Tests for the office_templates check: templates Office auto-loads (T1137.001)."""

from __future__ import annotations

from pathlib import Path

from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel, CheckFailure, Finding
from pyrsistencesniper.plugins.windows.T1137.office_templates import OfficeTemplates
from pyrsistencesniper.windows.resolver import WindowsResolver

from ...windows.conftest import link_directory
from .conftest import make_plugin, make_user_profiles, setup_filesystem

_WORD_STARTUP = r"AppData\Roaming\Microsoft\Word\STARTUP"
_EXCEL_XLSTART = r"AppData\Roaming\Microsoft\Excel\XLSTART"
_TEMPLATES = r"AppData\Roaming\Microsoft\Templates"
_OFFICE = r"Program Files\Microsoft Office"


def _plugin(image_root: Path, username: str = "alice") -> OfficeTemplates:
    """Build the check over an image with one user profile."""
    return make_plugin(
        OfficeTemplates, image_root, user_profiles=make_user_profiles(username)
    )


def _scan(image_root: Path, files: dict[str, bytes | str]) -> list[Finding]:
    """Run the check for user alice over an image holding the given files."""
    plugin = _plugin(image_root)
    setup_filesystem(plugin, files)
    return plugin.run()


def _host_folder(tmp_path: Path, file_name: str) -> Path:
    """Create a folder outside the image holding one file Office would load."""
    folder = tmp_path / "host"
    folder.mkdir()
    (folder / file_name).write_bytes(b"host content")
    return folder


def test_normal_dotm_is_reported_as_the_file_to_inspect(tmp_path: Path) -> None:
    """Word loads Normal.dotm on every launch, in the signed-in user context."""
    template = rf"Users\alice\{_TEMPLATES}\Normal.dotm"

    (finding,) = _scan(tmp_path, {template: "malicious macro"})

    assert finding.path == template
    assert finding.value == template
    assert finding.resolve_target == template
    assert finding.access_gained is AccessLevel.USER


def test_both_default_templates_are_reported(tmp_path: Path) -> None:
    """Outlook's NormalEmail.dotm auto-loads just as Word's Normal.dotm does."""
    findings = _scan(
        tmp_path,
        {
            rf"Users\alice\{_TEMPLATES}\Normal.dotm": "macro",
            rf"Users\alice\{_TEMPLATES}\NormalEmail.dotm": "macro",
        },
    )

    assert [finding.path for finding in findings] == [
        rf"Users\alice\{_TEMPLATES}\Normal.dotm",
        rf"Users\alice\{_TEMPLATES}\NormalEmail.dotm",
    ]


def test_other_user_templates_stay_quiet(tmp_path: Path) -> None:
    """Files in Templates other than the auto-loaded defaults yield no finding."""
    findings = _scan(
        tmp_path,
        {
            rf"Users\alice\{_TEMPLATES}\MyLetterhead.dotx": "an ordinary template",
            rf"Users\alice\{_TEMPLATES}\LiveContent\report.dotx": "nested",
        },
    )

    assert findings == []


def test_word_startup_folder_is_enumerated(tmp_path: Path) -> None:
    """Word loads every file in STARTUP, so every file in the folder is reported."""
    findings = _scan(
        tmp_path,
        {
            rf"Users\alice\{_WORD_STARTUP}\OfficeHelper.dotm": "AutoExec macro",
            rf"Users\alice\{_WORD_STARTUP}\legacy.wll": b"MZ",
        },
    )

    assert [(finding.path, finding.access_gained) for finding in findings] == [
        (rf"Users\alice\{_WORD_STARTUP}\legacy.wll", AccessLevel.USER),
        (rf"Users\alice\{_WORD_STARTUP}\OfficeHelper.dotm", AccessLevel.USER),
    ]


def test_xlstart_folder_is_enumerated_beyond_personal_xlsb(tmp_path: Path) -> None:
    """Excel auto-opens every file in XLSTART, so a file of any name is reported."""
    findings = _scan(
        tmp_path, {rf"Users\alice\{_EXCEL_XLSTART}\update.xlam": "add-in payload"}
    )

    assert [finding.path for finding in findings] == [
        rf"Users\alice\{_EXCEL_XLSTART}\update.xlam"
    ]


def test_machine_wide_office_folders_grant_system(tmp_path: Path) -> None:
    """The Office install's own STARTUP and XLSTART folders load for every user."""
    findings = _scan(
        tmp_path,
        {
            rf"{_OFFICE}\root\Office16\STARTUP\PDFMaker.dotm": "x",
            r"Program Files (x86)\Microsoft Office\Office15\XLSTART\vendor.xlam": "y",
        },
    )

    assert [(finding.path, finding.access_gained) for finding in findings] == [
        (rf"{_OFFICE}\root\Office16\STARTUP\PDFMaker.dotm", AccessLevel.SYSTEM),
        (
            r"Program Files (x86)\Microsoft Office\Office15\XLSTART\vendor.xlam",
            AccessLevel.SYSTEM,
        ),
    ]


def test_shell_metadata_in_the_load_folders_is_not_reported(tmp_path: Path) -> None:
    """A stock Office install leaves STARTUP and XLSTART empty and reports nothing."""
    findings = _scan(
        tmp_path,
        {
            rf"Users\alice\{_WORD_STARTUP}\desktop.ini": "[.ShellClassInfo]",
            rf"Users\alice\{_EXCEL_XLSTART}\desktop.ini": "[.ShellClassInfo]",
        },
    )

    assert findings == []


def test_overfilled_folder_is_capped_and_recorded(tmp_path: Path) -> None:
    """A folder stuffed to bury one entry is bounded, and the report says so."""
    findings = _scan(
        tmp_path,
        {
            rf"Users\alice\{_WORD_STARTUP}\filler{index:04d}.dotm": "x"
            for index in range(200)
        },
    )

    assert [finding.path for finding in findings] == [
        rf"Users\alice\{_WORD_STARTUP}\filler{index:04d}.dotm" for index in range(128)
    ]
    assert ledger.failures() == (
        CheckFailure(
            check_id="office_templates",
            artifact=rf"Users\alice\{_WORD_STARTUP}",
            error=(
                "folder holds 200 files, only the first 128 were examined; "
                "a folder this large is itself an anomaly"
            ),
        ),
    )


def test_user_folder_linking_out_of_the_image_lists_nothing(tmp_path: Path) -> None:
    """A STARTUP folder that leaves the image is not listed, nor is the image root."""
    image = tmp_path / "image"
    plugin = _plugin(image)
    setup_filesystem(plugin, {"pagefile.sys": b""})
    word_folder = (
        image / "Users" / "alice" / "AppData" / "Roaming" / "Microsoft" / "Word"
    )
    word_folder.mkdir(parents=True)
    link_directory(word_folder / "STARTUP", _host_folder(tmp_path, "host.dotm"))

    assert plugin.run() == []


def test_program_directory_that_is_a_link_is_not_walked(tmp_path: Path) -> None:
    """An Office program directory linking out of the image is left out of the walk."""
    image = tmp_path / "image"
    plugin = _plugin(image)
    (image / "Program Files" / "Microsoft Office").mkdir(parents=True)
    host_startup = tmp_path / "host" / "STARTUP"
    host_startup.mkdir(parents=True)
    (host_startup / "host.dotm").write_bytes(b"host content")
    link_directory(
        image / "Program Files" / "Microsoft Office" / "Office16", tmp_path / "host"
    )

    assert plugin.run() == []


def test_install_root_linking_out_of_the_image_is_not_read(tmp_path: Path) -> None:
    """An install root that leaves the image resolves to nothing and raises nothing."""
    image = tmp_path / "image"
    plugin = _plugin(image)
    (image / "Program Files").mkdir(parents=True)
    host_startup = tmp_path / "host" / "Office16" / "STARTUP"
    host_startup.mkdir(parents=True)
    (host_startup / "host.dotm").write_bytes(b"host content")
    link_directory(image / "Program Files" / "Microsoft Office", tmp_path / "host")

    assert plugin.run() == []


def test_template_under_a_profile_name_with_a_space_resolves(tmp_path: Path) -> None:
    """resolve_target makes the template itself the artifact the pipeline hashes."""
    plugin = _plugin(tmp_path, "alice smith")
    setup_filesystem(
        plugin, {rf"Users\alice smith\{_TEMPLATES}\Normal.dotm": "AutoOpen macro"}
    )

    (finding,) = plugin.run()
    resolved = WindowsResolver(plugin.filesystem).resolve(finding)

    assert resolved.exists is True
    assert len(resolved.sha256) == 64


def test_startup_file_under_a_profile_name_with_a_space_resolves(
    tmp_path: Path,
) -> None:
    """An enumerated STARTUP add-in is hashed too, space in the profile name or not."""
    plugin = _plugin(tmp_path, "alice smith")
    setup_filesystem(
        plugin,
        {rf"Users\alice smith\{_WORD_STARTUP}\OfficeHelper.dotm": "AutoExec macro"},
    )

    (finding,) = plugin.run()
    resolved = WindowsResolver(plugin.filesystem).resolve(finding)

    assert resolved.exists is True
    assert len(resolved.sha256) == 64
