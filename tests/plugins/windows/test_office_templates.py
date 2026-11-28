"""Tests for the office_templates check: templates Office auto-loads (T1137.001)."""

from __future__ import annotations

from pathlib import Path, PureWindowsPath

from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel, CheckFailure, Finding
from pyrsistencesniper.plugins.windows.T1137.office_templates import OfficeTemplates
from pyrsistencesniper.windows.resolver import WindowsResolver

from ...conftest import link_directory
from .conftest import make_plugin, make_user_profiles, setup_filesystem

_USERNAME = "alice"
_SPACED_USERNAME = "alice smith"
_ALICE_HOME = rf"Users\{_USERNAME}"
_SPACED_HOME = rf"Users\{_SPACED_USERNAME}"
_WORD_STARTUP = r"AppData\Roaming\Microsoft\Word\STARTUP"
_EXCEL_XLSTART = r"AppData\Roaming\Microsoft\Excel\XLSTART"
_TEMPLATES = r"AppData\Roaming\Microsoft\Templates"
_OFFICE = r"Program Files\Microsoft Office"
_NORMAL_DOTM = rf"{_ALICE_HOME}\{_TEMPLATES}\Normal.dotm"

_FILES_PLANTED = 200
_FILES_EXAMINED = 128
_SHA256_HEX_DIGITS = 64


def _plugin(image_root: Path, username: str = _USERNAME) -> OfficeTemplates:
    """Build the check over an image with one user profile."""
    return make_plugin(
        OfficeTemplates, image_root, user_profiles=make_user_profiles(username)
    )


def _scan(image_root: Path, files: dict[str, bytes | str]) -> list[Finding]:
    """Run the check for user alice over an image holding the given files."""
    plugin = _plugin(image_root)
    setup_filesystem(plugin, files)
    return plugin.run()


def _outside_folder(tmp_path: Path, *nested: str) -> Path:
    """Create a folder outside the image, holding a file below any nested folders."""
    outside = tmp_path / "host"
    folder = outside.joinpath(*nested)
    folder.mkdir(parents=True)
    (folder / "host.dotm").write_bytes(b"host content")
    return outside


def test_normal_dotm_is_reported_as_the_file_to_inspect(tmp_path: Path) -> None:
    """A user's Normal.dotm is reported and resolved as itself, with user access."""
    (finding,) = _scan(tmp_path, {_NORMAL_DOTM: "malicious macro"})

    assert finding.path == _NORMAL_DOTM
    assert finding.value == _NORMAL_DOTM
    assert finding.resolve_target == _NORMAL_DOTM
    assert finding.access_gained is AccessLevel.USER


def test_finding_describes_what_office_loads_and_runs_at_start(tmp_path: Path) -> None:
    """A Normal.dotm finding states what Office loads at start and what then runs."""
    (finding,) = _scan(tmp_path, {_NORMAL_DOTM: "macro"})

    assert finding.description == (
        "Normal.dotm (Word), NormalEmail.dotm (Outlook) and every file in the Word "
        "STARTUP and Excel XLSTART startup folders load when the application starts, "
        "so their auto macros and add-in code run every time it opens."
    )


def test_both_default_templates_are_reported(tmp_path: Path) -> None:
    """Normal.dotm and NormalEmail.dotm are each reported."""
    normal_email_dotm = rf"{_ALICE_HOME}\{_TEMPLATES}\NormalEmail.dotm"

    findings = _scan(tmp_path, {_NORMAL_DOTM: "macro", normal_email_dotm: "macro"})

    assert [finding.path for finding in findings] == [_NORMAL_DOTM, normal_email_dotm]


def test_other_files_in_the_templates_folder_are_left_out(tmp_path: Path) -> None:
    """Files in Templates other than the two default templates yield no finding."""
    findings = _scan(
        tmp_path,
        {
            rf"{_ALICE_HOME}\{_TEMPLATES}\MyLetterhead.dotx": "an ordinary template",
            rf"{_ALICE_HOME}\{_TEMPLATES}\LiveContent\report.dotx": "nested",
        },
    )

    assert findings == []


def test_word_startup_folder_is_enumerated(tmp_path: Path) -> None:
    """Every file in the user's Word STARTUP folder is reported with user access."""
    template = rf"{_ALICE_HOME}\{_WORD_STARTUP}\OfficeHelper.dotm"
    word_addin = rf"{_ALICE_HOME}\{_WORD_STARTUP}\legacy.wll"

    findings = _scan(tmp_path, {template: "AutoExec macro", word_addin: b"MZ"})

    assert [(finding.path, finding.access_gained) for finding in findings] == [
        (word_addin, AccessLevel.USER),
        (template, AccessLevel.USER),
    ]


def test_xlstart_file_of_any_name_is_reported(tmp_path: Path) -> None:
    """A file of any name in the user's XLSTART folder is reported."""
    excel_addin = rf"{_ALICE_HOME}\{_EXCEL_XLSTART}\update.xlam"

    findings = _scan(tmp_path, {excel_addin: "add-in payload"})

    assert [finding.path for finding in findings] == [excel_addin]


def test_startup_folders_of_both_install_layouts_report_system_access(
    tmp_path: Path,
) -> None:
    """STARTUP and XLSTART of Click-to-Run and MSI program folders are reported."""
    click_to_run_file = rf"{_OFFICE}\root\Office16\STARTUP\PDFMaker.dotm"
    msi_file = r"Program Files (x86)\Microsoft Office\Office15\XLSTART\vendor.xlam"

    findings = _scan(tmp_path, {click_to_run_file: "x", msi_file: "y"})

    assert [(finding.path, finding.access_gained) for finding in findings] == [
        (click_to_run_file, AccessLevel.SYSTEM),
        (msi_file, AccessLevel.SYSTEM),
    ]


def test_shell_metadata_in_the_startup_folders_is_left_out(tmp_path: Path) -> None:
    """A desktop.ini in STARTUP or XLSTART yields no finding."""
    findings = _scan(
        tmp_path,
        {
            rf"{_ALICE_HOME}\{_WORD_STARTUP}\desktop.ini": "[.ShellClassInfo]",
            rf"{_ALICE_HOME}\{_EXCEL_XLSTART}\desktop.ini": "[.ShellClassInfo]",
        },
    )

    assert findings == []


def test_overfilled_folder_is_capped_and_recorded(tmp_path: Path) -> None:
    """A folder past the cap yields its first files and records the cut as a failure."""
    findings = _scan(
        tmp_path,
        {
            rf"{_ALICE_HOME}\{_WORD_STARTUP}\filler{index:04d}.dotm": "x"
            for index in range(_FILES_PLANTED)
        },
    )

    assert [finding.path for finding in findings] == [
        rf"{_ALICE_HOME}\{_WORD_STARTUP}\filler{index:04d}.dotm"
        for index in range(_FILES_EXAMINED)
    ]
    assert ledger.failures() == (
        CheckFailure(
            check_id="office_templates",
            artifact=rf"{_ALICE_HOME}\{_WORD_STARTUP}",
            error=(
                f"folder holds {_FILES_PLANTED} files, only the first "
                f"{_FILES_EXAMINED} were examined; a folder this large is itself an "
                "anomaly"
            ),
        ),
    )


def test_user_folder_linking_out_of_the_image_lists_nothing(tmp_path: Path) -> None:
    """A STARTUP link out of the image lists nothing, the image root included."""
    image = tmp_path / "image"
    plugin = _plugin(image)
    setup_filesystem(plugin, {"pagefile.sys": b""})
    startup = image / PureWindowsPath(_ALICE_HOME, _WORD_STARTUP)
    startup.parent.mkdir(parents=True)
    link_directory(startup, _outside_folder(tmp_path))

    assert plugin.run() == []


def test_program_folder_linking_out_of_the_image_is_left_out(tmp_path: Path) -> None:
    """An Office program folder linking out of the image is left out of the walk."""
    image = tmp_path / "image"
    plugin = _plugin(image)
    office = image / PureWindowsPath(_OFFICE)
    office.mkdir(parents=True)
    link_directory(office / "Office16", _outside_folder(tmp_path, "STARTUP"))

    assert plugin.run() == []


def test_install_root_linking_out_of_the_image_yields_nothing(tmp_path: Path) -> None:
    """An install root linking out of the image yields no finding."""
    image = tmp_path / "image"
    plugin = _plugin(image)
    office = image / PureWindowsPath(_OFFICE)
    office.parent.mkdir(parents=True)
    link_directory(office, _outside_folder(tmp_path, "Office16", "STARTUP"))

    assert plugin.run() == []


def test_template_under_a_profile_name_with_a_space_resolves(tmp_path: Path) -> None:
    """A template under a profile name with a space resolves and is hashed."""
    plugin = _plugin(tmp_path, _SPACED_USERNAME)
    setup_filesystem(
        plugin, {rf"{_SPACED_HOME}\{_TEMPLATES}\Normal.dotm": "AutoOpen macro"}
    )

    (finding,) = plugin.run()
    resolved = WindowsResolver(plugin.filesystem).resolve(finding)

    assert resolved.exists is True
    assert len(resolved.sha256) == _SHA256_HEX_DIGITS


def test_startup_file_under_a_profile_name_with_a_space_resolves(
    tmp_path: Path,
) -> None:
    """A STARTUP file under a profile name with a space resolves and is hashed."""
    plugin = _plugin(tmp_path, _SPACED_USERNAME)
    setup_filesystem(
        plugin, {rf"{_SPACED_HOME}\{_WORD_STARTUP}\OfficeHelper.dotm": "AutoExec macro"}
    )

    (finding,) = plugin.run()
    resolved = WindowsResolver(plugin.filesystem).resolve(finding)

    assert resolved.exists is True
    assert len(resolved.sha256) == _SHA256_HEX_DIGITS
