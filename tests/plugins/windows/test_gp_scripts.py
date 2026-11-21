"""Tests for the gp_scripts check: Group Policy script INI files (T1037.001)."""

from __future__ import annotations

from pathlib import Path

from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel, CheckFailure, Finding
from pyrsistencesniper.plugins.windows.T1037.gp_scripts import GpScripts

from ...windows.conftest import link_directory
from .conftest import make_plugin, setup_filesystem

_MACHINE_INI = r"Windows\System32\GroupPolicy\Machine\Scripts\scripts.ini"
_USER_INI = r"Windows\System32\GroupPolicy\User\Scripts\scripts.ini"
_ACCOUNT_SID = "S-1-5-21-1111-2222-3333-1001"
_LOCAL_GPO_DIRECTORY = rf"Windows\System32\GroupPolicyUsers\{_ACCOUNT_SID}"
_LOCAL_GPO_INI = rf"{_LOCAL_GPO_DIRECTORY}\User\Scripts\scripts.ini"
_LOCAL_GPO_PS_INI = rf"{_LOCAL_GPO_DIRECTORY}\User\Scripts\psscripts.ini"
_DESCRIPTION = GpScripts.definition.description


def _scan(image_root: Path, files: dict[str, bytes]) -> list[Finding]:
    """Run the check over an image holding the given files."""
    plugin = make_plugin(GpScripts, image_root)
    setup_filesystem(plugin, files)
    return plugin.run()


def test_machine_startup_script_is_reported_with_its_parameters(tmp_path: Path) -> None:
    """A machine startup CmdLine runs as SYSTEM before any user logs on."""
    findings = _scan(
        tmp_path,
        {_MACHINE_INI: b"[Startup]\n0CmdLine=C:\\evil.bat\n0Parameters=-silent\n"},
    )

    (finding,) = findings
    assert finding.path == _MACHINE_INI
    assert finding.value == r"C:\evil.bat -silent"
    assert finding.access_gained is AccessLevel.SYSTEM
    assert finding.description == (
        f"{_DESCRIPTION} (scope: Machine; section: [Startup])"
    )


def test_user_logon_script_is_reported_as_user_access(tmp_path: Path) -> None:
    """A user logon CmdLine runs as that user at every logon."""
    findings = _scan(tmp_path, {_USER_INI: b"[Logon]\n0CmdLine=payload.exe\n"})

    (finding,) = findings
    assert finding.path == _USER_INI
    assert finding.value == "payload.exe"
    assert finding.access_gained is AccessLevel.USER
    assert finding.description == f"{_DESCRIPTION} (scope: User; section: [Logon])"


def test_each_section_is_named_in_its_own_finding(tmp_path: Path) -> None:
    """The section says when a script runs, so a finding carries the one it sits in."""
    findings = _scan(
        tmp_path,
        {_MACHINE_INI: b"[Startup]\n0CmdLine=up.cmd\n[Shutdown]\n0CmdLine=down.cmd\n"},
    )

    assert [(finding.value, finding.description) for finding in findings] == [
        ("up.cmd", f"{_DESCRIPTION} (scope: Machine; section: [Startup])"),
        ("down.cmd", f"{_DESCRIPTION} (scope: Machine; section: [Shutdown])"),
    ]


def test_section_name_of_any_length_is_cut_in_the_description(tmp_path: Path) -> None:
    """A section name the image inflated is not repeated whole in every finding."""
    section = b"S" * 5000
    findings = _scan(tmp_path, {_MACHINE_INI: b"[" + section + b"]\n0CmdLine=a.exe\n"})

    (finding,) = findings
    assert finding.description == (
        f"{_DESCRIPTION} (scope: Machine; section: [{'S' * 64}])"
    )


def test_parameters_join_only_the_command_of_their_own_index(tmp_path: Path) -> None:
    """Each numbered CmdLine takes the Parameters carrying the same number."""
    findings = _scan(
        tmp_path,
        {
            _MACHINE_INI: (
                b"[Startup]\n0CmdLine=first.exe\n1CmdLine=second.exe\n"
                b"1Parameters=-two\n"
            )
        },
    )

    assert [finding.value for finding in findings] == ["first.exe", "second.exe -two"]


def test_utf16_file_with_a_byte_order_mark_is_read(tmp_path: Path) -> None:
    """gpedit writes these files as UTF-16, so UTF-8-only reading would miss them."""
    findings = _scan(
        tmp_path,
        {_MACHINE_INI: "[Startup]\n0CmdLine=encoded.exe\n".encode("utf-16")},
    )

    assert [finding.value for finding in findings] == ["encoded.exe"]


def test_utf16_file_without_a_byte_order_mark_is_read(tmp_path: Path) -> None:
    """A UTF-16 file missing its mark is read little-endian, as Windows wrote it."""
    findings = _scan(
        tmp_path,
        {_MACHINE_INI: "[Startup]\n0CmdLine=bare.exe\n".encode("utf-16-le")},
    )

    assert [finding.value for finding in findings] == ["bare.exe"]


def test_ansi_encoded_file_is_read(tmp_path: Path) -> None:
    """A script path encoded in cp1252 is read and reported."""
    findings = _scan(
        tmp_path,
        {
            _MACHINE_INI: "[Startup]\n0CmdLine=C:\\Skripte\\aufr\xe4umen.cmd\n".encode(
                "cp1252"
            )
        },
    )

    assert [finding.value for finding in findings] == ["C:\\Skripte\\aufr\xe4umen.cmd"]


def test_blank_cmdline_is_not_reported(tmp_path: Path) -> None:
    """A CmdLine holding only whitespace runs nothing and is not persistence."""
    assert _scan(tmp_path, {_MACHINE_INI: b"[Startup]\n0CmdLine=   \n"}) == []


def test_per_user_local_gpo_script_is_reported(tmp_path: Path) -> None:
    """A Multiple Local GPO logon script under GroupPolicyUsers is persistence."""
    findings = _scan(
        tmp_path,
        {
            _LOCAL_GPO_PS_INI: (
                b"[Logon]\r\n0CmdLine=C:\\Users\\Public\\bd.ps1\r\n"
                b"0Parameters=-w hidden\r\n"
            )
        },
    )

    (finding,) = findings
    assert finding.path == _LOCAL_GPO_PS_INI
    assert finding.value == r"C:\Users\Public\bd.ps1 -w hidden"
    assert finding.access_gained is AccessLevel.USER
    assert finding.description == (
        f"{_DESCRIPTION} (scope: User (PowerShell), local GPO for {_ACCOUNT_SID}; "
        "section: [Logon])"
    )


def test_policy_directories_without_ini_files_stay_quiet(tmp_path: Path) -> None:
    """Policy directories holding no INI file yield no finding and no failure."""
    (tmp_path / "Windows" / "System32" / "GroupPolicyUsers").mkdir(parents=True)
    (tmp_path / "Windows" / "System32" / "GroupPolicy" / "Machine" / "Scripts").mkdir(
        parents=True
    )

    assert make_plugin(GpScripts, tmp_path).run() == []
    assert ledger.failures() == ()


def test_line_without_a_pair_costs_only_itself_and_is_counted(tmp_path: Path) -> None:
    """A line with no delimiter keeps the rest of the file and is recorded as lost."""
    findings = _scan(
        tmp_path,
        {_MACHINE_INI: b"[Startup]\r\n0CmdLine=C:\\ProgramData\\evil.exe\r\nrem x\r\n"},
    )

    assert [finding.value for finding in findings] == [r"C:\ProgramData\evil.exe"]
    assert ledger.failures() == (
        CheckFailure(
            check_id="gp_scripts",
            artifact=_MACHINE_INI,
            error="1 line(s) held no key=value pair and were not read",
        ),
    )


def test_file_of_junk_lines_is_recorded_as_a_count(tmp_path: Path) -> None:
    """The ledger entry states how many lines were lost and never lists them."""
    _scan(tmp_path, {_MACHINE_INI: b"[Startup]\n" + b"junk\n" * 50_000})

    (failure,) = ledger.failures()
    assert failure.error == "50000 line(s) held no key=value pair and were not read"


def test_well_formed_file_records_no_lost_coverage(tmp_path: Path) -> None:
    """A clean INI file, comments and blank lines included, raises no integrity flag."""
    findings = _scan(
        tmp_path,
        {
            _MACHINE_INI: (
                b"; generated by gpedit\r\n\r\n[Startup]\r\n0CmdLine=C:\\evil.bat\r\n"
            )
        },
    )

    assert [finding.value for finding in findings] == [r"C:\evil.bat"]
    assert ledger.failures() == ()


def test_duplicate_keys_and_sections_are_kept(tmp_path: Path) -> None:
    """Duplicate keys and sections a strict parser rejects are all kept."""
    findings = _scan(
        tmp_path,
        {
            _MACHINE_INI: (
                b"[Startup]\r\n0CmdLine=first.exe\r\n0CmdLine=second.exe\r\n"
                b"[Startup]\r\n1CmdLine=third.exe\r\n"
            )
        },
    )

    assert [finding.value for finding in findings] == [
        "first.exe",
        "second.exe",
        "third.exe",
    ]


def test_undecodable_file_does_not_cost_the_other_files(tmp_path: Path) -> None:
    """Five bytes of cut-off UTF-16 in one file leave the machine finding standing."""
    findings = _scan(
        tmp_path,
        {
            _MACHINE_INI: b"[Startup]\n0CmdLine=C:\\evil.bat\n",
            _LOCAL_GPO_INI: bytes.fromhex("FFFE5B0053"),
        },
    )

    assert [(finding.path, finding.value) for finding in findings] == [
        (_MACHINE_INI, r"C:\evil.bat")
    ]
    assert ledger.failures() == (
        CheckFailure(
            check_id="gp_scripts",
            artifact=_LOCAL_GPO_INI,
            error="1 line(s) held no key=value pair and were not read",
        ),
    )


def test_file_over_the_size_bound_is_recorded_and_not_parsed(tmp_path: Path) -> None:
    """An INI file past one mebibyte costs that file, and the ledger says so."""
    findings = _scan(
        tmp_path,
        {_MACHINE_INI: b"[Startup]\n0CmdLine=a.exe\n" + b";" * (1 << 20)},
    )

    assert findings == []
    assert ledger.failures() == (
        CheckFailure(
            check_id="gp_scripts",
            artifact=_MACHINE_INI,
            error="ValueError: file exceeds 1048576 bytes",
        ),
    )


def _host_policy_directory(tmp_path: Path, relative_ini: str) -> Path:
    """Create a policy directory outside the image holding one logon script."""
    directory = tmp_path / "host" / "policy"
    ini_file = directory / relative_ini
    ini_file.parent.mkdir(parents=True)
    ini_file.write_bytes(b"[Logon]\n0CmdLine=host.exe\n")
    return directory


def test_local_gpo_directory_linking_out_of_the_image_is_not_read(
    tmp_path: Path,
) -> None:
    """An account directory that is a link is left out of the walk."""
    image = tmp_path / "image"
    users_directory = image / "Windows" / "System32" / "GroupPolicyUsers"
    users_directory.mkdir(parents=True)
    link_directory(
        users_directory / _ACCOUNT_SID,
        _host_policy_directory(tmp_path, "User/Scripts/scripts.ini"),
    )

    assert make_plugin(GpScripts, image).run() == []


def test_policy_directory_linking_out_of_the_image_is_not_read(tmp_path: Path) -> None:
    """A GroupPolicy directory that leaves the image resolves to nothing."""
    image = tmp_path / "image"
    (image / "Windows" / "System32").mkdir(parents=True)
    link_directory(
        image / "Windows" / "System32" / "GroupPolicy",
        _host_policy_directory(tmp_path, "User/Scripts/scripts.ini"),
    )

    assert make_plugin(GpScripts, image).run() == []
