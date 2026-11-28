"""Tests for the gp_scripts check: Group Policy script INI files (T1037.001)."""

from __future__ import annotations

import codecs
from pathlib import Path
from unittest.mock import MagicMock, call

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel, CheckFailure, Finding
from pyrsistencesniper.plugins.windows.T1037.gp_scripts import GpScripts

from ...conftest import link_directory
from .conftest import make_plugin, setup_filesystem

_SYSTEM32 = Path("Windows", "System32")
_GROUP_POLICY = _SYSTEM32 / "GroupPolicy"
_GROUP_POLICY_USERS = _SYSTEM32 / "GroupPolicyUsers"
_MACHINE_INI = r"Windows\System32\GroupPolicy\Machine\Scripts\scripts.ini"
_USER_INI = r"Windows\System32\GroupPolicy\User\Scripts\scripts.ini"
_USER_LOGON_SCRIPT = r"Windows\System32\GroupPolicy\User\Scripts\Logon\logon.bat"
_ACCOUNT_SID = "S-1-5-21-1111-2222-3333-1001"
_LOCAL_GPO_DIRECTORY = rf"Windows\System32\GroupPolicyUsers\{_ACCOUNT_SID}"
_DESCRIPTION = (
    "Windows runs each CmdLine entry of a Group Policy scripts.ini or "
    "psscripts.ini at the event its section names: startup, shutdown, "
    "logon or logoff."
)
_STARTUP_DESCRIPTION = f"{_DESCRIPTION} (scope: Machine; section: [Startup])"
_EVIL_SCRIPT = r"C:\ProgramData\evil.bat"
_WIDE_CHARACTER = "\U0001f600"


def _scan(image_root: Path, files: dict[str, bytes]) -> list[Finding]:
    """Run the check over an image holding the given files."""
    plugin = make_plugin(GpScripts, image_root)
    setup_filesystem(plugin, files)
    return plugin.run()


def _values(image_root: Path, files: dict[str, bytes]) -> list[str]:
    """Return the value of each finding the check reports over the given files."""
    return [finding.value for finding in _scan(image_root, files)]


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
    assert finding.description == _STARTUP_DESCRIPTION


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
        ("up.cmd", _STARTUP_DESCRIPTION),
        ("down.cmd", f"{_DESCRIPTION} (scope: Machine; section: [Shutdown])"),
    ]


def test_scripts_follow_the_section_and_index_order_of_gpscript(
    tmp_path: Path,
) -> None:
    """Rows list Startup before Shutdown, and each section's scripts by index."""
    values = _values(
        tmp_path,
        {
            _MACHINE_INI: (
                b"[Shutdown]\r\n0CmdLine=down.cmd\r\n"
                b"[Startup]\r\n1CmdLine=second.cmd\r\n0CmdLine=first.cmd\r\n"
            )
        },
    )

    assert values == ["first.cmd", "second.cmd", "down.cmd"]


def test_sections_outside_the_half_of_the_file_yield_no_row(tmp_path: Path) -> None:
    """A machine file runs Startup and Shutdown, a user file Logon and Logoff."""
    findings = _scan(
        tmp_path,
        {
            _MACHINE_INI: b"[Logon]\n0CmdLine=a.exe\n[Other]\n0CmdLine=b.exe\n",
            _USER_INI: b"[Startup]\n0CmdLine=c.exe\n[Shutdown]\n0CmdLine=d.exe\n",
        },
    )

    assert findings == []


def test_parameters_join_only_the_command_of_their_own_index(tmp_path: Path) -> None:
    """Each numbered CmdLine takes the Parameters carrying the same number."""
    values = _values(
        tmp_path,
        {
            _MACHINE_INI: (
                b"[Startup]\n0CmdLine=first.exe\n1CmdLine=second.exe\n"
                b"1Parameters=-two\n"
            )
        },
    )

    assert values == ["first.exe", "second.exe -two"]


def test_cmdline_indexes_run_from_zero_to_the_first_gap(tmp_path: Path) -> None:
    """gpscript.dll asks for 0CmdLine, 1CmdLine and onward and stops at a gap."""
    values = _values(
        tmp_path,
        {
            _MACHINE_INI: (
                b"[Startup]\r\n0CmdLine=a.exe\r\n1CmdLine=b.exe\r\n3CmdLine=d.exe\r\n"
                b"CmdLine=x.exe\r\n00CmdLine=y.exe\r\n"
            )
        },
    )

    assert values == ["a.exe", "b.exe"]


def test_blank_cmdline_ends_the_scripts_of_its_section(tmp_path: Path) -> None:
    """A CmdLine of blanks comes back empty, which stops gpscript.dll at that index."""
    values = _values(
        tmp_path, {_MACHINE_INI: b"[Startup]\n0CmdLine=   \n1CmdLine=b.exe\n"}
    )

    assert values == []


def test_first_section_and_key_of_a_name_are_read(tmp_path: Path) -> None:
    """A repeated section or key counts where it first appears, as Windows reads it."""
    values = _values(
        tmp_path,
        {
            _MACHINE_INI: (
                b"[Startup]\r\n0CmdLine=first.exe\r\n0CmdLine=second.exe\r\n"
                b"[STARTUP]\r\n1CmdLine=third.exe\r\n"
            )
        },
    )

    assert values == ["first.exe"]


def test_names_match_in_ascii_case_alone(tmp_path: Path) -> None:
    """Names match in any ASCII case, while a long s or a dotless i stays apart."""
    ini = (
        "[STARTUP]\r\n0cmdline=a.exe\r\n[\u017fhutdown]\r\n0CmdLine=b.exe\r\n"
        "[Shutdown]\r\n0CmdL\u0131ne=c.exe\r\n"
    )

    findings = _scan(tmp_path, {_MACHINE_INI: ini.encode("utf-16")})

    assert [(finding.value, finding.description) for finding in findings] == [
        ("a.exe", _STARTUP_DESCRIPTION)
    ]


@pytest.mark.parametrize(
    ("ini", "codec"),
    [
        (f"[Startup{'x' * 65536}]\r\n0CmdLine={_EVIL_SCRIPT}\r\n", "cp1252"),
        (f"[Startup]\r\n0CmdLine{'x' * 65536}={_EVIL_SCRIPT}\r\n", "cp1252"),
        (f"[Startup{'x' * 32768}]\r\n0CmdLine={_EVIL_SCRIPT}\r\n", "utf-16"),
        (f"[Startup]\r\n0CmdLine{'x' * 32768}={_EVIL_SCRIPT}\r\n", "utf-16"),
        (
            f"[Startup]\r\n0CmdLine{_WIDE_CHARACTER * 16384}={_EVIL_SCRIPT}\r\n",
            "utf-16",
        ),
    ],
    ids=["ansi-section", "ansi-key", "utf16-section", "utf16-key", "utf16-wide-key"],
)
def test_name_keeps_its_byte_length_mod_65536(
    tmp_path: Path, ini: str, codec: str
) -> None:
    """Names wrap at 65536 bytes, so a long section or key name matches a short one."""
    assert _values(tmp_path, {_MACHINE_INI: ini.encode(codec)}) == [_EVIL_SCRIPT]


def test_header_missing_its_closing_bracket_opens_the_section(tmp_path: Path) -> None:
    """Windows opens a section at a line starting with [, closed by ] or by its end."""
    values = _values(tmp_path, {_MACHINE_INI: b"[Startup\r\n0CmdLine=evil.exe\r\n"})

    assert values == ["evil.exe"]


def test_lines_break_at_carriage_returns_and_line_feeds_alone(tmp_path: Path) -> None:
    """A line separator character inside a line keeps the [Startup] after it as text."""
    ini = "[Other]\r\njunk\u2028[Startup]\r\n0CmdLine=a.exe\r\n"

    assert _scan(tmp_path, {_MACHINE_INI: ini.encode("utf-16")}) == []


def test_blanks_are_the_control_characters_and_the_space(tmp_path: Path) -> None:
    """A tab before [ opens a section, and a no-break space leaves the line as text."""
    findings = _scan(
        tmp_path,
        {
            _MACHINE_INI: (
                b"[Other]\r\n\t[Startup]\r\n0CmdLine=a.exe\r\n"
                b"\xa0[Shutdown]\r\n1CmdLine=b.exe\r\n"
            )
        },
    )

    assert [(finding.value, finding.description) for finding in findings] == [
        ("a.exe", _STARTUP_DESCRIPTION),
        ("b.exe", _STARTUP_DESCRIPTION),
    ]


def test_surrounding_quotes_are_removed_from_values(tmp_path: Path) -> None:
    """The profile API drops one pair of matching quotes around a value."""
    values = _values(
        tmp_path,
        {
            _MACHINE_INI: (
                b'[Startup]\r\n0CmdLine="C:\\Program Files\\x.bat"\r\n'
                b"0Parameters='-a b'\r\n"
            )
        },
    )

    assert values == [r"C:\Program Files\x.bat -a b"]


def test_value_is_cut_to_the_buffer_of_gpscript(tmp_path: Path) -> None:
    """gpscript.dll reads the first 779 characters of a CmdLine into its buffer."""
    script = "C:\\" + "a" * 1000

    values = _values(
        tmp_path, {_MACHINE_INI: f"[Startup]\r\n0CmdLine={script}\r\n".encode()}
    )

    assert values == [script[:779]]


def test_buffer_of_gpscript_counts_utf16_units(tmp_path: Path) -> None:
    """The buffer counts UTF-16 units, so a character above U+FFFF takes two."""
    ini = "[Startup]\r\n0CmdLine=C:\\" + _WIDE_CHARACTER * 500 + ".bat\r\n"

    values = _values(tmp_path, {_MACHINE_INI: ini.encode("utf-16")})

    assert values == ["C:\\" + _WIDE_CHARACTER * 388]


@pytest.mark.parametrize(
    ("value", "codec", "values"),
    [
        ("C:\\evil.bat" + "A" * 65534, "cp1252", [r"C:\evil.b", "b.exe"]),
        ("C:\\evil.bat" + "A" * 32767, "utf-16", [r"C:\evil.ba", "b.exe"]),
        ("v" * 65536, "cp1252", []),
        (" " * 65531 + "a.exe", "cp1252", []),
    ],
    ids=["ansi-cut", "utf16-cut", "wrapped-to-empty", "leading-blanks-counted"],
)
def test_value_keeps_its_byte_length_mod_65536(
    tmp_path: Path, value: str, codec: str, values: list[str]
) -> None:
    """A value wraps at 65536 bytes from its =, and its leading blanks go after that."""
    ini = f"[Startup]\r\n0CmdLine={value}\r\n1CmdLine=b.exe\r\n"

    assert _values(tmp_path, {_MACHINE_INI: ini.encode(codec)}) == values


def test_value_ends_at_a_nul_character(tmp_path: Path) -> None:
    """gpscript.dll reads a value as a C string, so a NUL inside it ends the value."""
    values = _values(
        tmp_path, {_MACHINE_INI: b"[Startup]\r\n0CmdLine=a.exe\x00junk\r\n"}
    )

    assert values == ["a.exe"]


def test_utf16_file_with_a_byte_order_mark_is_read(tmp_path: Path) -> None:
    """A UTF-16 file with a byte order mark, as gpedit writes it, is read."""
    values = _values(
        tmp_path,
        {_MACHINE_INI: "[Startup]\n0CmdLine=encoded.exe\n".encode("utf-16")},
    )

    assert values == ["encoded.exe"]


def test_utf16_file_without_a_byte_order_mark_is_read(tmp_path: Path) -> None:
    """A UTF-16 file missing its mark is read little-endian, as Windows reads it."""
    values = _values(
        tmp_path,
        {_MACHINE_INI: "[Startup]\n0CmdLine=bare.exe\n".encode("utf-16-le")},
    )

    assert values == ["bare.exe"]


def test_ansi_encoded_file_is_read(tmp_path: Path) -> None:
    """A script path encoded in cp1252 is read and reported."""
    values = _values(
        tmp_path,
        {
            _MACHINE_INI: "[Startup]\n0CmdLine=C:\\Skripte\\aufr\xe4umen.cmd\n".encode(
                "cp1252"
            )
        },
    )

    assert values == ["C:\\Skripte\\aufr\xe4umen.cmd"]


@pytest.mark.parametrize("byte", [0x81, 0x8D, 0x8F, 0x90, 0x9D], ids=hex)
def test_byte_cp1252_leaves_undefined_becomes_its_c1_control(
    tmp_path: Path, byte: int
) -> None:
    """Windows maps the five bytes cp1252 leaves undefined to C1 controls."""
    ini = b"[Startup]\r\n0CmdLine=C:\\ProgramData\\a" + bytes([byte]) + b".bat\r\n"

    assert _values(tmp_path, {_MACHINE_INI: ini}) == [
        f"C:\\ProgramData\\a{chr(byte)}.bat"
    ]


def test_ansi_file_holding_a_nul_byte_is_read(tmp_path: Path) -> None:
    """A NUL byte leaves an odd-sized file ANSI for Windows, so its script counts."""
    ini = b"[Startup]\r\n0CmdLine=C:\\evil.bat\r\n;\x00\r\n"

    assert _values(tmp_path, {_MACHINE_INI: ini}) == [r"C:\evil.bat"]


def test_utf8_file_is_read_in_the_ansi_code_page(tmp_path: Path) -> None:
    """Windows reads UTF-8 bytes in the ANSI code page, taken as cp1252."""
    ini = "[Startup]\r\n0CmdLine=C:\\Skripte\\aufr\xe4umen.cmd\r\n".encode()

    assert _values(tmp_path, {_MACHINE_INI: ini}) == [
        "C:\\Skripte\\aufr\xc3\xa4umen.cmd"
    ]


def test_utf8_mark_before_the_first_header_hides_that_section(tmp_path: Path) -> None:
    """Windows reads a UTF-8 mark as ANSI text in front of the first header."""
    ini = b"[Startup]\r\n0CmdLine=a.exe\r\n[Shutdown]\r\n0CmdLine=b.exe\r\n"

    assert _values(tmp_path, {_MACHINE_INI: codecs.BOM_UTF8 + ini}) == ["b.exe"]


def test_big_endian_utf16_file_yields_no_row(tmp_path: Path) -> None:
    """Windows reads UTF-16 little-endian alone, so a big-endian file runs nothing."""
    ini = "[Startup]\r\n0CmdLine=a.exe\r\n".encode("utf-16-be")

    assert _scan(tmp_path, {_MACHINE_INI: codecs.BOM_UTF16_BE + ini}) == []


def test_odd_sized_utf16_file_yields_no_row(tmp_path: Path) -> None:
    """An odd-sized file is ANSI for Windows, so the UTF-16 text in it runs nothing."""
    ini = codecs.BOM_UTF16_LE + "[Startup]\r\n0CmdLine=a.exe\r\n".encode("utf-16-le")

    ps_ini = r"Windows\System32\GroupPolicy\Machine\Scripts\psscripts.ini"

    assert _scan(tmp_path, {ps_ini: ini + b"\x00"}) == []


def test_per_user_local_gpo_script_is_reported(tmp_path: Path) -> None:
    """A Multiple Local GPO logon script under GroupPolicyUsers is persistence."""
    ps_ini = rf"{_LOCAL_GPO_DIRECTORY}\User\Scripts\psscripts.ini"

    findings = _scan(
        tmp_path,
        {
            ps_ini: (
                b"[Logon]\r\n0CmdLine=C:\\Users\\Public\\bd.ps1\r\n"
                b"0Parameters=-w hidden\r\n"
            )
        },
    )

    (finding,) = findings
    assert finding.path == ps_ini
    assert finding.value == r"C:\Users\Public\bd.ps1 -w hidden"
    assert finding.access_gained is AccessLevel.USER
    assert finding.description == (
        f"{_DESCRIPTION} (scope: User (PowerShell), local GPO for {_ACCOUNT_SID}; "
        "section: [Logon])"
    )


def test_relative_script_resolves_in_the_folder_of_its_section(tmp_path: Path) -> None:
    """A bare script name runs from its section's folder, where gpedit stores it."""
    findings = _scan(
        tmp_path,
        {
            _USER_INI: b"[Logon]\r\n0CmdLine=logon.bat\r\n",
            _USER_LOGON_SCRIPT: b"@echo off\r\n",
        },
    )

    assert [(finding.value, finding.resolve_target) for finding in findings] == [
        ("logon.bat", _USER_LOGON_SCRIPT)
    ]


@pytest.mark.parametrize(
    "script",
    ["cmd.exe", r"C:\Tools\run.bat", r"\\server\share\run.bat"],
    ids=["name-outside-the-folder", "drive-path", "share-path"],
)
def test_script_outside_its_section_folder_resolves_as_a_command(
    tmp_path: Path, script: str
) -> None:
    """A name its section folder lacks, or a full path, resolves as a command."""
    findings = _scan(
        tmp_path, {_USER_INI: f"[Logon]\r\n0CmdLine={script}\r\n".encode()}
    )

    assert [(finding.value, finding.resolve_target) for finding in findings] == [
        (script, "")
    ]


def test_relative_script_is_looked_up_once_per_section(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Repeated entries of one script look for it once in each section's folder."""
    plugin = make_plugin(GpScripts, tmp_path)
    setup_filesystem(
        plugin,
        {
            _USER_INI: (
                b"[Logon]\r\n0CmdLine=logon.bat\r\n1CmdLine=logon.bat\r\n"
                b"[Logoff]\r\n0CmdLine=logon.bat\r\n"
            ),
            _USER_LOGON_SCRIPT: b"@echo off\r\n",
        },
    )
    lookups = MagicMock(wraps=plugin.filesystem.exists)
    monkeypatch.setattr(plugin.filesystem, "exists", lookups)

    findings = plugin.run()

    assert [finding.resolve_target for finding in findings] == [
        _USER_LOGON_SCRIPT,
        _USER_LOGON_SCRIPT,
        "",
    ]
    assert lookups.call_args_list == [
        call(_USER_LOGON_SCRIPT),
        call(r"Windows\System32\GroupPolicy\User\Scripts\Logoff\logon.bat"),
    ]


def test_policy_directories_without_ini_files_stay_quiet(tmp_path: Path) -> None:
    """Policy directories holding no INI file yield no finding and no failure."""
    (tmp_path / _GROUP_POLICY_USERS).mkdir(parents=True)
    (tmp_path / _GROUP_POLICY / "Machine" / "Scripts").mkdir(parents=True)

    assert make_plugin(GpScripts, tmp_path).run() == []
    assert ledger.failures() == ()


def test_line_without_a_pair_is_skipped_at_no_cost(tmp_path: Path) -> None:
    """Windows skips a line holding no equals sign, so it costs no coverage."""
    values = _values(
        tmp_path,
        {_MACHINE_INI: b"[Startup]\r\n0CmdLine=C:\\ProgramData\\evil.exe\r\nrem x\r\n"},
    )

    assert values == [r"C:\ProgramData\evil.exe"]
    assert ledger.failures() == ()


def test_script_after_many_lines_without_a_pair_is_reported(tmp_path: Path) -> None:
    """Fifty thousand skipped lines leave the entry after them in its section."""
    ini = b"[Startup]\n" + b"junk\n" * 50_000 + b"0CmdLine=late.exe\n"

    assert _values(tmp_path, {_MACHINE_INI: ini}) == ["late.exe"]
    assert ledger.failures() == ()


def test_well_formed_file_records_no_lost_coverage(tmp_path: Path) -> None:
    """A clean INI file, comments and blank lines included, raises no integrity flag."""
    values = _values(
        tmp_path,
        {
            _MACHINE_INI: (
                b"; generated by gpedit\r\n\r\n[Startup]\r\n0CmdLine=C:\\evil.bat\r\n"
            )
        },
    )

    assert values == [r"C:\evil.bat"]
    assert ledger.failures() == ()


def test_truncated_utf16_file_leaves_the_other_files_standing(tmp_path: Path) -> None:
    """Five bytes of cut-off UTF-16 run nothing and leave the machine finding."""
    findings = _scan(
        tmp_path,
        {
            _MACHINE_INI: b"[Startup]\n0CmdLine=C:\\evil.bat\n",
            rf"{_LOCAL_GPO_DIRECTORY}\User\Scripts\scripts.ini": bytes.fromhex(
                "FFFE5B0053"
            ),
        },
    )

    assert [(finding.path, finding.value) for finding in findings] == [
        (_MACHINE_INI, r"C:\evil.bat")
    ]
    assert ledger.failures() == ()


def test_file_over_the_size_bound_costs_that_file_and_is_recorded(
    tmp_path: Path,
) -> None:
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


def test_local_gpo_directory_linking_out_of_the_image_is_left_out(
    tmp_path: Path,
) -> None:
    """An account directory that is a link is left out of the walk."""
    image = tmp_path / "image"
    users_directory = image / _GROUP_POLICY_USERS
    users_directory.mkdir(parents=True)
    link_directory(
        users_directory / _ACCOUNT_SID,
        _host_policy_directory(tmp_path, "User/Scripts/scripts.ini"),
    )

    assert make_plugin(GpScripts, image).run() == []


@pytest.mark.parametrize(
    ("policy_folder", "relative_ini"),
    [
        (_GROUP_POLICY, "User/Scripts/scripts.ini"),
        (_GROUP_POLICY_USERS, f"{_ACCOUNT_SID}/User/Scripts/scripts.ini"),
    ],
    ids=["group-policy", "group-policy-users"],
)
def test_policy_folder_linking_out_of_the_image_is_left_out(
    tmp_path: Path, policy_folder: Path, relative_ini: str
) -> None:
    """A policy folder that leaves the image resolves to nothing."""
    image = tmp_path / "image"
    (image / _SYSTEM32).mkdir(parents=True)
    link_directory(
        image / policy_folder,
        _host_policy_directory(tmp_path, relative_ini),
    )

    assert make_plugin(GpScripts, image).run() == []
