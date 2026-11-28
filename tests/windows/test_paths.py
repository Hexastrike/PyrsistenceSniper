"""Tests for Windows path, command line and executable classification helpers."""

from __future__ import annotations

import time
from pathlib import Path

import pytest
from pyrsistencesniper.core.models import Command
from pyrsistencesniper.windows.paths import (
    ascii_lower,
    ascii_upper,
    expand_command_line,
    expand_env_vars,
    image_relative_path,
    is_builtin,
    is_in_os_directory,
    is_lolbin,
    is_representable_windows_path,
    library_path,
    lolbin_names,
    names_environment_variable,
    opens_only_a_folder,
    parse_command,
    path_drive,
    system32_library_file,
    win32_names,
)

_NTFS_NAME_LIMIT = 255
_WIN32_PATH_LIMIT = 32_767
_SURROGATE_PAIR_CHARACTER = "\N{GRINNING FACE}"
_LONE_SURROGATE = chr(0xD800)
_UNTRIMMED_CONTROL_CHARACTER = "\N{INFORMATION SEPARATOR FOUR}"
_READ_TIME_LIMIT_SECONDS = 10.0
_LONG_WORD = "a" * 1_000_000


@pytest.mark.parametrize(
    ("value", "username", "expected"),
    [
        pytest.param(
            r"%windir%\system32\cmd.exe", "", r"Windows\system32\cmd.exe", id="windir"
        ),
        pytest.param(
            r"%SystemRoot%\notepad.exe", "", r"Windows\notepad.exe", id="systemroot"
        ),
        pytest.param(
            r"%ProgramFiles%\app\app.exe",
            "",
            r"Program Files\app\app.exe",
            id="programfiles",
        ),
        pytest.param(
            r"%ProgramFiles(x86)%\app.exe",
            "",
            r"Program Files (x86)\app.exe",
            id="programfiles_x86",
        ),
        pytest.param(
            r"%CommonProgramFiles%\System\ado\msado15.dll",
            "",
            r"Program Files\Common Files\System\ado\msado15.dll",
            id="commonprogramfiles",
        ),
        pytest.param(
            r"%windir%\%windir%", "", r"Windows\Windows", id="every_occurrence"
        ),
        pytest.param(
            r"%UNKNOWN_VAR%\foo", "", r"%UNKNOWN_VAR%\foo", id="unknown_left_as_is"
        ),
        pytest.param(
            r"%UNKNOWN_VAR%windir%\evil.exe",
            "",
            r"%UNKNOWN_VARWindows\evil.exe",
            id="closing_mark_of_an_unknown_variable_opens_the_next",
        ),
        pytest.param(
            r"%%windir%%\evil.exe", "", r"%Windows%\evil.exe", id="doubled_marks"
        ),
        pytest.param(
            r"%windir\evil.exe", "", r"%windir\evil.exe", id="unterminated_variable"
        ),
        pytest.param(
            r"%USERPROFILE%\Desktop",
            "alice",
            r"Users\alice\Desktop",
            id="userprofile_of_the_user",
        ),
        pytest.param(
            r"%LOCALAPPDATA%\Microsoft",
            "alice",
            r"Users\alice\AppData\Local\Microsoft",
            id="localappdata_of_the_user",
        ),
        pytest.param(
            r"%APPDATA%\evil.exe",
            "bob",
            r"Users\bob\AppData\Roaming\evil.exe",
            id="appdata_of_the_user",
        ),
        pytest.param(
            r"%TEMP%\evil.exe",
            "bob",
            r"Users\bob\AppData\Local\Temp\evil.exe",
            id="temp_of_the_user",
        ),
        pytest.param(
            r"%USERPROFILE%\Desktop",
            "",
            r"%USERPROFILE%\Desktop",
            id="per_user_variable_without_a_user_stays",
        ),
        pytest.param(
            r"%APPDATA%windir%\x.exe",
            "",
            r"%APPDATA%windir%\x.exe",
            id="per_user_variable_without_a_user_keeps_its_closing_mark",
        ),
        pytest.param(
            r"%windir%\..\%APPDATA%\evil.exe",
            "",
            r"Windows\..\%APPDATA%\evil.exe",
            id="machine_variable_expands_beside_an_unexpanded_one",
        ),
        pytest.param(
            r"%ComSpec% /c x.bat",
            "",
            r"Windows\System32\cmd.exe /c x.bat",
            id="comspec",
        ),
        pytest.param(
            r"%ProgramW6432%\app.exe",
            "",
            r"Program Files\app.exe",
            id="native_program_files",
        ),
        pytest.param(
            r"%CommonProgramW6432%\x.dll",
            "",
            r"Program Files\Common Files\x.dll",
            id="native_common_program_files",
        ),
        pytest.param(
            r"%HOMEDRIVE%%HOMEPATH%\x.exe",
            "alice",
            r"C:Users\alice\x.exe",
            id="home_drive_and_path",
        ),
    ],
)
def test_variables_expand_as_the_default_environment_holds_them(
    value: str, username: str, expected: str
) -> None:
    """Variables expand from the static table, per-user ones only for a known user."""
    assert expand_env_vars(value, username) == expected


@pytest.mark.parametrize(
    ("line", "username", "expected"),
    [
        pytest.param(
            r"%ComSpec% /c evil.bat",
            "",
            r"C:\Windows\System32\cmd.exe /c evil.bat",
            id="comspec",
        ),
        pytest.param(
            r"%ProgramFiles%\App\app.exe /x",
            "",
            r"C:\Program Files\App\app.exe /x",
            id="program_files",
        ),
        pytest.param(
            r"%HOMEDRIVE%%HOMEPATH%\x.exe",
            "alice",
            r"C:\Users\alice\x.exe",
            id="home_drive_and_path",
        ),
        pytest.param(
            r"%SystemDrive%\x.exe %APPDATA%\y",
            "",
            r"C:\x.exe %APPDATA%\y",
            id="per_user_variable_without_a_user_stays",
        ),
    ],
)
def test_command_line_variables_expand_onto_the_system_drive(
    line: str, username: str, expected: str
) -> None:
    """A command line expands to the full paths Windows hands CreateProcess."""
    assert expand_command_line(line, username) == expected


def test_ascii_case_helpers_change_only_a_to_z() -> None:
    """Only the letters A to Z change case; other letters stay as written."""
    assert ascii_lower("\N{LATIN CAPITAL LETTER E WITH ACUTE}aZ") == (
        "\N{LATIN CAPITAL LETTER E WITH ACUTE}az"
    )
    assert ascii_upper("\N{LATIN SMALL LETTER E WITH ACUTE}aZ") == (
        "\N{LATIN SMALL LETTER E WITH ACUTE}AZ"
    )


@pytest.mark.parametrize(
    ("relative", "expected"),
    [
        pytest.param(
            r"Windows\System32\cmd.exe", ["Windows", "System32", "cmd.exe"], id="plain"
        ),
        pytest.param(
            r"Windows\.\System32\..\cmd.exe", ["Windows", "cmd.exe"], id="steps"
        ),
        pytest.param(r"Windows\..\..\x", None, id="above_the_root"),
        pytest.param(
            r"Windows.\cmd.exe. ", ["Windows", "cmd.exe"], id="trailing_periods"
        ),
        pytest.param(
            r"Windows..\x", ["Windows..", "x"], id="two_periods_after_a_folder"
        ),
        pytest.param("Windows \\", ["Windows "], id="space_before_a_closing_separator"),
        pytest.param(
            r"Windows::$INDEX_ALLOCATION\cmd.exe::$DATA",
            ["Windows", "cmd.exe"],
            id="own_streams",
        ),
        pytest.param(
            r"Windows\..::$INDEX_ALLOCATION\x",
            ["Windows", "..::$INDEX_ALLOCATION", "x"],
            id="index_of_a_parent_step_stays_a_name",
        ),
        pytest.param(
            r"Windows\.::$INDEX_ALLOCATION",
            ["Windows", ".::$INDEX_ALLOCATION"],
            id="index_of_a_current_folder_step_stays_a_name",
        ),
        pytest.param(r"Windows\...", ["Windows"], id="last_name_of_periods"),
        pytest.param(
            r"\\?\C:\Windows\System32.\cmd.exe ",
            ["Windows", "System32.", "cmd.exe "],
            id="verbatim_names_keep_their_periods_and_spaces",
        ),
        pytest.param(
            r"\??\C:\Windows\..\.\x",
            ["Windows", "..", ".", "x"],
            id="verbatim_steps_stay_names",
        ),
        pytest.param(
            r"\\?\C:\Windows::$INDEX_ALLOCATION\cmd.exe::$DATA",
            ["Windows", "cmd.exe"],
            id="verbatim_own_streams",
        ),
        pytest.param(
            "\\\\?\\C:\\Windows\\System32::$INDEX_ALLOCATION\\",
            ["Windows", "System32"],
            id="verbatim_closing_separator",
        ),
        pytest.param(
            r"\\?\C:\Windows\\x", ["Windows", "", "x"], id="verbatim_empty_name"
        ),
        pytest.param(
            r"\\?\C:\\Windows\x",
            ["Windows", "x"],
            id="verbatim_doubled_separator_after_the_drive_dropped_once",
        ),
        pytest.param(
            r"\\?\C:\\\Windows\x",
            ["", "Windows", "x"],
            id="verbatim_tripled_separator_after_the_drive_keeps_an_empty_name",
        ),
        pytest.param(
            r"\\?\C:Windows\System32\cmd.exe",
            ["C:Windows", "System32", "cmd.exe"],
            id="verbatim_drive_without_a_separator_stays_in_the_name",
        ),
        pytest.param(
            r"\??\C:Windows\System32\cmd.exe",
            ["C:Windows", "System32", "cmd.exe"],
            id="nt_object_drive_without_a_separator_stays_in_the_name",
        ),
        pytest.param(r"\\?\C:", [], id="verbatim_bare_drive"),
        pytest.param("\\\\?\\C:\\", [], id="verbatim_drive_root"),
        pytest.param(r"\\?\Windows\x", ["Windows", "x"], id="verbatim_without_a_drive"),
    ],
)
def test_path_splits_into_the_names_win32_opens(
    relative: str, expected: list[str] | None
) -> None:
    """A drive-less path splits into the names Win32 settles it to."""
    assert win32_names(relative) == expected


@pytest.mark.parametrize(
    ("relative", "expected"),
    [
        pytest.param("Windows\\System32\\", True, id="closing_separator"),
        pytest.param(r"Windows\System32::$INDEX_ALLOCATION", True, id="index"),
        pytest.param(
            r"Windows\System32:$I30:$Index_Allocation", True, id="named_index"
        ),
        pytest.param(r"Windows\System32\cmd.exe", False, id="plain_name"),
        pytest.param(r"Windows\cmd.exe::$DATA", False, id="unnamed_data_stream"),
        pytest.param(r"Windows\..::$INDEX_ALLOCATION", False, id="index_of_a_step"),
        pytest.param(r"Windows\cmd.exe\...", True, id="last_name_of_periods"),
        pytest.param("Windows\\cmd.exe\\. ", True, id="period_and_space"),
        pytest.param("Windows\\cmd.exe\\ .", True, id="space_and_period"),
        pytest.param(
            "Windows\\cmd.exe\\ \\.", True, id="space_before_a_current_folder_step"
        ),
        pytest.param("Windows\\cmd.exe\\ ..", True, id="space_and_two_periods"),
        pytest.param(r"Windows\cmd.exe\.", False, id="current_folder_step"),
        pytest.param(r"Windows\cmd.exe\\.", False, id="empty_name_and_current_step"),
        pytest.param(r"Windows\System32\..", False, id="parent_step"),
        pytest.param(".", False, id="current_folder_alone"),
        pytest.param(r"\\?\C:\Windows\cmd.exe...", False, id="verbatim_periods_kept"),
        pytest.param(r"\\?\C:\Windows::$INDEX_ALLOCATION", True, id="verbatim_index"),
    ],
)
def test_path_naming_only_a_folder_is_told_apart(relative: str, expected: bool) -> None:
    """A closing separator, a folder index or a last name trimmed off names a folder."""
    assert opens_only_a_folder(relative) is expected


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        pytest.param(r"%USERPROFILE%\evil.exe", True, id="unexpanded_variable"),
        pytest.param(r"Windows\%UNKNOWN%\evil.exe", True, id="variable_inside"),
        pytest.param(r"Users\alice\evil.exe", False, id="plain_path"),
        pytest.param("%1", False, id="argument_placeholder"),
        pytest.param("100%", False, id="lone_percent"),
    ],
)
def test_path_holding_an_unexpanded_variable_is_told_apart(
    path: str, expected: bool
) -> None:
    """A path still holding a %NAME% pair is told from one that holds none."""
    assert names_environment_variable(path) is expected


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        pytest.param(r"C:\Windows\System32", r"Windows\System32", id="drive_c"),
        pytest.param(r"D:\Tools\app.exe", r"Tools\app.exe", id="drive_d"),
        pytest.param("C:/Windows/System32", r"Windows\System32", id="forward_slash"),
        pytest.param(
            r"C:\Windows/System32\cmd.exe",
            r"Windows\System32\cmd.exe",
            id="mixed_slash",
        ),
        pytest.param(
            r"Windows\System32\cmd.exe", r"Windows\System32\cmd.exe", id="no_drive"
        ),
        pytest.param(r"\Windows\System32", r"Windows\System32", id="leading_backslash"),
        pytest.param(
            '"C:\\Windows\\System32"', r"Windows\System32", id="double_quotes"
        ),
        pytest.param('C:\\Windows\\x.exe"', r"Windows\x.exe", id="lone_double_quote"),
        pytest.param(
            "'C:\\Windows\\System32'", r"Windows\System32", id="single_quotes"
        ),
        pytest.param(
            r"Windows\System32\Tasks\Sync 'Photos'",
            r"Windows\System32\Tasks\Sync 'Photos'",
            id="apostrophe_that_ends_a_name_is_kept",
        ),
        pytest.param("'", "'", id="lone_apostrophe"),
        pytest.param(
            "C:\\Users\\Public\\a.exe\N{NO-BREAK SPACE}",
            "Users\\Public\\a.exe\N{NO-BREAK SPACE}",
            id="trailing_no_break_space_is_kept",
        ),
        pytest.param(
            "C:\\\N{IDEOGRAPHIC SPACE}Users\\Public\\a.exe",
            "\N{IDEOGRAPHIC SPACE}Users\\Public\\a.exe",
            id="leading_ideographic_space_of_a_name_is_kept",
        ),
        pytest.param(
            r"\\?\C:\Windows\System32",
            r"\\?\C:\Windows\System32",
            id="long_path_prefix_kept_whole",
        ),
        pytest.param(
            r"\??\C:\Windows\System32",
            r"\??\C:\Windows\System32",
            id="nt_object_prefix_kept_whole",
        ),
        pytest.param(
            r'"\\?\C:\Windows\System32"',
            r"\\?\C:\Windows\System32",
            id="quoted_long_path_prefix",
        ),
        pytest.param(
            " \\\\?\\C:\\x.exe  ",
            "\\\\?\\C:\\x.exe  ",
            id="trailing_spaces_kept_behind_a_long_path_prefix",
        ),
        pytest.param(
            '"\\\\?\\C:\\x.exe " ',
            "\\\\?\\C:\\x.exe ",
            id="quoted_spaces_kept_behind_a_long_path_prefix",
        ),
        pytest.param(
            r"\\.\C:\Windows\System32", r"Windows\System32", id="device_prefix"
        ),
        pytest.param(r"\\server\share\file.txt", "", id="unc_named"),
        pytest.param(r"\\192.168.1.1\c$\Windows", "", id="unc_ip"),
        pytest.param(r"\\?\UNC\server\share\file.txt", "", id="unc_long_path_prefix"),
        pytest.param(r"\??\unc\server\share\file.txt", "", id="unc_nt_object_prefix"),
        pytest.param("", "", id="empty"),
        pytest.param("   ", "", id="whitespace"),
        pytest.param("C:\\", "", id="bare_drive"),
        pytest.param("cmd.exe", "cmd.exe", id="bare_filename"),
        pytest.param(
            r"\SystemRoot\System32\drivers\srv.sys",
            r"Windows\System32\drivers\srv.sys",
            id="systemroot_prefix",
        ),
        pytest.param(
            r"\SYSTEMROOT\System32\cmd.exe",
            r"Windows\System32\cmd.exe",
            id="systemroot_prefix_any_case",
        ),
        pytest.param(
            r"C:\SystemRoot\System32\svchost.exe",
            r"SystemRoot\System32\svchost.exe",
            id="systemroot_folder_on_a_drive",
        ),
        pytest.param(
            r"\\?\C:\SystemRoot\evil.exe",
            r"\\?\C:\SystemRoot\evil.exe",
            id="systemroot_folder_behind_a_long_path_prefix",
        ),
        pytest.param(
            r"\\?\\SystemRoot\System32\svchost.exe",
            r"\\?\\SystemRoot\System32\svchost.exe",
            id="systemroot_link_behind_a_long_path_prefix",
        ),
        pytest.param(
            r"SystemRoot\System32\evil.exe",
            r"SystemRoot\System32\evil.exe",
            id="systemroot_folder_named_relative",
        ),
        pytest.param(
            r"System32\svchost.exe", r"Windows\System32\svchost.exe", id="bare_system32"
        ),
        pytest.param(
            r"SysWOW64\ntdll.dll", r"Windows\SysWOW64\ntdll.dll", id="bare_syswow64"
        ),
        pytest.param(
            r"\System32\svchost.exe",
            r"\System32\svchost.exe",
            id="system32_after_a_backslash",
        ),
        pytest.param(
            r"C:\System32\svchost.exe",
            r"\System32\svchost.exe",
            id="system32_folder_on_a_drive",
        ),
        pytest.param(
            r"D:\SysWOW64\x.dll", r"\SysWOW64\x.dll", id="syswow64_folder_on_a_drive"
        ),
        pytest.param(
            r"\\?\C:\System32\svchost.exe",
            r"\\?\C:\System32\svchost.exe",
            id="system32_folder_behind_a_long_path_prefix",
        ),
        pytest.param(
            r"C:\..\Windows\System32\evil.dll",
            r"Windows\System32\evil.dll",
            id="parent_step_at_the_drive_root",
        ),
        pytest.param(
            r"C:\Windows\..\..\Windows\x",
            r"Windows\x",
            id="parent_steps_past_the_drive_root",
        ),
        pytest.param(
            r"\..\Windows\.\x\\", "Windows\\x\\", id="parent_step_at_the_root"
        ),
        pytest.param(
            r"\\.\C:\..\Windows\x", r"Windows\x", id="parent_step_behind_a_device"
        ),
        pytest.param(
            r"\\?\C:\..\Windows\x",
            r"\\?\C:\..\Windows\x",
            id="parent_step_behind_a_long_path_prefix_kept",
        ),
        pytest.param(
            "//?/C:/../Windows/x",
            r"Windows\x",
            id="parent_step_behind_a_slashed_prefix",
        ),
        pytest.param(
            r"\\?\C:\Windows/x",
            r"\\?\C:\Windows/x",
            id="slash_behind_a_long_path_prefix",
        ),
        pytest.param(
            r"C:\Windows\..\System32\x.dll",
            r"\System32\x.dll",
            id="parent_step_to_a_system32_folder_at_the_root",
        ),
        pytest.param(
            r"C:\ Users\Public\a.exe",
            r"\ Users\Public\a.exe",
            id="leading_blank_keeps_its_backslash",
        ),
        pytest.param(
            r"C:\'Users\Public\a.exe'",
            r"\'Users\Public\a.exe'",
            id="apostrophe_pair_keeps_its_backslash",
        ),
        pytest.param(
            r'"\"Users\a.exe"',
            r"\"Users\a.exe",
            id="leading_double_quote_keeps_its_backslash",
        ),
        pytest.param(
            r"C:\'Users\a.exe", r"'Users\a.exe", id="lone_apostrophe_stays_bare"
        ),
        pytest.param(
            r"C:System32\x.dll",
            r".\System32\x.dll",
            id="system32_folder_relative_to_a_drive_stays_relative",
        ),
        pytest.param(
            r"C:System32\..\..\evil.exe",
            r".\System32\..\..\evil.exe",
            id="system32_climb_relative_to_a_drive_keeps_its_steps",
        ),
        pytest.param(
            r"C: x\..\..\evil.exe",
            r".\ x\..\..\evil.exe",
            id="leading_blank_relative_to_a_drive_keeps_its_steps",
        ),
        pytest.param(
            r'" x\..\..\evil.exe"',
            r".\ x\..\..\evil.exe",
            id="leading_blank_inside_quotes_keeps_its_steps",
        ),
        pytest.param(
            r"C:C:\Windows\evil.exe",
            r".\C:\Windows\evil.exe",
            id="drive_relative_to_a_drive_keeps_a_leading_folder",
        ),
        pytest.param(
            r"\C:\Windows\x", r"\C:\Windows\x", id="drive_after_the_root_keeps_its_root"
        ),
        pytest.param(
            'C:\\abc" "', 'abc" \\.', id="closing_quote_kept_by_a_current_folder_step"
        ),
        pytest.param(
            'C:\\abc\t"', "abc\t\\.", id="closing_tab_kept_by_a_current_folder_step"
        ),
        pytest.param(
            'System32\\x\n"',
            "Windows\\System32\\x\n\\.",
            id="closing_line_break_of_a_system32_path_kept",
        ),
        pytest.param(
            "'\\\\?\\C:\\a \"'",
            '\\\\?\\C:\\a "\\.',
            id="closing_quote_behind_a_long_path_prefix_kept",
        ),
        pytest.param(
            'C:\\x\\evil.exe\\.. "',
            "x\\evil.exe\\.. \\.",
            id="spaced_parent_step_kept_by_a_current_folder_step",
        ),
        pytest.param(
            '.. "', ".. \\.", id="lone_spaced_parent_step_kept_by_a_current_folder_step"
        ),
        pytest.param(
            r"\:Windows\System32\cmd.exe",
            r":Windows\System32\cmd.exe",
            id="colon_after_the_root_names_no_drive",
        ),
        pytest.param(
            "/:Windows\\System32\\cmd.exe",
            r":Windows\System32\cmd.exe",
            id="colon_after_a_slash_names_no_drive",
        ),
        pytest.param(r"..\x", r"..\x", id="parent_step_of_a_relative_path"),
        pytest.param(
            r"Windows\..\..\x", r"Windows\..\..\x", id="parent_steps_of_a_relative_path"
        ),
    ],
)
def test_path_reduces_to_its_form_below_the_image_root(
    path: str, expected: str
) -> None:
    """A path reduces to its form below the image root, which a second pass keeps."""
    reduced = image_relative_path(path)
    assert (reduced, image_relative_path(reduced)) == (expected, expected)


@pytest.mark.parametrize(
    "path",
    [
        pytest.param(r"C: x\..\..\evil.exe", id="leading_blank_relative_to_a_drive"),
        pytest.param(r'" x\..\..\evil.exe"', id="leading_blank_inside_quotes"),
        pytest.param(r"C:System32\..\..\evil.exe", id="system32_relative_to_a_drive"),
    ],
)
def test_relative_climb_stays_above_the_root_on_a_second_pass(path: str) -> None:
    """A relative path that climbs out opens nothing on either reduction pass."""
    reduced = image_relative_path(path)
    assert (win32_names(reduced), win32_names(image_relative_path(reduced))) == (
        None,
        None,
    )


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        pytest.param(
            r"C:C:\Windows\evil.exe",
            ["C:", "Windows", "evil.exe"],
            id="drive_relative_to_a_drive",
        ),
        pytest.param(
            r"\C:\Windows\x", ["C:", "Windows", "x"], id="drive_after_the_root"
        ),
        pytest.param('C:\\abc" "', ['abc"'], id="closing_quote"),
        pytest.param('C:\\abc\t"', ["abc\t"], id="closing_tab"),
        pytest.param(
            "'\\\\?\\C:\\a \"'", ['a "', "."], id="closing_quote_behind_a_prefix"
        ),
        pytest.param(
            'C:\\x\\evil.exe\\.. "', ["x", "evil.exe"], id="spaced_parent_step"
        ),
        pytest.param('.. "', [], id="lone_spaced_parent_step"),
        pytest.param(
            'System32\\x\\.. "',
            ["Windows", "System32", "x"],
            id="spaced_parent_step_of_a_system32_path",
        ),
        pytest.param("C:\\::", ["::"], id="colon_name_at_the_root"),
        pytest.param("C:/:::", [":::"], id="colon_name_after_a_slash"),
    ],
)
def test_reduced_path_opens_the_same_names_on_a_second_pass(
    path: str, expected: list[str]
) -> None:
    """A reduced path splits into the same names after a second reduction."""
    reduced = image_relative_path(path)
    assert (win32_names(reduced), win32_names(image_relative_path(reduced))) == (
        expected,
        expected,
    )


def test_system32_folder_relative_to_a_drive_keeps_its_names() -> None:
    """A System32 folder relative to a drive opens System32 below the image root."""
    assert win32_names(image_relative_path(r"C:System32\x.dll")) == [
        "System32",
        "x.dll",
    ]


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        pytest.param(r"D:\Tools\app.exe", "D:", id="drive_d"),
        pytest.param("c:", "c:", id="bare_drive_in_lower_case"),
        pytest.param(r'"E:\x.exe"', "E:", id="double_quotes"),
        pytest.param("'E:/x.exe'", "E:", id="apostrophes_and_slashes"),
        pytest.param(r"\\?\E:\x.exe", "E:", id="long_path_prefix"),
        pytest.param(r"\??\E:\x.exe", "E:", id="nt_object_prefix"),
        pytest.param(r"\\.\E:\x.exe", "E:", id="device_prefix"),
        pytest.param("//?/E:/x.exe", "E:", id="slashed_prefix"),
        pytest.param(r"\\?\UNC\server\share\x.exe", "", id="unc_behind_a_prefix"),
        pytest.param(r"\\server\share\x.exe", "", id="unc"),
        pytest.param(r"Windows\x.exe", "", id="no_drive"),
        pytest.param(r"\:x", "", id="colon_after_the_root"),
        pytest.param("", "", id="empty"),
    ],
)
def test_drive_is_read_past_quotes_and_device_prefixes(
    path: str, expected: str
) -> None:
    """The drive a path names is read past its quotes and any device prefix."""
    assert path_drive(path) == expected


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        pytest.param(r"Windows\System32\cmd.exe", True, id="ordinary_path"),
        pytest.param(
            "Windows\\" + "a" * _NTFS_NAME_LIMIT,
            True,
            id="component_at_the_ntfs_limit",
        ),
        pytest.param(
            "Windows\\" + "a" * (_NTFS_NAME_LIMIT + 1),
            False,
            id="component_over_the_limit",
        ),
        pytest.param(
            "Windows/" + "a" * (_NTFS_NAME_LIMIT + 1),
            False,
            id="forward_slash_component",
        ),
        pytest.param(
            "a\\" * (_WIN32_PATH_LIMIT // 2 + 1), False, id="path_over_the_win32_limit"
        ),
        pytest.param("evil\x00payload.exe", False, id="embedded_nul"),
        pytest.param(
            "Windows\\" + _SURROGATE_PAIR_CHARACTER * (_NTFS_NAME_LIMIT // 2) + "a",
            True,
            id="component_at_the_limit_in_utf16_units",
        ),
        pytest.param(
            "Windows\\" + _SURROGATE_PAIR_CHARACTER * (_NTFS_NAME_LIMIT // 2 + 1),
            False,
            id="component_over_the_limit_in_utf16_units",
        ),
        pytest.param(
            (_SURROGATE_PAIR_CHARACTER + "\\") * (_WIN32_PATH_LIMIT // 3 + 1),
            False,
            id="path_over_the_limit_in_utf16_units",
        ),
        pytest.param(
            "Windows\\" + _LONE_SURROGATE * _NTFS_NAME_LIMIT,
            True,
            id="lone_surrogates_at_the_limit_count_once_each",
        ),
        pytest.param(
            "Windows\\" + _LONE_SURROGATE * (_NTFS_NAME_LIMIT + 1),
            False,
            id="lone_surrogates_over_the_limit",
        ),
    ],
)
def test_only_a_path_a_windows_volume_could_hold_is_representable(
    path: str, expected: bool
) -> None:
    """A path is representable within the NTFS and Win32 limits, counted in UTF-16."""
    assert is_representable_windows_path(path) is expected


@pytest.mark.parametrize(
    ("cmdline", "target"),
    [
        pytest.param("", "", id="empty"),
        pytest.param("   ", "", id="whitespace"),
        pytest.param("notepad.exe", "notepad.exe", id="bare_program"),
        pytest.param(r"C:\app.exe --verbose", r"C:\app.exe", id="arguments_dropped"),
        pytest.param(
            r'"C:\Program Files\app.exe" --flag',
            r"C:\Program Files\app.exe",
            id="quoted_path_with_spaces",
        ),
        pytest.param(
            r'"C:\Program Files\app.exe"',
            r"C:\Program Files\app.exe",
            id="quoted_path_without_arguments",
        ),
        pytest.param(
            r"C:\Program Files\evil\evil.exe --run",
            r"C:\Program Files\evil\evil.exe",
            id="unquoted_path_runs_to_the_extension",
        ),
        pytest.param(
            r"C:\Program Files (x86)\Common Files\Adobe\ARM\1.0\AdobeARM.exe",
            r"C:\Program Files (x86)\Common Files\Adobe\ARM\1.0\AdobeARM.exe",
            id="unquoted_path_without_arguments",
        ),
        pytest.param(
            r"C:\Program Files\evil --run",
            r"C:\Program",
            id="unquoted_path_without_an_extension",
        ),
        pytest.param(
            r"C:\Program Files\Vendor\app.exe. --run",
            r"C:\Program Files\Vendor\app.exe.",
            id="unquoted_path_runs_to_an_extension_with_a_trailing_dot",
        ),
        pytest.param(
            r"C:\Program  Files\Vendor\app.exe --run",
            r"C:\Program  Files\Vendor\app.exe",
            id="unquoted_path_keeps_the_blanks_between_its_words",
        ),
        pytest.param(
            r'"C:\Program Files\app" x.exe',
            r"C:\Program Files\app",
            id="quoted_program_ends_at_its_closing_quote",
        ),
        pytest.param(
            r'"C:\Program Files\Vendor\app.exe" "x',
            r"C:\Program Files\Vendor\app.exe",
            id="stray_quote_after_a_quoted_program",
        ),
        pytest.param(
            r'"C:\Program Files\Vendor\app.exe',
            r"C:\Program Files\Vendor\app.exe",
            id="open_quote_runs_to_the_end",
        ),
        pytest.param(
            "regsvr32 /s x.dll", "regsvr32", id="bare_program_name_is_one_word"
        ),
        pytest.param("mshta.exe", "mshta.exe", id="bare_launcher_is_the_target"),
        pytest.param("cmd. /c evil.bat", "cmd.", id="launcher_name_with_a_period"),
        pytest.param("cmd.. /c evil.bat", "cmd..", id="launcher_name_with_periods"),
        pytest.param(
            r'"C:\Windows\System32\cmd ." /c evil.bat',
            r"C:\Windows\System32\cmd .",
            id="launcher_name_with_a_space_and_a_period",
        ),
        pytest.param(
            r'"C:\Windows\System32\cmd. " /c evil.bat',
            r"C:\Windows\System32\cmd. ",
            id="launcher_name_with_a_period_and_a_space",
        ),
    ],
)
def test_program_line_yields_its_program_without_a_launcher(
    cmdline: str, target: str
) -> None:
    """A plain program, or a launcher given nothing to run, yields only that program."""
    assert parse_command(cmdline) == Command(target=target)


@pytest.mark.parametrize(
    ("cmdline", "expected"),
    [
        pytest.param("C:\\x " + "a " * 500_000, Command(target="C:\\x"), id="program"),
        pytest.param(
            "powershell.exe " + '"" ' * 500_000 + "-c x",
            Command(target="x", launcher="powershell.exe"),
            id="quoted_launcher_arguments",
        ),
    ],
)
def test_line_of_half_a_million_words_is_read_within_the_time_limit(
    cmdline: str, expected: Command
) -> None:
    """A line of half a million words is read within the time limit."""
    started = time.perf_counter()
    command = parse_command(cmdline)
    assert time.perf_counter() - started < _READ_TIME_LIMIT_SECONDS
    assert command == expected


@pytest.mark.parametrize(
    ("cmdline", "expected"),
    [
        pytest.param(
            "C:\\" + _LONG_WORD, Command(target="C:\\" + _LONG_WORD), id="program"
        ),
        pytest.param(
            "cmd.exe /c " + _LONG_WORD,
            Command(target=_LONG_WORD, launcher="cmd.exe"),
            id="cmd_command",
        ),
        pytest.param(
            'cmd.exe /c "' + _LONG_WORD,
            Command(target=_LONG_WORD, launcher="cmd.exe"),
            id="unbalanced_quote",
        ),
        pytest.param(
            "cmd.exe /c >" + _LONG_WORD + " evil.bat",
            Command(target="evil.bat", launcher="cmd.exe"),
            id="cmd_redirection_file",
        ),
        pytest.param(
            "powershell.exe " + '"' * len(_LONG_WORD),
            Command(target="powershell.exe", launcher="powershell.exe"),
            id="quotes_only",
        ),
    ],
)
def test_line_of_one_long_word_is_read_within_the_time_limit(
    cmdline: str, expected: Command
) -> None:
    """A word of a million characters is read within the time limit, quoted or bare."""
    started = time.perf_counter()
    command = parse_command(cmdline)
    assert time.perf_counter() - started < _READ_TIME_LIMIT_SECONDS
    assert command == expected


@pytest.mark.parametrize(
    ("cmdline", "target"),
    [
        pytest.param("cmd.exe /c script.bat", "script.bat", id="cmd_c"),
        pytest.param("cmd.exe /k netstat.exe", "netstat.exe", id="cmd_k"),
        pytest.param("cmd.exe /r evil.bat", "evil.bat", id="cmd_r"),
        pytest.param("CMD /C script.bat", "script.bat", id="spelled_in_upper_case"),
        pytest.param(
            r'cmd.exe /q /c del /q "C:\Users\alice\OneDriveSetup.exe"',
            "del",
            id="leading_switches",
        ),
        pytest.param(
            r'cmd.exe /c ""C:\Windows\System32\sethc.exe""',
            r"C:\Windows\System32\sethc.exe",
            id="doubled_quotes",
        ),
        pytest.param(
            r'cmd.exe /c ""C:\Program Files\App\app.exe" --arg"',
            r"C:\Program Files\App\app.exe",
            id="outer_quotes_around_a_quoted_program_dropped",
        ),
        pytest.param(
            r'cmd.exe /s /c ""C:\Program Files\App\app.exe" --arg"',
            r"C:\Program Files\App\app.exe",
            id="outer_quotes_dropped_after_the_s_switch",
        ),
        pytest.param(
            r'cmd.exe /s /c "C:\Program Files\App\app.exe"',
            r"C:\Program",
            id="s_switch_drops_the_only_two_quotes",
        ),
        pytest.param(
            r'cmd.exe /c "C:\Program Files\App\app.exe & calc"',
            r"C:\Program",
            id="special_character_between_the_quotes_drops_them",
        ),
        pytest.param(
            r'cmd.exe /c "C:\evil.exe"x',
            r"C:\evil.exex",
            id="quotes_without_a_blank_between_dropped",
        ),
        pytest.param(
            r'cmd.exe /c "C:\Program Files\App\app.exe" --arg',
            r"C:\Program Files\App\app.exe",
            id="two_quotes_around_a_spaced_program_kept",
        ),
        pytest.param(
            r'cmd.exe /c "C:\Program Files\App\app.exe" x "y"',
            r"C:\Program",
            id="more_than_two_quotes_drop_the_outer_pair",
        ),
        pytest.param(
            r'%SystemRoot%\System32\cmd.exe /C "%1" %*',
            r"%SystemRoot%\System32\cmd.exe",
            id="runas_handler_placeholder_yields_the_launcher",
        ),
        pytest.param(
            r"cmd.exe /cC:\Users\Public\evil.exe",
            r"C:\Users\Public\evil.exe",
            id="command_joined_to_its_switch",
        ),
        pytest.param(
            r"cmd.exe /q/cC:\evil.exe", r"C:\evil.exe", id="switches_joined_together"
        ),
        pytest.param(
            r"cmd.exe x/cC:\evil.exe", r"C:\evil.exe", id="switch_inside_a_word"
        ),
        pytest.param(
            "C:/Windows/System32/cmd.exe /c script.bat",
            "md.exe",
            id="switch_inside_its_own_forward_slash_path",
        ),
        pytest.param(
            r"C:\Windows\System32\cmd /c C:\evil.exe",
            r"C:\evil.exe",
            id="path_spelled_without_its_extension",
        ),
        pytest.param('cmd.exe /c "evil.bat', "evil.bat", id="unbalanced_quote"),
        pytest.param("cmd.exe evil.bat", "cmd.exe", id="word_without_a_run_switch"),
        pytest.param("cmd.exe /c", "cmd.exe", id="run_switch_without_a_command"),
        pytest.param(
            "cmd.exe /c /q evil.bat", "/q", id="slash_word_after_the_run_switch_runs"
        ),
        pytest.param(
            r"C:\Windows\System32\cmd.exe. /c evil.bat",
            "evil.bat",
            id="program_named_with_a_trailing_dot",
        ),
        pytest.param(
            r'"C:\Windows\System32\cmd.exe " /c evil.bat',
            "evil.bat",
            id="quoted_program_named_with_a_trailing_space",
        ),
        pytest.param(
            r'"C:\Windows\System32\cmd " /c evil.bat',
            "evil.bat",
            id="bare_launcher_name_with_a_trailing_space",
        ),
        pytest.param(
            r'cmd.exe /c "C:\Program Files\App\app.exe"&exit',
            r"C:\Program Files\App\app.exe",
            id="quoted_program_ends_at_an_ampersand",
        ),
        pytest.param(
            r'cmd.exe /c "C:\Users\Public\evil.bat"&exit',
            r"C:\Users\Public\evil.bat",
            id="quoted_batch_file_ends_at_an_ampersand",
        ),
        pytest.param(
            r"cmd.exe /c C:\Users\Public\evil.bat&exit",
            r"C:\Users\Public\evil.bat",
            id="word_ends_at_an_ampersand",
        ),
        pytest.param(
            r"cmd.exe /c C:\Users\Public\evil.bat|more",
            r"C:\Users\Public\evil.bat",
            id="word_ends_at_a_pipe",
        ),
        pytest.param(
            r"cmd.exe /c C:\Users\Public\evil.bat<nul",
            r"C:\Users\Public\evil.bat",
            id="word_ends_at_an_input_redirection",
        ),
        pytest.param(
            r"cmd.exe /c C:\Users\Public\evil.bat>nul",
            r"C:\Users\Public\evil.bat",
            id="word_ends_at_an_output_redirection",
        ),
        pytest.param(
            r"cmd.exe /c C:\Users\Public\evil.bat,x",
            r"C:\Users\Public\evil.bat",
            id="word_ends_at_a_comma",
        ),
        pytest.param(
            r"cmd.exe /c C:\Users\Public\evil.bat;x",
            r"C:\Users\Public\evil.bat",
            id="word_ends_at_a_semicolon",
        ),
        pytest.param(
            r"cmd.exe /c C:\Users\Public\evil.bat=x",
            r"C:\Users\Public\evil.bat",
            id="word_ends_at_an_equals_sign",
        ),
        pytest.param(
            r"cmd.exe /c ,;= C:\Users\Public\evil.bat",
            r"C:\Users\Public\evil.bat",
            id="leading_delimiters_skipped",
        ),
        pytest.param(
            r"cmd.exe /c @C:\Users\Public\evil.bat",
            r"C:\Users\Public\evil.bat",
            id="leading_at_sign_dropped",
        ),
        pytest.param(
            r"cmd.exe /c @@C:\Users\Public\e@vil.bat",
            r"C:\Users\Public\e@vil.bat",
            id="only_leading_at_signs_dropped",
        ),
        pytest.param(
            r"cmd.exe /c (C:\Users\Public\evil.bat) & exit",
            r"C:\Users\Public\evil.bat",
            id="group_closes_the_word",
        ),
        pytest.param(
            r"cmd.exe /c ((C:\Users\Public\evil.bat))",
            r"C:\Users\Public\evil.bat",
            id="nested_groups_open_before_the_word",
        ),
        pytest.param(
            r"cmd.exe /c ( (C:\Users\Public\evil.bat) )",
            r"C:\Users\Public\evil.bat",
            id="blanks_between_group_openings_dropped",
        ),
        pytest.param(
            r"cmd.exe /c @((@C:\Users\Public\evil.bat))",
            r"C:\Users\Public\evil.bat",
            id="at_signs_between_group_openings_dropped",
        ),
        pytest.param(
            r"cmd.exe /c C:\Users\Public\e(v)il.bat",
            r"C:\Users\Public\e",
            id="opening_parenthesis_ends_the_word",
        ),
        pytest.param(
            r"cmd.exe /c C:\Users\Public\e)il.bat",
            r"C:\Users\Public\e)il.bat",
            id="closing_parenthesis_outside_a_group_kept",
        ),
        pytest.param(
            r"cmd.exe /c C:\Users\Public\e^&vil.bat",
            r"C:\Users\Public\e&vil.bat",
            id="caret_keeps_the_next_character",
        ),
        pytest.param(
            r'cmd.exe /c C:\Users\"Pub&l^ic"\evil.bat',
            r"C:\Users\Pub&l^ic\evil.bat",
            id="operators_and_carets_inside_quotes_kept",
        ),
        pytest.param(
            r'cmd.exe /c C:\Users\Public\a" "b.bat',
            r"C:\Users\Public\a b.bat",
            id="quotes_inside_the_command_join_it",
        ),
        pytest.param(
            r"cmd.exe /c >nul C:\Users\Public\evil.bat",
            r"C:\Users\Public\evil.bat",
            id="output_redirection_before_the_word_skipped",
        ),
        pytest.param(
            r"cmd.exe /c >>nul C:\Users\Public\evil.bat",
            r"C:\Users\Public\evil.bat",
            id="appending_redirection_before_the_word_skipped",
        ),
        pytest.param(
            r"cmd.exe /c 2>nul C:\Users\Public\evil.bat",
            r"C:\Users\Public\evil.bat",
            id="handle_redirection_before_the_word_skipped",
        ),
        pytest.param(
            r"cmd.exe /c <nul C:\Users\Public\evil.bat",
            r"C:\Users\Public\evil.bat",
            id="input_redirection_before_the_word_skipped",
        ),
        pytest.param(
            r"cmd.exe /c 2>&1 C:\Users\Public\evil.bat",
            r"C:\Users\Public\evil.bat",
            id="handle_duplication_before_the_word_skipped",
        ),
        pytest.param(
            r'cmd.exe /c > "n u l" C:\Users\Public\evil.bat',
            r"C:\Users\Public\evil.bat",
            id="quoted_redirection_file_after_a_blank_skipped",
        ),
        pytest.param(
            r"cmd.exe /c >n^ ul,C:\Users\Public\evil.bat",
            r"C:\Users\Public\evil.bat",
            id="redirection_file_keeps_an_escaped_blank",
        ),
        pytest.param(
            r"cmd.exe /c (>nul C:\Users\Public\evil.bat)",
            r"C:\Users\Public\evil.bat",
            id="redirection_inside_a_group_skipped",
        ),
        pytest.param(
            r"cmd.exe /c (2>nul C:\Users\Public\evil.bat)",
            r"C:\Users\Public\evil.bat",
            id="handle_redirection_after_a_group_opening_skipped",
        ),
        pytest.param(
            r"cmd.exe /c >nul @C:\Users\Public\evil.bat",
            r"@C:\Users\Public\evil.bat",
            id="at_sign_after_a_redirection_kept",
        ),
        pytest.param(
            r"cmd.exe /c >nul (@C:\Users\Public\evil.bat)",
            r"C:\Users\Public\evil.bat",
            id="at_sign_after_a_group_opening_dropped",
        ),
        pytest.param(
            r"cmd.exe /c @2>nul C:\Users\Public\evil.bat",
            "2",
            id="handle_digit_glued_to_an_at_sign_is_the_word",
        ),
        pytest.param(
            r"cmd.exe /c 12>nul C:\Users\Public\evil.bat",
            "12",
            id="two_digits_before_a_redirection_are_the_word",
        ),
        pytest.param("cmd.exe /c >nul", "cmd.exe", id="redirection_without_a_command"),
        pytest.param(
            "cmd.exe /c >nul^", "cmd.exe", id="redirection_file_ending_in_a_caret"
        ),
        pytest.param(
            r"cmd.exe /c C:\Users\Public\evil.bat2>nul",
            r"C:\Users\Public\evil.bat2",
            id="digit_glued_to_the_word_kept",
        ),
    ],
)
def test_cmd_line_yields_the_command_after_its_first_run_switch(
    cmdline: str, target: str
) -> None:
    """cmd runs what follows its first /c, /k or /r under its quote rules, or itself."""
    assert parse_command(cmdline) == Command(target=target, launcher="cmd.exe")


@pytest.mark.parametrize(
    ("cmdline", "target"),
    [
        pytest.param("powershell.exe -File script.ps1", "script.ps1", id="file"),
        pytest.param(
            "powershell.exe -Command Get-Process", "Get-Process", id="command"
        ),
        pytest.param("powershell.exe -co Get-Process", "Get-Process", id="co_prefix"),
        pytest.param(
            "powershell.exe -ExecutionPolicy Bypass script.ps1",
            "script.ps1",
            id="execution_policy_value_skipped",
        ),
        pytest.param(
            "powershell.exe -WindowStyle Hidden -File payload.ps1",
            "payload.ps1",
            id="window_style_value_skipped",
        ),
        pytest.param(
            r"powershell.exe -nop -exec bypass -File C:\evil.ps1",
            r"C:\evil.ps1",
            id="exec_abbreviation",
        ),
        pytest.param(
            r"powershell.exe -ex bypass -File C:\evil.ps1",
            r"C:\evil.ps1",
            id="ex_abbreviation",
        ),
        pytest.param(
            r"powershell.exe -win hidden -File C:\evil.ps1",
            r"C:\evil.ps1",
            id="win_abbreviation",
        ),
        pytest.param(
            r"powershell.exe -w hidden -File C:\Users\Public\evil.ps1",
            r"C:\Users\Public\evil.ps1",
            id="w_abbreviation",
        ),
        pytest.param(
            r"powershell.exe -v 2 -File C:\evil.ps1",
            r"C:\evil.ps1",
            id="version_value_skipped",
        ),
        pytest.param(
            r"powershell.exe -WorkingDirectory C:\temp -File C:\evil.ps1",
            r"C:\evil.ps1",
            id="working_directory_value_skipped",
        ),
        pytest.param(
            r"powershell.exe -wd C:\temp -File C:\evil.ps1",
            r"C:\evil.ps1",
            id="working_directory_alias_value_skipped",
        ),
        pytest.param("powershell -w hidden -enc AAAA", "AAAA", id="without_extension"),
        pytest.param("powershell.exe /enc AAAA", "AAAA", id="slash_switch"),
        pytest.param(
            r"powershell.exe /ExecutionPolicy Bypass /File C:\evil.ps1",
            r"C:\evil.ps1",
            id="slash_switches_with_a_value",
        ),
        pytest.param("powershell.exe \N{EN DASH}enc AAAA", "AAAA", id="en_dash"),
        pytest.param("powershell.exe \N{EM DASH}enc AAAA", "AAAA", id="em_dash"),
        pytest.param(
            "powershell.exe \N{HORIZONTAL BAR}enc AAAA", "AAAA", id="horizontal_bar"
        ),
        pytest.param(
            r'powershell.exe "-File" C:\evil.ps1', r"C:\evil.ps1", id="quoted_switch"
        ),
        pytest.param(
            'powershell.exe "" -c Get-Process', "Get-Process", id="empty_word_skipped"
        ),
        pytest.param(
            r'powershell.exe " " -File C:\evil.ps1',
            r"C:\evil.ps1",
            id="blank_word_skipped",
        ),
        pytest.param(
            r'powershell.exe " -File" C:\evil.ps1', r"C:\evil.ps1", id="padded_switch"
        ),
        pytest.param(
            "powershell.exe \N{NO-BREAK SPACE} -File C:\\evil.ps1",
            r"C:\evil.ps1",
            id="no_break_space_word_skipped",
        ),
        pytest.param(
            f"powershell.exe {_UNTRIMMED_CONTROL_CHARACTER} -File C:\\evil.ps1",
            _UNTRIMMED_CONTROL_CHARACTER,
            id="control_character_word_runs_as_the_command",
        ),
        pytest.param(
            "powershell.exe - script.ps1",
            "powershell.exe",
            id="bare_dash_reads_standard_input",
        ),
        pytest.param(
            "powershell.exe -Command -",
            "powershell.exe",
            id="command_read_from_standard_input",
        ),
        pytest.param(
            "powershell.exe -File -",
            "powershell.exe",
            id="script_read_from_standard_input",
        ),
        pytest.param(
            "powershell.exe -ec -",
            "powershell.exe",
            id="encoded_command_of_a_dash_runs_nothing",
        ),
        pytest.param(
            'powershell.exe -Command " -"',
            " -",
            id="padded_dash_runs_as_a_command",
        ),
        pytest.param(
            r'powershell.exe -File C:\Users\Public\a" "b.ps1',
            r"C:\Users\Public\a b.ps1",
            id="quotes_inside_a_word_join_it",
        ),
        pytest.param(
            r'"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"x'
            r" -File C:\evil.ps1",
            r"C:\evil.ps1",
            id="text_glued_to_the_quoted_program_skipped",
        ),
        pytest.param(
            "powershell.exe --c Get-Process",
            "--c",
            id="doubled_dash_starts_the_command",
        ),
        pytest.param(
            "powershell.exe /-c Get-Process", "/-c", id="slash_dash_starts_the_command"
        ),
        pytest.param(
            "powershell.exe %1 script.ps1",
            "powershell.exe",
            id="placeholder_command_yields_the_launcher",
        ),
        pytest.param(
            "powershell.exe -NoProfile -NonInteractive",
            "powershell.exe",
            id="switches_only",
        ),
        pytest.param(
            "powershell.exe -File %1",
            "powershell.exe",
            id="placeholder_value_yields_the_launcher",
        ),
        pytest.param(
            'powershell.exe -File ""',
            "powershell.exe",
            id="empty_value_yields_the_launcher",
        ),
        pytest.param(
            "powershell.exe -File", "powershell.exe", id="target_switch_at_the_end"
        ),
    ],
)
def test_powershell_line_yields_what_it_runs(cmdline: str, target: str) -> None:
    """A PowerShell line yields the command or script it names, or the launcher."""
    assert parse_command(cmdline) == Command(target=target, launcher="powershell.exe")


@pytest.mark.parametrize(
    ("cmdline", "target", "launcher"),
    [
        pytest.param(
            "pwsh.exe -ep bypass -enc AAAA",
            "AAAA",
            "pwsh.exe",
            id="pwsh_execution_policy_alias_skipped",
        ),
        pytest.param(
            "pwsh.exe --co Get-Process",
            "Get-Process",
            "pwsh.exe",
            id="pwsh_reads_a_doubled_dash_as_one",
        ),
        pytest.param(
            "pwsh.exe ---c Get-Process",
            "---c",
            "pwsh.exe",
            id="pwsh_drops_one_further_dash_only",
        ),
        pytest.param(
            r"C:\Program Files\PowerShell\7\pwsh.exe -File C:\evil.ps1",
            r"C:\evil.ps1",
            "pwsh.exe",
            id="pwsh_by_its_unquoted_path_with_spaces",
        ),
        pytest.param(
            "rundll32.exe shell32.dll,Control_RunDLL",
            "shell32.dll",
            "rundll32.exe",
            id="rundll32_export_dropped",
        ),
        pytest.param(
            r"C:\Windows\System32\rundll32.exe advpack.dll,LaunchINFSection",
            "advpack.dll",
            "rundll32.exe",
            id="rundll32_by_full_path",
        ),
        pytest.param(
            r"rundll32.exe C:\Users\Public\evil.dll,Start",
            r"C:\Users\Public\evil.dll",
            "rundll32.exe",
            id="rundll32_payload_path",
        ),
        pytest.param(
            r"%windir%\system32\rundll32.exe /d acproxy.dll,PerformAutochkOperations",
            "acproxy.dll",
            "rundll32.exe",
            id="rundll32_d_switch_skipped",
        ),
        pytest.param(
            "rundll32.exe -x /y advpack.dll,LaunchINFSection",
            "advpack.dll",
            "rundll32.exe",
            id="rundll32_every_leading_switch_skipped",
        ),
        pytest.param(
            'rundll32.exe ""',
            "rundll32.exe",
            "rundll32.exe",
            id="rundll32_empty_dll_yields_the_launcher",
        ),
        pytest.param(
            "rundll32.exe %1,Run",
            "rundll32.exe",
            "rundll32.exe",
            id="rundll32_placeholder_dll_yields_the_launcher",
        ),
        pytest.param(
            r'rundll32.exe "C:\Users\Public\a,b\evil.dll",Start',
            r"C:\Users\Public\a,b\evil.dll",
            "rundll32.exe",
            id="rundll32_quoted_dll_keeps_its_comma",
        ),
        pytest.param(
            r'rundll32.exe C:\Users\Public\a" "b\evil.dll,Start',
            'C:\\Users\\Public\\a"',
            "rundll32.exe",
            id="rundll32_bare_dll_ends_at_a_blank",
        ),
        pytest.param(
            "rundll32.exe - advpack.dll,LaunchINFSection",
            "advpack.dll",
            "rundll32.exe",
            id="rundll32_bare_dash_skipped",
        ),
        pytest.param(
            'rundll32.exe "/d" advpack.dll,LaunchINFSection',
            "/d",
            "rundll32.exe",
            id="rundll32_quoted_switch_is_the_dll",
        ),
        pytest.param(
            r'"C:\Windows\System32\rundll32.exe"x advpack.dll,LaunchINFSection',
            "advpack.dll",
            "rundll32.exe",
            id="rundll32_text_glued_to_the_quoted_program_skipped",
        ),
        pytest.param(
            r"wscript.exe C:\scripts\evil.vbs",
            r"C:\scripts\evil.vbs",
            "wscript.exe",
            id="wscript_script",
        ),
        pytest.param(
            r"wscript.exe 'C:\scripts\evil one.vbs'",
            r"'C:\scripts\evil",
            "wscript.exe",
            id="blank_inside_apostrophes_ends_the_word",
        ),
        pytest.param(
            r'wscript.exe "C:\scripts\evil one.vbs',
            r"C:\scripts\evil one.vbs",
            "wscript.exe",
            id="open_quote_holds_the_whole_script_path",
        ),
        pytest.param(
            r'wscript.exe C:\Users\Public\a" "b.vbs',
            r"C:\Users\Public\a b.vbs",
            "wscript.exe",
            id="quotes_inside_a_script_path_join_it",
        ),
        pytest.param(
            r"cscript.exe - C:\x.vbs",
            "-",
            "cscript.exe",
            id="cscript_bare_dash_is_the_script",
        ),
        pytest.param(
            r'"C:\Windows\System32\cscript.exe"x //nologo C:\x.vbs',
            r"C:\x.vbs",
            "cscript.exe",
            id="cscript_text_glued_to_the_quoted_program_skipped",
        ),
        pytest.param(
            "cscript.exe //nologo script.js",
            "script.js",
            "cscript.exe",
            id="cscript_host_option_skipped",
        ),
        pytest.param(
            r"cscript.exe /B /nologo C:\x.vbs",
            r"C:\x.vbs",
            "cscript.exe",
            id="cscript_single_slash_host_options_skipped",
        ),
        pytest.param(
            r"cscript.exe -nologo C:\x.vbs",
            r"C:\x.vbs",
            "cscript.exe",
            id="cscript_dash_host_option_skipped",
        ),
        pytest.param(
            'cscript.exe "//nologo" script.js',
            "script.js",
            "cscript.exe",
            id="cscript_quoted_host_option_skipped",
        ),
        pytest.param(
            "cscript.exe //nologo",
            "cscript.exe",
            "cscript.exe",
            id="cscript_without_a_script",
        ),
        pytest.param(
            r'cscript.exe "" C:\x.vbs',
            "cscript.exe",
            "cscript.exe",
            id="cscript_empty_script_yields_the_launcher",
        ),
        pytest.param(
            r"cscript.exe / C:\x.vbs",
            "cscript.exe",
            "cscript.exe",
            id="cscript_bare_slash_stops_the_host",
        ),
        pytest.param(
            r"cscript.exe /zz C:\x.vbs",
            "cscript.exe",
            "cscript.exe",
            id="cscript_unknown_option_stops_the_host",
        ),
        pytest.param(
            r"cscript.exe //zz C:\x.vbs",
            "cscript.exe",
            "cscript.exe",
            id="cscript_unknown_double_slash_option_stops_the_host",
        ),
        pytest.param(
            r"cscript.exe /nol C:\x.vbs",
            "cscript.exe",
            "cscript.exe",
            id="cscript_shortened_option_stops_the_host",
        ),
        pytest.param(
            r"cscript.exe -- C:\x.vbs",
            r"C:\x.vbs",
            "cscript.exe",
            id="cscript_end_of_options_skipped",
        ),
        pytest.param(
            r"cscript.exe -- -- C:\x.vbs",
            "--",
            "cscript.exe",
            id="cscript_word_after_end_of_options_is_the_script",
        ),
        pytest.param(
            r"cscript.exe -- //nologo C:\x.vbs",
            "//nologo",
            "cscript.exe",
            id="cscript_option_after_end_of_options_is_the_script",
        ),
        pytest.param(
            "cscript.exe --",
            "cscript.exe",
            "cscript.exe",
            id="cscript_end_of_options_without_a_script",
        ),
        pytest.param(
            r"cscript.exe //T:abc C:\x.vbs",
            "cscript.exe",
            "cscript.exe",
            id="cscript_timeout_of_letters_stops_the_host",
        ),
        pytest.param(
            r"cscript.exe //T:5x C:\x.vbs",
            "cscript.exe",
            "cscript.exe",
            id="cscript_timeout_with_trailing_letters_stops_the_host",
        ),
        pytest.param(
            r"cscript.exe //T:-1 C:\x.vbs",
            "cscript.exe",
            "cscript.exe",
            id="cscript_negative_timeout_stops_the_host",
        ),
        pytest.param(
            r"cscript.exe //T:+5 C:\x.vbs",
            r"C:\x.vbs",
            "cscript.exe",
            id="cscript_timeout_with_a_plus_sign_skipped",
        ),
        pytest.param(
            r"wscript.exe //E:VBScript //H:CScript //Job:main //T:30 //I C:\x.wsf",
            r"C:\x.wsf",
            "wscript.exe",
            id="wscript_options_with_values_skipped",
        ),
        pytest.param(
            r"cscript.exe //D //logo //S //U //X //nologo C:\x.vbs",
            r"C:\x.vbs",
            "cscript.exe",
            id="cscript_debug_and_save_options_skipped",
        ),
        pytest.param(
            "mshta.exe vbscript:Execute(code)",
            "vbscript:Execute(code)",
            "mshta.exe",
            id="mshta_inline_script",
        ),
        pytest.param(
            r"mshta.exe //x C:\evil.hta",
            "//x",
            "mshta.exe",
            id="mshta_runs_its_first_word",
        ),
        pytest.param(
            r'"C:\Windows\System32\mshta.exe"x C:\evil.hta',
            "x",
            "mshta.exe",
            id="mshta_runs_the_text_glued_to_its_quoted_program",
        ),
        pytest.param(
            r'mshta.exe C:\Users\Public\h" "b.hta',
            'C:\\Users\\Public\\h"',
            "mshta.exe",
            id="mshta_word_ends_at_a_blank_between_quotes",
        ),
        pytest.param(
            r'"%SystemRoot%\System32\WScript.exe" "%1" %*',
            r"%SystemRoot%\System32\WScript.exe",
            "wscript.exe",
            id="script_host_handler_placeholder",
        ),
        pytest.param(
            r'"C:\Windows\System32\mshta.exe" "%1" %*',
            r"C:\Windows\System32\mshta.exe",
            "mshta.exe",
            id="mshta_handler_placeholder",
        ),
        pytest.param(
            r'C:\Windows\SysWOW64\mshta.exe "%1" {1E460BD7-F1C3-4B2E-88BF-4E770A288AF5}'
            r"%U{1E460BD7-F1C3-4B2E-88BF-4E770A288AF5} %*",
            r"C:\Windows\SysWOW64\mshta.exe",
            "mshta.exe",
            id="htafile_handler_placeholder",
        ),
        pytest.param(
            r'wscript.exe "%1" C:\scripts\evil.vbs',
            "wscript.exe",
            "wscript.exe",
            id="placeholder_script_yields_the_launcher",
        ),
    ],
)
def test_launcher_line_yields_its_payload_and_the_launcher(
    cmdline: str, target: str, launcher: str
) -> None:
    """A launcher line yields its payload, or the launcher when it names none."""
    assert parse_command(cmdline) == Command(target=target, launcher=launcher)


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        pytest.param(r"C:\Windows\System32\mshta.exe", True, id="mshta"),
        pytest.param(r"C:\Windows\System32\certutil.exe", True, id="certutil"),
        pytest.param(r"C:\Windows\System32\MSHTA.EXE", True, id="any_case"),
        pytest.param(r"C:\Windows\System32\mshta.exe.", True, id="trailing_dot"),
        pytest.param(r"C:\Windows\System32\notepad.exe", False, id="notepad"),
        pytest.param(
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            True,
            id="powershell_added_to_the_list",
        ),
        pytest.param(
            r"C:\Program Files\PowerShell\7\pwsh.exe",
            True,
            id="pwsh_added_to_the_list",
        ),
    ],
)
def test_binary_is_a_lolbin_by_its_file_name(path: str, expected: bool) -> None:
    """A binary counts as living off the land by its file name alone."""
    assert is_lolbin(path, lolbin_names()) is expected


def test_lolbin_status_is_unknown_before_a_list_is_downloaded(
    empty_cache: Path,
) -> None:
    """Without a downloaded list the launchers alone leave the question open."""
    assert lolbin_names() is None
    assert is_lolbin(r"C:\Windows\System32\cmd.exe", lolbin_names()) is None


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        pytest.param(r"C:\Windows\explorer.exe", True, id="explorer"),
        pytest.param(r"C:\Windows\System32\svchost.exe", True, id="svchost"),
        pytest.param("Explorer.EXE", True, id="bare_name_any_case"),
        pytest.param(r"C:\Windows\System32\svchost.exe.", True, id="trailing_dot"),
        pytest.param(r"C:\Tools\malware.exe", False, id="unlisted"),
    ],
)
def test_windows_process_is_builtin_by_its_file_name(path: str, expected: bool) -> None:
    """A Windows process name is recognised wherever the path says it lies."""
    assert is_builtin(path) is expected


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        pytest.param(r"C:\Windows\System32\svchost.exe", True, id="system32"),
        pytest.param(r"C:\Windows\SysWOW64\ntdll.dll", True, id="syswow64"),
        pytest.param(r"C:\Windows\System32\drivers\srv.sys", True, id="subdirectory"),
        pytest.param(
            r"C:\Windows\System32\wbem\wmiprvse.exe", True, id="deep_subdirectory"
        ),
        pytest.param(r"C:\WINDOWS\SYSTEM32\CMD.EXE", True, id="any_case"),
        pytest.param(
            r"\SystemRoot\System32\drivers\srv.sys", True, id="systemroot_prefix"
        ),
        pytest.param(r"System32\svchost.exe", True, id="bare_system32"),
        pytest.param(
            r"C:\SystemRoot\System32\svchost.exe",
            False,
            id="systemroot_folder_on_a_drive",
        ),
        pytest.param(
            r"\\?\\SystemRoot\System32\svchost.exe",
            False,
            id="systemroot_link_behind_a_long_path_prefix",
        ),
        pytest.param(
            r"C:\System32\svchost.exe", False, id="system32_folder_on_a_drive"
        ),
        pytest.param(
            r"\\?\C:\System32\svchost.exe",
            False,
            id="system32_folder_behind_a_long_path_prefix",
        ),
        pytest.param(r"\System32\svchost.exe", False, id="system32_folder_at_the_root"),
        pytest.param(r"D:\SysWOW64\x.dll", False, id="syswow64_folder_on_a_drive"),
        pytest.param(r"C:\Windows\System32x\evil.exe", False, id="lookalike_directory"),
        pytest.param(r"C:\Windows\Temp\evil.exe", False, id="windows_temp"),
        pytest.param(r"C:\Program Files\Vendor\app.exe", False, id="program_files"),
        pytest.param(r"C:\Users\alice\malware.exe", False, id="user_profile"),
        pytest.param(
            r"C:\Windows\System32.\tool.exe", True, id="system32_ending_in_a_period"
        ),
        pytest.param(r"C:\Windows\.\System32\tool.exe", True, id="current_folder_step"),
        pytest.param(
            r"..\Windows\System32\tool.exe",
            False,
            id="relative_path_climbing_above_the_root",
        ),
        pytest.param(
            r"\\?\C:\Windows\System32\cmd.exe",
            True,
            id="system32_behind_a_long_path_prefix",
        ),
        pytest.param(
            r"\\?\C:\Windows\..\Windows\System32\cmd.exe",
            False,
            id="parent_step_kept_behind_a_long_path_prefix",
        ),
    ],
)
def test_only_system32_and_syswow64_are_os_directories(
    path: str, expected: bool
) -> None:
    """Only Windows' System32 and SysWOW64, at any depth, count as OS directories."""
    assert is_in_os_directory(path) is expected


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        pytest.param("evil_ssp", "evil_ssp.dll", id="bare_name"),
        pytest.param("evil_ssp.drv", "evil_ssp.drv", id="own_extension"),
        pytest.param("evil_ssp.", "evil_ssp.", id="trailing_period"),
        pytest.param("a.b/evil", r"a.b\evil.dll", id="period_in_a_folder_only"),
        pytest.param(r"C:\x\evil.d\lib", r"C:\x\evil.d\lib.dll", id="dotted_folder"),
        pytest.param("", ".dll", id="empty"),
    ],
)
def test_library_name_gets_dll_when_its_last_name_has_no_period(
    name: str, expected: str
) -> None:
    """A library name turns to backslashes and gains .dll as LoadLibrary adds it."""
    assert library_path(name) == expected


@pytest.mark.parametrize(
    ("library", "expected"),
    [
        pytest.param("evil.dll", r"Windows\System32\evil.dll", id="bare_name"),
        pytest.param(
            r"sub\evil.dll", r"Windows\System32\sub\evil.dll", id="relative_folder"
        ),
        pytest.param(r"\ProgramData\evil.dll", r"C:\ProgramData\evil.dll", id="rooted"),
        pytest.param(r"D:\x\evil.dll", r"D:\x\evil.dll", id="drive_rooted"),
        pytest.param(r"\\srv\share\evil.dll", r"\\srv\share\evil.dll", id="unc"),
        pytest.param(
            "C:evil.dll", r"Windows\System32\C:evil.dll", id="drive_without_a_root"
        ),
    ],
)
def test_library_path_maps_to_the_file_a_system32_process_opens(
    library: str, expected: str
) -> None:
    """A share or drive path stays, a rooted one gains C:, others go below System32."""
    assert system32_library_file(library) == expected
