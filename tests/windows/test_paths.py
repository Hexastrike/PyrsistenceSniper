"""Tests for Windows path, command line and executable classification helpers."""

from __future__ import annotations

from pathlib import Path

import pytest
from pyrsistencesniper.windows.paths import (
    Command,
    expand_env_vars,
    image_relative_path,
    is_builtin,
    is_in_os_directory,
    is_lolbin,
    is_representable_windows_path,
    lolbin_names,
    names_environment_variable,
    parse_command,
)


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
            r"%windir%\%windir%", "", r"Windows\Windows", id="every_occurrence"
        ),
        pytest.param(
            r"%UNKNOWN_VAR%\foo", "", r"%UNKNOWN_VAR%\foo", id="unknown_left_as_is"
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
            r"%windir%\..\%APPDATA%\evil.exe",
            "",
            r"Windows\..\%APPDATA%\evil.exe",
            id="machine_variable_expands_beside_an_unexpanded_one",
        ),
    ],
)
def test_expand_env_vars(value: str, username: str, expected: str) -> None:
    """Variables expand from the static table, per-user ones only for a known user."""
    assert expand_env_vars(value, username) == expected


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
def test_names_environment_variable(path: str, expected: bool) -> None:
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
        # An apostrophe can be part of a Windows name, so only a pair is quoting.
        pytest.param(
            r"Windows\System32\Tasks\Sync 'Photos'",
            r"Windows\System32\Tasks\Sync 'Photos'",
            id="apostrophe_that_ends_a_name_is_kept",
        ),
        pytest.param("'", "'", id="lone_apostrophe"),
        pytest.param(
            r"\\?\C:\Windows\System32", r"Windows\System32", id="long_path_prefix"
        ),
        pytest.param(
            r"\??\C:\Windows\System32", r"Windows\System32", id="nt_object_prefix"
        ),
        pytest.param(
            r"\\.\C:\Windows\System32", r"Windows\System32", id="device_prefix"
        ),
        pytest.param(r"\\server\share\file.txt", "", id="unc_named"),
        pytest.param(r"\\192.168.1.1\c$\Windows", "", id="unc_ip"),
        pytest.param(r"\\?\UNC\server\share\file.txt", "", id="unc_long_path_prefix"),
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
            r"System32\svchost.exe", r"Windows\System32\svchost.exe", id="bare_system32"
        ),
        pytest.param(
            r"SysWOW64\ntdll.dll", r"Windows\SysWOW64\ntdll.dll", id="bare_syswow64"
        ),
        pytest.param(
            r"\System32\svchost.exe",
            r"Windows\System32\svchost.exe",
            id="system32_after_a_backslash",
        ),
    ],
)
def test_image_relative_path(path: str, expected: str) -> None:
    """A Windows path reduces to the drive-less form it has below the image root."""
    assert image_relative_path(path) == expected


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        pytest.param(r"Windows\System32\cmd.exe", True, id="ordinary_path"),
        pytest.param("Windows\\" + "a" * 255, True, id="component_at_the_ntfs_limit"),
        pytest.param("Windows\\" + "a" * 256, False, id="component_over_the_limit"),
        pytest.param("Windows/" + "a" * 256, False, id="forward_slash_component"),
        pytest.param("a\\" * 16384, False, id="path_over_the_win32_limit"),
        # Python 3.14 on Windows stopped raising for this in Path.resolve(), so
        # it is refused as text or one image would read differently per host.
        pytest.param("evil\x00payload.exe", False, id="embedded_nul"),
    ],
)
def test_is_representable_windows_path(path: str, expected: bool) -> None:
    """Only a path a Windows volume could hold is representable."""
    assert is_representable_windows_path(path) is expected


@pytest.mark.parametrize(
    ("cmdline", "target", "launcher"),
    [
        pytest.param("", "", "", id="empty"),
        pytest.param("   ", "", "", id="whitespace"),
        pytest.param("notepad.exe", "notepad.exe", "", id="bare_program"),
        pytest.param(
            r"C:\app.exe --verbose", r"C:\app.exe", "", id="arguments_dropped"
        ),
        pytest.param(
            r'"C:\Program Files\app.exe" --flag',
            r"C:\Program Files\app.exe",
            "",
            id="quoted_path_with_spaces",
        ),
        pytest.param(
            r'"C:\Program Files\app.exe"',
            r"C:\Program Files\app.exe",
            "",
            id="quoted_path_without_arguments",
        ),
        pytest.param(
            r"C:\Program Files\evil\evil.exe --run",
            r"C:\Program Files\evil\evil.exe",
            "",
            id="unquoted_path_runs_to_the_extension",
        ),
        pytest.param(
            r"C:\Program Files (x86)\Common Files\Adobe\ARM\1.0\AdobeARM.exe",
            r"C:\Program Files (x86)\Common Files\Adobe\ARM\1.0\AdobeARM.exe",
            "",
            id="unquoted_path_without_arguments",
        ),
        pytest.param(
            r"C:\Program Files\evil --run",
            r"C:\Program",
            "",
            id="unquoted_path_without_an_extension",
        ),
        pytest.param("mshta.exe", "mshta.exe", "", id="bare_launcher_is_the_target"),
        pytest.param("cmd.exe /c script.bat", "script.bat", "cmd.exe", id="cmd_c"),
        pytest.param("cmd.exe /k netstat.exe", "netstat.exe", "cmd.exe", id="cmd_k"),
        pytest.param(
            r'cmd.exe /q /c del /q "C:\Users\alice\OneDriveSetup.exe"',
            "del",
            "cmd.exe",
            id="cmd_leading_switches",
        ),
        pytest.param(
            r'cmd.exe /c ""C:\Windows\System32\sethc.exe""',
            r"C:\Windows\System32\sethc.exe",
            "cmd.exe",
            id="cmd_doubled_quotes",
        ),
        pytest.param(
            "C:/Windows/System32/cmd.exe /c script.bat",
            "script.bat",
            "cmd.exe",
            id="cmd_by_forward_slash_path",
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
            "powershell.exe -File script.ps1",
            "script.ps1",
            "powershell.exe",
            id="powershell_file",
        ),
        pytest.param(
            "powershell.exe -Command Get-Process",
            "Get-Process",
            "powershell.exe",
            id="powershell_command",
        ),
        pytest.param(
            "powershell.exe -ExecutionPolicy Bypass script.ps1",
            "script.ps1",
            "powershell.exe",
            id="powershell_execution_policy_value_skipped",
        ),
        pytest.param(
            "powershell.exe -WindowStyle Hidden -File payload.ps1",
            "payload.ps1",
            "powershell.exe",
            id="powershell_window_style_value_skipped",
        ),
        pytest.param(
            r"powershell.exe -nop -exec bypass -File C:\evil.ps1",
            r"C:\evil.ps1",
            "powershell.exe",
            id="powershell_exec_abbreviation",
        ),
        pytest.param(
            r"powershell.exe -ex bypass -File C:\evil.ps1",
            r"C:\evil.ps1",
            "powershell.exe",
            id="powershell_ex_abbreviation",
        ),
        pytest.param(
            r"powershell.exe -win hidden -File C:\evil.ps1",
            r"C:\evil.ps1",
            "powershell.exe",
            id="powershell_win_abbreviation",
        ),
        pytest.param(
            r"powershell.exe -w hidden -File C:\Users\Public\evil.ps1",
            r"C:\Users\Public\evil.ps1",
            "powershell.exe",
            id="powershell_w_abbreviation",
        ),
        pytest.param(
            r"powershell.exe -v 2 -File C:\evil.ps1",
            r"C:\evil.ps1",
            "powershell.exe",
            id="powershell_version_value_skipped",
        ),
        pytest.param(
            "pwsh.exe -ep bypass -enc AAAA",
            "AAAA",
            "pwsh.exe",
            id="pwsh_encoded_command",
        ),
        pytest.param(
            "powershell -w hidden -enc AAAA",
            "AAAA",
            "powershell.exe",
            id="launcher_spelled_without_its_extension",
        ),
        pytest.param(
            "CMD /C script.bat",
            "script.bat",
            "cmd.exe",
            id="launcher_spelled_in_upper_case",
        ),
        pytest.param(
            "powershell.exe -NoProfile -NonInteractive",
            "powershell.exe",
            "powershell.exe",
            id="powershell_switches_only",
        ),
        pytest.param(
            "powershell.exe -File %1",
            "powershell.exe",
            "powershell.exe",
            id="powershell_placeholder_is_no_target",
        ),
        pytest.param(
            r"wscript.exe C:\scripts\evil.vbs",
            r"C:\scripts\evil.vbs",
            "wscript.exe",
            id="wscript_script",
        ),
        pytest.param(
            "cscript.exe //nologo script.js",
            "script.js",
            "cscript.exe",
            id="cscript_double_slash_flag_skipped",
        ),
        pytest.param(
            "mshta.exe vbscript:Execute(code)",
            "vbscript:Execute(code)",
            "mshta.exe",
            id="mshta_inline_script",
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
            r'wscript.exe "%1" C:\scripts\evil.vbs',
            r"C:\scripts\evil.vbs",
            "wscript.exe",
            id="real_script_wins_over_a_placeholder",
        ),
        pytest.param(
            r"C:\Program Files\App\app.exe --flag",
            r"C:\Program Files\App\app.exe",
            "",
            id="ordinary_program_has_no_launcher",
        ),
    ],
)
def test_parse_command(cmdline: str, target: str, launcher: str) -> None:
    """A command line yields what it runs and the launcher it runs it through."""
    assert parse_command(cmdline) == Command(target=target, launcher=launcher)


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        pytest.param(r"C:\Windows\System32\mshta.exe", True, id="mshta"),
        pytest.param(r"C:\Windows\System32\certutil.exe", True, id="certutil"),
        pytest.param(r"C:\Windows\System32\MSHTA.EXE", True, id="any_case"),
        pytest.param(r"C:\Windows\System32\notepad.exe", False, id="notepad"),
        # LOLBAS omits the shells by design; a payload run through one counts.
        pytest.param(
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            True,
            id="powershell",
        ),
        pytest.param(r"C:\Program Files\PowerShell\7\pwsh.exe", True, id="pwsh"),
    ],
)
def test_is_lolbin(path: str, expected: bool) -> None:
    """A binary counts as living off the land by its file name alone."""
    assert is_lolbin(path, lolbin_names()) is expected


def test_lolbin_status_is_unknown_before_a_list_is_downloaded(
    empty_cache: Path,
) -> None:
    """Without a downloaded list the shells alone do not answer the question."""
    assert lolbin_names() is None
    assert is_lolbin(r"C:\Windows\System32\cmd.exe", lolbin_names()) is None


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        pytest.param(r"C:\Windows\explorer.exe", True, id="explorer"),
        pytest.param(r"C:\Windows\System32\svchost.exe", True, id="svchost"),
        pytest.param("Explorer.EXE", True, id="bare_name_any_case"),
        pytest.param(r"C:\Tools\malware.exe", False, id="unlisted"),
    ],
)
def test_is_builtin(path: str, expected: bool) -> None:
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
        pytest.param(r"C:\Windows\System32x\evil.exe", False, id="lookalike_directory"),
        pytest.param(r"C:\Windows\Temp\evil.exe", False, id="windows_temp"),
        pytest.param(r"C:\Program Files\Vendor\app.exe", False, id="program_files"),
        pytest.param(r"C:\Users\alice\malware.exe", False, id="user_profile"),
    ],
)
def test_is_in_os_directory(path: str, expected: bool) -> None:
    """Only System32 and SysWOW64, at any depth, count as OS directories."""
    assert is_in_os_directory(path) is expected
