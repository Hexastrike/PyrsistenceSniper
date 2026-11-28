"""Tests for the resolver that fills a finding from the file its value names."""

from __future__ import annotations

import dataclasses
import hashlib
from pathlib import Path

import pytest
from pyrsistencesniper.core.models import Finding
from pyrsistencesniper.windows.filesystem import WindowsImage
from pyrsistencesniper.windows.resolver import WindowsResolver
from pyrsistencesniper.windows.signer import Signature, SignerExtractor

from .test_signer import (
    VENDOR_CATALOG,
    authentihashes,
    build_catalog,
    unsigned_pe,
    write_image_file,
)

_PAYLOAD = b"MZ payload"
_PAYLOAD_SHA256 = hashlib.sha256(_PAYLOAD).hexdigest()
_TEMP_PAYLOAD = r"C:\Temp\evil.exe"
_SYSTEM32_TOOL = r"C:\Windows\System32\tool.exe"
_PUBLIC_PAYLOAD = r"C:\Users\Public\evil.dll"
_BARE_NAME = "ifmon.dll"
_RUN_KEY = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Evil"

_LOLBIN_NOTE = "Runs through a living off the land binary abused to proxy execution"
_MISSING_NOTE = "Referenced binary was not found at the resolved path"
_UNSIGNED_NOTE = (
    "Binary carries no usable signature; compare its hash against known good"
)
_BAD_SIGNATURE_NOTE = (
    "Binary carries a signature that does not verify against its content; "
    "it was altered after signing or the signature was copied onto it"
)
_OUTSIDE_SYSTEM_NOTE = "Binary runs from outside System32 and SysWOW64"

_UNRESOLVED = {
    "exists": None,
    "sha256": "",
    "signer": "",
    "is_lolbin": False,
    "is_builtin": False,
    "is_in_os_directory": False,
    "launcher": "",
    "triage_notes": "",
}


def _place_signed(root: Path, windows_path: str, signer: str) -> str:
    """Place an executable a catalog of the image vouches for; return its SHA-256."""
    executable = write_image_file(root, windows_path, unsigned_pe())
    catalog = build_catalog([authentihashes(executable)[0]], (signer, ""))
    write_image_file(root, VENDOR_CATALOG, catalog)
    return hashlib.sha256(executable.read_bytes()).hexdigest()


def _resolve(root: Path, finding: Finding) -> Finding:
    """Resolve one finding against the image with a fresh resolver."""
    return WindowsResolver(WindowsImage(root)).resolve(finding)


def test_unsigned_file_outside_the_os_is_described_in_full(tmp_path: Path) -> None:
    """A present file gets its hash, its classification and what to look at."""
    write_image_file(tmp_path, _TEMP_PAYLOAD, _PAYLOAD)
    finding = Finding(path=_RUN_KEY, value=f"{_TEMP_PAYLOAD} --run")

    assert _resolve(tmp_path, finding) == dataclasses.replace(
        finding,
        exists=True,
        sha256=_PAYLOAD_SHA256,
        signer="",
        is_lolbin=False,
        is_builtin=False,
        is_in_os_directory=False,
        launcher="",
        triage_notes=f"{_UNSIGNED_NOTE}; {_OUTSIDE_SYSTEM_NOTE}",
    )


def test_missing_file_is_a_definite_absence_with_no_signature_claim(
    tmp_path: Path,
) -> None:
    """An absent binary is flagged as missing and gets no signature note."""
    finding = Finding(path=_RUN_KEY, value=r"C:\Temp\gone.exe")

    assert _resolve(tmp_path, finding) == dataclasses.replace(
        finding, **{**_UNRESOLVED, "exists": False, "triage_notes": _MISSING_NOTE}
    )


def test_lone_hive_leaves_existence_unknown_and_still_classifies_by_name(
    tmp_path: Path,
) -> None:
    """A lone hive claims no file search, whatever lies nearby."""
    shell = r"C:\Windows\System32\cmd.exe"
    write_image_file(tmp_path, shell, _PAYLOAD)
    resolver = WindowsResolver(WindowsImage(tmp_path), has_files=False)
    finding = Finding(path=_RUN_KEY, value=shell)

    assert resolver.resolve(finding) == dataclasses.replace(
        finding,
        **{
            **_UNRESOLVED,
            "is_lolbin": True,
            "is_in_os_directory": True,
            "triage_notes": _LOLBIN_NOTE,
        },
    )


def test_signed_builtin_in_an_os_directory_needs_no_triage_note(tmp_path: Path) -> None:
    """A file its catalog vouches for, where the OS keeps it, is left without note."""
    spooler = r"C:\Windows\System32\spoolsv.exe"
    sha256 = _place_signed(tmp_path, spooler, "Acme Signer")
    finding = Finding(path=_RUN_KEY, value=spooler)

    assert _resolve(tmp_path, finding) == dataclasses.replace(
        finding,
        exists=True,
        sha256=sha256,
        signer="Acme Signer",
        is_lolbin=False,
        is_builtin=True,
        is_in_os_directory=True,
        launcher="",
        triage_notes="",
    )


@pytest.mark.parametrize(
    ("windows_path", "notes"),
    [
        pytest.param(_SYSTEM32_TOOL, _BAD_SIGNATURE_NOTE, id="os_directory"),
        pytest.param(
            r"C:\Temp\tool.exe",
            f"{_BAD_SIGNATURE_NOTE}; {_OUTSIDE_SYSTEM_NOTE}",
            id="elsewhere",
        ),
    ],
)
def test_signature_failing_verification_is_called_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, windows_path: str, notes: str
) -> None:
    """A copied or broken signature gives no signer and says what that means."""
    write_image_file(tmp_path, windows_path, _PAYLOAD)
    monkeypatch.setattr(
        SignerExtractor, "extract", lambda self, path: Signature(invalid=True)
    )

    resolved = _resolve(tmp_path, Finding(path=_RUN_KEY, value=windows_path))

    assert resolved.signer == ""
    assert resolved.triage_notes == notes


@pytest.mark.parametrize(
    "value",
    [
        pytest.param("{B2A052B6-0EF7-40C8-AE36-C46284541FED}", id="clsid"),
        pytest.param("msv1_0", id="bare_package_name"),
        pytest.param("CommandLineEventConsumer (class reference)", id="marker_text"),
        pytest.param(r"%UNKNOWN_VARIABLE%\evil.exe", id="unknown_variable"),
        pytest.param(r"%APPDATA%\evil.exe", id="per_user_variable_of_no_user"),
    ],
)
def test_value_that_names_no_inspectable_file_stays_unresolved(
    tmp_path: Path, value: str
) -> None:
    """Existence stays unknown: the scan made no search, so it claims no absence."""
    artifact = r"Windows\System32\wbem\Repository\OBJECTS.DATA"
    write_image_file(tmp_path, artifact, _PAYLOAD)
    write_image_file(tmp_path, r"Users\alice\AppData\Roaming\evil.exe", _PAYLOAD)
    finding = Finding(path=artifact, value=value)

    assert _resolve(tmp_path, finding) == dataclasses.replace(finding, **_UNRESOLVED)


@pytest.mark.parametrize(
    ("finding_path", "value", "expected_file"),
    [
        pytest.param(
            r"HKU\alice\Software\Microsoft\Windows\CurrentVersion\Run\Evil",
            r"%APPDATA%\evil.exe",
            r"Users\alice\AppData\Roaming\evil.exe",
            id="user_hive_of_alice",
        ),
        pytest.param(
            r"hku\bob\Software\Microsoft\Windows\CurrentVersion\Run\Evil",
            r'"%LOCALAPPDATA%\evil.exe" /quiet',
            r"Users\bob\AppData\Local\evil.exe",
            id="user_hive_of_bob_in_lower_case",
        ),
        pytest.param(
            r"Users\bob\AppData\Roaming\Microsoft\Windows\Start Menu\run.bat",
            r"%USERPROFILE%\evil.exe",
            r"Users\bob\evil.exe",
            id="file_in_the_profile_of_bob",
        ),
    ],
)
def test_per_user_variable_expands_for_the_user_the_finding_belongs_to(
    tmp_path: Path, finding_path: str, value: str, expected_file: str
) -> None:
    """The owner read from the finding path decides whose profile is inspected."""
    for index, owner in enumerate(("alice", "bob")):
        for folder in ("", r"\AppData\Roaming", r"\AppData\Local"):
            content = f"{owner}{folder}{index}".encode()
            write_image_file(tmp_path, rf"Users\{owner}{folder}\evil.exe", content)
    expected = tmp_path.joinpath(*expected_file.split("\\")).read_bytes()

    resolved = _resolve(tmp_path, Finding(path=finding_path, value=value))

    assert resolved.exists is True
    assert resolved.sha256 == hashlib.sha256(expected).hexdigest()


def test_command_of_a_finding_is_parsed_in_place_of_its_value(tmp_path: Path) -> None:
    """A check that names the command line has that line resolved."""
    script = r"C:\Temp\evil.ps1"
    write_image_file(tmp_path, script, _PAYLOAD)
    finding = Finding(
        path=_RUN_KEY,
        value="Updater (display name)",
        command=rf"powershell -w hidden -File {script}",
    )

    assert _resolve(tmp_path, finding) == dataclasses.replace(
        finding,
        exists=True,
        sha256=_PAYLOAD_SHA256,
        is_lolbin=True,
        is_builtin=False,
        is_in_os_directory=False,
        launcher="powershell.exe",
        triage_notes=f"{_LOLBIN_NOTE}; {_UNSIGNED_NOTE}; {_OUTSIDE_SYSTEM_NOTE}",
    )


def test_comspec_is_expanded_before_the_line_is_parsed(tmp_path: Path) -> None:
    """A line starting with %ComSpec% runs its script through cmd.exe."""
    script = r"C:\Users\Public\evil.bat"
    write_image_file(tmp_path, script, _PAYLOAD)

    resolved = _resolve(
        tmp_path, Finding(path=_RUN_KEY, value=rf"%ComSpec% /c {script}")
    )

    assert (resolved.launcher, resolved.exists, resolved.sha256) == (
        "cmd.exe",
        True,
        _PAYLOAD_SHA256,
    )


@pytest.mark.parametrize(
    "variable",
    [
        pytest.param("ProgramFiles", id="program_files"),
        pytest.param("ProgramW6432", id="native_program_files"),
    ],
)
def test_program_folder_with_a_space_resolves_its_program(
    tmp_path: Path, variable: str
) -> None:
    """An unquoted program below Program Files resolves once its variable expands."""
    write_image_file(tmp_path, r"C:\Program Files\App\app.exe", _PAYLOAD)

    resolved = _resolve(
        tmp_path, Finding(path=_RUN_KEY, value=rf"%{variable}%\App\app.exe /x")
    )

    assert (resolved.launcher, resolved.exists, resolved.sha256) == (
        "",
        True,
        _PAYLOAD_SHA256,
    )


def test_empty_command_says_nothing_runs_whatever_the_value_holds(
    tmp_path: Path,
) -> None:
    """A value that runs nothing is left uninspected, even when it names a file."""
    mshta = r"C:\Windows\System32\mshta.exe"
    write_image_file(tmp_path, mshta, _PAYLOAD)
    finding = Finding(path=_RUN_KEY, value=mshta, command="")

    assert _resolve(tmp_path, finding) == dataclasses.replace(finding, **_UNRESOLVED)


def test_resolve_target_names_the_file_to_inspect(tmp_path: Path) -> None:
    """A check flagging the artifact itself has that file inspected."""
    shortcut = r"ProgramData\Startup\evil.lnk"
    write_image_file(tmp_path, shortcut, _PAYLOAD)
    finding = Finding(
        path=shortcut,
        value=r"rundll32.exe C:\Temp\missing.dll,Start",
        resolve_target=rf"C:\{shortcut}",
    )

    resolved = _resolve(tmp_path, finding)

    assert resolved.exists is True
    assert resolved.sha256 == _PAYLOAD_SHA256
    assert resolved.launcher == "rundll32.exe"
    assert resolved.is_lolbin is True


def test_bare_resolve_target_is_looked_for_in_system32(tmp_path: Path) -> None:
    """A server image named without a folder is found in System32 as the loader does."""
    write_image_file(tmp_path, rf"Windows\System32\{_BARE_NAME}", _PAYLOAD)
    finding = Finding(path=_RUN_KEY, value="{CLSID}", resolve_target=_BARE_NAME)

    resolved = _resolve(tmp_path, finding)

    assert resolved.exists is True
    assert resolved.sha256 == _PAYLOAD_SHA256
    assert resolved.is_in_os_directory is True


def test_missing_binary_stays_missing_beside_the_artifact_naming_it(
    tmp_path: Path,
) -> None:
    """The task file exists and its command is absent: the finding reports the miss."""
    task = r"Windows\System32\Tasks\EvilTask"
    write_image_file(tmp_path, task, b"<Task/>")
    finding = Finding(path=task, value=r"C:\Program Files\evil\evil.exe --run")

    resolved = _resolve(tmp_path, finding)

    assert resolved.exists is False
    assert resolved.sha256 == ""
    assert resolved.triage_notes == _MISSING_NOTE


@pytest.mark.parametrize(
    "value",
    [
        pytest.param(_BARE_NAME, id="bare_name"),
        pytest.param(f"C:{_BARE_NAME}", id="drive_relative_name"),
        pytest.param(f"{_BARE_NAME}.", id="name_ending_in_a_period"),
    ],
)
@pytest.mark.parametrize(
    ("stored_in", "exists", "is_in_os_directory"),
    [
        pytest.param((r"Windows\System32",), True, True, id="system32"),
        pytest.param((r"Windows\System",), True, False, id="16_bit_system_folder"),
        pytest.param(("Windows",), True, False, id="windows_directory"),
        pytest.param(("Windows", r"Windows\System32"), True, True, id="system32_first"),
        pytest.param(
            ("Windows", r"Windows\System"), True, False, id="system_before_windows"
        ),
        pytest.param(("", r"Windows\System32"), True, True, id="system32_over_root"),
        pytest.param(("",), True, False, id="image_root_last"),
        pytest.param((), False, False, id="nowhere"),
    ],
)
def test_bare_file_name_is_looked_for_where_the_loader_would_find_it(
    tmp_path: Path,
    value: str,
    stored_in: tuple[str, ...],
    exists: bool,
    is_in_os_directory: bool,
) -> None:
    """A name without a folder is sought in System32, System, Windows, then the root."""
    for folder in stored_in:
        write_image_file(tmp_path, rf"{folder}\{_BARE_NAME}", folder.encode())
    expected_sha256 = (
        hashlib.sha256(stored_in[-1].encode()).hexdigest() if exists else ""
    )

    resolved = _resolve(tmp_path, Finding(path=_RUN_KEY, value=value))

    assert resolved.exists is exists
    assert resolved.sha256 == expected_sha256
    assert resolved.is_in_os_directory is is_in_os_directory


def test_shell_in_the_windows_folder_is_noted_by_the_folders_it_lies_outside(
    tmp_path: Path,
) -> None:
    """The default shell lies in the Windows folder, outside System32 and SysWOW64."""
    write_image_file(tmp_path, r"C:\Windows\explorer.exe", _PAYLOAD)

    finding = Finding(
        path=r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
        value="explorer.exe",
    )

    resolved = _resolve(tmp_path, finding)

    assert (resolved.exists, resolved.is_builtin, resolved.is_in_os_directory) == (
        True,
        True,
        False,
    )
    assert resolved.triage_notes == f"{_UNSIGNED_NOTE}; {_OUTSIDE_SYSTEM_NOTE}"


@pytest.mark.parametrize(
    "value",
    [
        pytest.param(rf"C:\{_BARE_NAME}", id="drive_root"),
        pytest.param(rf"\{_BARE_NAME}", id="root_of_the_current_drive"),
        pytest.param(rf"%SystemDrive%\{_BARE_NAME}", id="system_drive_variable"),
    ],
)
def test_path_to_the_drive_root_names_that_file_alone(
    tmp_path: Path, value: str
) -> None:
    """A full path to the root names that file, whatever System32 and Windows hold."""
    for folder in (r"Windows\System32", "Windows"):
        write_image_file(tmp_path, rf"{folder}\{_BARE_NAME}", _PAYLOAD)
    finding = Finding(path=_RUN_KEY, value=value)

    assert _resolve(tmp_path, finding) == dataclasses.replace(
        finding, **{**_UNRESOLVED, "exists": False, "triage_notes": _MISSING_NOTE}
    )


@pytest.mark.parametrize(
    ("value", "stored_at", "exists", "is_in_os_directory", "notes"),
    [
        pytest.param(
            r"C:\Windows\System32\..\..\Temp\evil.exe",
            _TEMP_PAYLOAD,
            True,
            False,
            f"{_UNSIGNED_NOTE}; {_OUTSIDE_SYSTEM_NOTE}",
            id="climbing_out_of_system32",
        ),
        pytest.param(
            r"C:\Temp\..\Windows\System32\tool.exe",
            _SYSTEM32_TOOL,
            True,
            True,
            _UNSIGNED_NOTE,
            id="climbing_into_system32",
        ),
        pytest.param(
            r"C:\Windows\.\System32\tool.exe",
            _SYSTEM32_TOOL,
            True,
            True,
            _UNSIGNED_NOTE,
            id="current_folder_names",
        ),
        pytest.param(
            r"C:\Windows\\System32\tool.exe",
            _SYSTEM32_TOOL,
            True,
            True,
            _UNSIGNED_NOTE,
            id="doubled_separator",
        ),
        pytest.param(
            r"C:\Windows\System32.\tool.exe",
            _SYSTEM32_TOOL,
            True,
            True,
            _UNSIGNED_NOTE,
            id="system32_ending_in_a_period",
        ),
        pytest.param(
            r"C:\Windows.\System32\tool.exe",
            _SYSTEM32_TOOL,
            True,
            True,
            _UNSIGNED_NOTE,
            id="windows_ending_in_a_period",
        ),
        pytest.param(
            r"C:\Windows\System32..\tool.exe",
            _SYSTEM32_TOOL,
            False,
            False,
            _MISSING_NOTE,
            id="system32_ending_in_two_periods",
        ),
        pytest.param(
            "C:\\Windows\\System32\\",
            _SYSTEM32_TOOL,
            False,
            False,
            _MISSING_NOTE,
            id="system32_folder_itself",
        ),
        pytest.param(
            r"C:\Windows\System32\...",
            _SYSTEM32_TOOL,
            False,
            False,
            _MISSING_NOTE,
            id="last_name_of_periods_alone",
        ),
        pytest.param(
            r"C:\Windows\..\System32\tool.exe",
            r"C:\System32\tool.exe",
            True,
            False,
            f"{_UNSIGNED_NOTE}; {_OUTSIDE_SYSTEM_NOTE}",
            id="system32_folder_of_the_root",
        ),
        pytest.param(
            r"C:\Windows\System32\..\..\..\Temp\evil.exe",
            _TEMP_PAYLOAD,
            True,
            False,
            f"{_UNSIGNED_NOTE}; {_OUTSIDE_SYSTEM_NOTE}",
            id="climbing_past_the_root_stops_at_the_root",
        ),
        pytest.param(
            r"..\Windows\System32\tool.exe",
            _SYSTEM32_TOOL,
            None,
            False,
            "",
            id="relative_path_climbing_past_the_root",
        ),
        pytest.param(
            r"\\?\C:\Windows\System32\tool.exe",
            _SYSTEM32_TOOL,
            True,
            True,
            _UNSIGNED_NOTE,
            id="long_path_prefix",
        ),
        pytest.param(
            r"\\?\C:\Windows\System32\tool.exe.",
            _SYSTEM32_TOOL,
            False,
            True,
            _MISSING_NOTE,
            id="period_kept_behind_a_long_path_prefix",
        ),
        pytest.param(
            r"\\?\C:\Windows\..\Windows\System32\tool.exe",
            _SYSTEM32_TOOL,
            False,
            False,
            _MISSING_NOTE,
            id="parent_step_kept_behind_a_long_path_prefix",
        ),
    ],
)
def test_os_directory_is_judged_with_folder_names_applied(
    tmp_path: Path,
    value: str,
    stored_at: str,
    exists: bool | None,
    is_in_os_directory: bool,
    notes: str,
) -> None:
    """The OS directory is judged on the path Win32 opens, its folder names settled."""
    write_image_file(tmp_path, stored_at, _PAYLOAD)

    resolved = _resolve(tmp_path, Finding(path=_RUN_KEY, value=value))

    assert (resolved.exists, resolved.is_in_os_directory, resolved.triage_notes) == (
        exists,
        is_in_os_directory,
        notes,
    )


@pytest.mark.parametrize(
    ("value", "launcher", "is_lolbin"),
    [
        pytest.param(
            rf"rundll32.exe {_PUBLIC_PAYLOAD},Start",
            "rundll32.exe",
            True,
            id="rundll32",
        ),
        pytest.param(
            rf"powershell.exe -w hidden -File {_PUBLIC_PAYLOAD}",
            "powershell.exe",
            True,
            id="powershell",
        ),
        pytest.param(
            rf"cmd /c {_PUBLIC_PAYLOAD}", "cmd.exe", True, id="cmd_without_extension"
        ),
        pytest.param(f"{_PUBLIC_PAYLOAD} --flag", "", False, id="ordinary_program"),
    ],
)
def test_launcher_is_recorded_and_the_payload_is_what_gets_inspected(
    tmp_path: Path, value: str, launcher: str, is_lolbin: bool
) -> None:
    """Running a payload through a LOLBin is flagged; the payload is still hashed."""
    write_image_file(tmp_path, _PUBLIC_PAYLOAD, _PAYLOAD)
    write_image_file(
        tmp_path, r"C:\Windows\System32\rundll32.exe", b"the launcher itself"
    )

    resolved = _resolve(tmp_path, Finding(path=_RUN_KEY, value=value))

    assert resolved.launcher == launcher
    assert resolved.is_lolbin is is_lolbin
    assert resolved.sha256 == _PAYLOAD_SHA256
    assert resolved.triage_notes == "; ".join(
        note
        for note in (
            _LOLBIN_NOTE * is_lolbin,
            _UNSIGNED_NOTE,
            _OUTSIDE_SYSTEM_NOTE,
        )
        if note
    )


def test_lolbin_column_stays_empty_before_a_list_is_downloaded(
    tmp_path: Path, empty_cache: Path
) -> None:
    """Without a downloaded list a launcher is recorded and no LOLBin claim is made."""
    write_image_file(tmp_path, _PUBLIC_PAYLOAD, _PAYLOAD)
    value = rf"rundll32.exe {_PUBLIC_PAYLOAD},Start"

    resolved = _resolve(tmp_path, Finding(path=_RUN_KEY, value=value))

    assert (resolved.launcher, resolved.is_lolbin) == ("rundll32.exe", None)
    assert resolved.triage_notes == f"{_UNSIGNED_NOTE}; {_OUTSIDE_SYSTEM_NOTE}"


def test_bare_lolbin_is_classified_by_its_name_alone(tmp_path: Path) -> None:
    """A LOLBin with no payload is the target itself, flagged though it is absent."""
    finding = Finding(path=_RUN_KEY, value="mshta.exe")

    assert _resolve(tmp_path, finding) == dataclasses.replace(
        finding,
        **{
            **_UNRESOLVED,
            "exists": False,
            "is_lolbin": True,
            "triage_notes": f"{_LOLBIN_NOTE}; {_MISSING_NOTE}",
        },
    )


def test_file_is_inspected_once_however_often_and_however_it_is_spelled(
    tmp_path: Path,
) -> None:
    """Findings repeat their targets, and each is read from the image one time."""
    present = write_image_file(tmp_path, _TEMP_PAYLOAD, _PAYLOAD)
    late = r"C:\Temp\late.exe"
    resolver = WindowsResolver(WindowsImage(tmp_path))

    first = resolver.resolve(Finding(path=_RUN_KEY, value=_TEMP_PAYLOAD))
    absent = resolver.resolve(Finding(path=_RUN_KEY, value=late))
    present.unlink()
    write_image_file(tmp_path, late, _PAYLOAD)
    again = resolver.resolve(Finding(path=r"HKLM\Other", value=r"c:\TEMP\EVIL.EXE -x"))
    still_absent = resolver.resolve(Finding(path=_RUN_KEY, value=r"C:\TEMP\LATE.EXE"))

    assert (first.exists, first.sha256) == (True, _PAYLOAD_SHA256)
    assert (again.exists, again.sha256) == (True, _PAYLOAD_SHA256)
    assert (absent.exists, still_absent.exists) == (False, False)


@pytest.mark.parametrize(
    ("known", "lookalike"),
    [
        pytest.param("kernel32.dll", "\N{KELVIN SIGN}ernel32.dll", id="kelvin_sign"),
        pytest.param(
            "System.dll", "\N{LATIN SMALL LETTER LONG S}ystem.dll", id="long_s"
        ),
        pytest.param(
            "\N{DESERET CAPITAL LETTER LONG I}.dll",
            "\N{DESERET SMALL LETTER LONG I}.dll",
            id="letter_past_the_upcase_table",
        ),
    ],
)
def test_names_ntfs_tells_apart_are_inspected_apart(
    tmp_path: Path, known: str, lookalike: str
) -> None:
    """Each of two names NTFS keeps apart gets the hash of its own file."""
    paths = [rf"C:\Windows\System32\{name}" for name in (known, lookalike)]
    written = [write_image_file(tmp_path, path, path.encode()) for path in paths]
    if written[0].read_bytes() == written[1].read_bytes():
        pytest.skip("this host stores both names as one file")
    resolver = WindowsResolver(WindowsImage(tmp_path))

    hashes = [
        resolver.resolve(Finding(path=_RUN_KEY, value=path)).sha256 for path in paths
    ]

    assert hashes == [hashlib.sha256(path.encode()).hexdigest() for path in paths]


@pytest.mark.parametrize(
    "value",
    [
        pytest.param(r"C:\Program Files\Vendor\driver.sys", id="drive_path"),
        pytest.param(r"\??\C:\Program Files\Vendor\driver.sys", id="nt_object_prefix"),
    ],
)
def test_target_cut_at_a_blank_is_judged_past_its_drive(
    tmp_path: Path, value: str
) -> None:
    """A driver path cut at its first blank is judged alike behind an NT prefix."""
    write_image_file(tmp_path, r"C:\Program Files\Vendor\driver.sys", _PAYLOAD)

    resolved = _resolve(tmp_path, Finding(path=_RUN_KEY, value=value))

    assert (resolved.exists, resolved.triage_notes) == (None, "")
