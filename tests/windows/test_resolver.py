"""Tests for the resolver that fills a finding from the file its value names."""

from __future__ import annotations

import dataclasses
import hashlib
from pathlib import Path

import lief
import pytest
from pyrsistencesniper.core.models import Finding
from pyrsistencesniper.windows.filesystem import WindowsImage
from pyrsistencesniper.windows.resolver import WindowsResolver
from pyrsistencesniper.windows.signer import Signature, SignerExtractor

from .test_signer import CATROOT, build_catalog, unsigned_pe

_PAYLOAD = b"MZ payload"
_PAYLOAD_SHA256 = hashlib.sha256(_PAYLOAD).hexdigest()
_RUN_KEY = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Evil"

_LOLBIN = "Target is a living off the land binary abused to proxy execution"
_MISSING = "Referenced binary was not found at the resolved path"
_UNSIGNED = "Binary carries no usable signature; compare its hash against known good"
_BAD_SIGNATURE = (
    "Binary carries a signature that does not verify against its content; "
    "it was altered after signing or the signature was copied onto it"
)
_OUTSIDE_OS = "Binary runs from outside the OS directories"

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


def _place(root: Path, windows_path: str, content: bytes = _PAYLOAD) -> Path:
    """Write a file of the image at its Windows path, creating its folder."""
    path = root.joinpath(*windows_path.removeprefix("C:\\").split("\\"))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return path


def _place_signed(root: Path, windows_path: str, signer: str) -> str:
    """Place an executable a catalog of the image vouches for; return its SHA-256."""
    executable = _place(root, windows_path, unsigned_pe())
    parsed = lief.PE.parse(str(executable))
    assert parsed is not None
    catalog = build_catalog([bytes(parsed.authentihash_sha256)], (signer, ""))
    _place(root, rf"{CATROOT}\vendor.cat", catalog)
    return hashlib.sha256(executable.read_bytes()).hexdigest()


def _resolve(root: Path, finding: Finding) -> Finding:
    """Resolve one finding against the image with a fresh resolver."""
    return WindowsResolver(WindowsImage(root)).resolve(finding)


def test_unsigned_file_outside_the_os_is_described_in_full(tmp_path: Path) -> None:
    """A present file gets its hash, its classification and what to look at."""
    _place(tmp_path, r"C:\Temp\evil.exe")
    finding = Finding(path=_RUN_KEY, value=r"C:\Temp\evil.exe --run")

    assert _resolve(tmp_path, finding) == dataclasses.replace(
        finding,
        exists=True,
        sha256=_PAYLOAD_SHA256,
        signer="",
        is_lolbin=False,
        is_builtin=False,
        is_in_os_directory=False,
        launcher="",
        triage_notes=f"{_UNSIGNED}; {_OUTSIDE_OS}",
    )


def test_missing_file_is_a_definite_absence_with_no_signature_claim(
    tmp_path: Path,
) -> None:
    """An absent binary is flagged as missing and gets no signature note."""
    finding = Finding(path=_RUN_KEY, value=r"C:\Temp\gone.exe")

    assert _resolve(tmp_path, finding) == dataclasses.replace(
        finding, **{**_UNRESOLVED, "exists": False, "triage_notes": _MISSING}
    )


def test_lone_hive_leaves_existence_unknown_and_still_classifies_by_name(
    tmp_path: Path,
) -> None:
    """A lone hive claims no file search, whatever lies nearby."""
    _place(tmp_path, r"C:\Windows\System32\cmd.exe")
    resolver = WindowsResolver(WindowsImage(tmp_path), has_files=False)
    finding = Finding(path=_RUN_KEY, value=r"C:\Windows\System32\cmd.exe")

    assert resolver.resolve(finding) == dataclasses.replace(
        finding,
        **{
            **_UNRESOLVED,
            "is_lolbin": True,
            "is_in_os_directory": True,
            "triage_notes": _LOLBIN,
        },
    )


def test_signed_builtin_in_an_os_directory_needs_no_triage_note(tmp_path: Path) -> None:
    """A file its catalog vouches for, where the OS keeps it, is left without note."""
    sha256 = _place_signed(tmp_path, r"C:\Windows\System32\spoolsv.exe", "Acme Signer")
    finding = Finding(path=_RUN_KEY, value=r"C:\Windows\System32\spoolsv.exe")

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
        pytest.param(
            r"C:\Windows\System32\tool.exe", _BAD_SIGNATURE, id="os_directory"
        ),
        pytest.param(
            r"C:\Temp\tool.exe", f"{_BAD_SIGNATURE}; {_OUTSIDE_OS}", id="elsewhere"
        ),
    ],
)
def test_signature_that_does_not_verify_is_called_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, windows_path: str, notes: str
) -> None:
    """A copied or broken signature gives no signer and says what that means."""
    _place(tmp_path, windows_path)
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
    """Existence stays unknown: the scan never looked, so it claims no absence."""
    artifact = r"Windows\System32\wbem\Repository\OBJECTS.DATA"
    _place(tmp_path, artifact)
    _place(tmp_path, r"Users\alice\AppData\Roaming\evil.exe")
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
            _place(tmp_path, rf"Users\{owner}{folder}\evil.exe", content)
    expected = tmp_path.joinpath(*expected_file.split("\\")).read_bytes()

    resolved = _resolve(tmp_path, Finding(path=finding_path, value=value))

    assert resolved.exists is True
    assert resolved.sha256 == hashlib.sha256(expected).hexdigest()


def test_command_of_a_finding_is_parsed_in_place_of_its_value(tmp_path: Path) -> None:
    """A check that names the command line has that line resolved."""
    _place(tmp_path, r"C:\Temp\evil.ps1")
    finding = Finding(
        path=_RUN_KEY,
        value="Updater (display name)",
        command=r"powershell -w hidden -File C:\Temp\evil.ps1",
    )

    assert _resolve(tmp_path, finding) == dataclasses.replace(
        finding,
        exists=True,
        sha256=_PAYLOAD_SHA256,
        is_lolbin=True,
        is_builtin=False,
        is_in_os_directory=False,
        launcher="powershell.exe",
        triage_notes=f"{_LOLBIN}; {_UNSIGNED}; {_OUTSIDE_OS}",
    )


def test_empty_command_says_nothing_runs_whatever_the_value_holds(
    tmp_path: Path,
) -> None:
    """A value that is not executed is not inspected, even when it names a file."""
    _place(tmp_path, r"C:\Windows\System32\mshta.exe")
    finding = Finding(path=_RUN_KEY, value=r"C:\Windows\System32\mshta.exe", command="")

    assert _resolve(tmp_path, finding) == dataclasses.replace(finding, **_UNRESOLVED)


def test_resolve_target_names_the_file_to_inspect(tmp_path: Path) -> None:
    """A check flagging the artifact itself has that file inspected."""
    _place(tmp_path, r"ProgramData\Startup\evil.lnk")
    finding = Finding(
        path=r"ProgramData\Startup\evil.lnk",
        value=r"rundll32.exe C:\Temp\missing.dll,Start",
        resolve_target=r"C:\ProgramData\Startup\evil.lnk",
    )

    resolved = _resolve(tmp_path, finding)

    assert resolved.exists is True
    assert resolved.sha256 == _PAYLOAD_SHA256
    assert resolved.launcher == "rundll32.exe"
    assert resolved.is_lolbin is True


def test_missing_binary_is_never_replaced_by_the_artifact_that_names_it(
    tmp_path: Path,
) -> None:
    """The task file exists and its command does not: the finding reports the miss."""
    _place(tmp_path, r"Windows\System32\Tasks\EvilTask", b"<Task/>")
    finding = Finding(
        path=r"Windows\System32\Tasks\EvilTask",
        value=r"C:\Program Files\evil\evil.exe --run",
    )

    resolved = _resolve(tmp_path, finding)

    assert resolved.exists is False
    assert resolved.sha256 == ""
    assert resolved.triage_notes == _MISSING


@pytest.mark.parametrize(
    ("stored_in", "exists", "is_in_os_directory"),
    [
        pytest.param((r"Windows\System32",), True, True, id="system32"),
        pytest.param(("Windows",), True, False, id="windows_directory"),
        pytest.param(("Windows", r"Windows\System32"), True, True, id="system32_first"),
        pytest.param((), False, False, id="nowhere"),
    ],
)
def test_bare_file_name_is_looked_for_where_the_loader_would_find_it(
    tmp_path: Path, stored_in: tuple[str, ...], exists: bool, is_in_os_directory: bool
) -> None:
    """A name without a path is searched in System32, then in the Windows folder."""
    for folder in stored_in:
        _place(tmp_path, rf"{folder}\ifmon.dll", folder.encode())
    expected_sha256 = (
        hashlib.sha256(stored_in[-1].encode()).hexdigest() if exists else ""
    )

    resolved = _resolve(tmp_path, Finding(path=_RUN_KEY, value="ifmon.dll"))

    assert resolved.exists is exists
    assert resolved.sha256 == expected_sha256
    assert resolved.is_in_os_directory is is_in_os_directory


@pytest.mark.parametrize(
    ("value", "launcher", "is_lolbin"),
    [
        pytest.param(
            r"rundll32.exe C:\Users\Public\evil.dll,Start",
            "rundll32.exe",
            True,
            id="rundll32",
        ),
        pytest.param(
            r"powershell.exe -w hidden -File C:\Users\Public\evil.dll",
            "powershell.exe",
            True,
            id="powershell",
        ),
        pytest.param(
            r"cmd /c C:\Users\Public\evil.dll",
            "cmd.exe",
            True,
            id="cmd_without_extension",
        ),
        pytest.param(
            r"C:\Users\Public\evil.dll --flag", "", False, id="ordinary_program"
        ),
    ],
)
def test_launcher_is_recorded_and_the_payload_is_what_gets_inspected(
    tmp_path: Path, value: str, launcher: str, is_lolbin: bool
) -> None:
    """Running a payload through a LOLBin is flagged; the payload is still hashed."""
    _place(tmp_path, r"C:\Users\Public\evil.dll")
    _place(tmp_path, r"C:\Windows\System32\rundll32.exe", b"the launcher itself")

    resolved = _resolve(tmp_path, Finding(path=_RUN_KEY, value=value))

    assert resolved.launcher == launcher
    assert resolved.is_lolbin is is_lolbin
    assert resolved.sha256 == _PAYLOAD_SHA256
    assert resolved.triage_notes == "; ".join(
        note for note in (_LOLBIN * is_lolbin, _UNSIGNED, _OUTSIDE_OS) if note
    )


def test_lolbin_column_stays_empty_before_a_list_is_downloaded(
    tmp_path: Path, empty_cache: Path
) -> None:
    """Without a downloaded list a launcher is recorded and no LOLBin claim is made."""
    _place(tmp_path, r"C:\Users\Public\evil.dll")
    value = r"rundll32.exe C:\Users\Public\evil.dll,Start"

    resolved = _resolve(tmp_path, Finding(path=_RUN_KEY, value=value))

    assert (resolved.launcher, resolved.is_lolbin) == ("rundll32.exe", None)
    assert resolved.triage_notes == f"{_UNSIGNED}; {_OUTSIDE_OS}"


def test_bare_lolbin_is_classified_by_its_name_alone(tmp_path: Path) -> None:
    """A LOLBin with no payload is the target itself, flagged though it is absent."""
    finding = Finding(path=_RUN_KEY, value="mshta.exe")

    assert _resolve(tmp_path, finding) == dataclasses.replace(
        finding,
        **{
            **_UNRESOLVED,
            "exists": False,
            "is_lolbin": True,
            "triage_notes": f"{_LOLBIN}; {_MISSING}",
        },
    )


def test_file_is_inspected_once_however_often_and_however_it_is_spelled(
    tmp_path: Path,
) -> None:
    """Findings repeat their targets, and each is read from the image one time."""
    present = _place(tmp_path, r"C:\Temp\evil.exe")
    resolver = WindowsResolver(WindowsImage(tmp_path))

    first = resolver.resolve(Finding(path=_RUN_KEY, value=r"C:\Temp\evil.exe"))
    absent = resolver.resolve(Finding(path=_RUN_KEY, value=r"C:\Temp\late.exe"))
    present.unlink()
    _place(tmp_path, r"C:\Temp\late.exe")
    again = resolver.resolve(Finding(path=r"HKLM\Other", value=r"c:\TEMP\EVIL.EXE -x"))
    still_absent = resolver.resolve(Finding(path=_RUN_KEY, value=r"C:\TEMP\LATE.EXE"))

    assert (first.exists, first.sha256) == (True, _PAYLOAD_SHA256)
    assert (again.exists, again.sha256) == (True, _PAYLOAD_SHA256)
    assert (absent.exists, still_absent.exists) == (False, False)
