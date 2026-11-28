"""Tests for the accessibility tools check (T1546.008)."""

from __future__ import annotations

import struct
from contextlib import AbstractContextManager
from pathlib import Path, PureWindowsPath
from typing import Any
from unittest.mock import patch

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1546.accessibility_tools import (
    AccessibilityTools,
)
from pyrsistencesniper.windows.context import WindowsContext
from pyrsistencesniper.windows.signer import Signature

from .conftest import make_plugin, setup_filesystem

_MODULE = "pyrsistencesniper.plugins.windows.T1546.accessibility_tools"
_MICROSOFT = Signature("Microsoft Windows")
_SYSTEM32 = r"Windows\System32"
_CATALOG_STORE = rf"{_SYSTEM32}\CatRoot"
_CATALOG_REFERENCE = rf"{_SYSTEM32}\cmd.exe"
_SETHC = rf"{_SYSTEM32}\sethc.exe"
_UNSIGNED_EVIDENCE = "Not the Microsoft-signed original (signer: none)"
_LOCK_SCREEN_TOOLS = (
    _SETHC,
    rf"{_SYSTEM32}\osk.exe",
    rf"{_SYSTEM32}\Narrator.exe",
    rf"{_SYSTEM32}\Magnify.exe",
    rf"{_SYSTEM32}\utilman.exe",
    rf"{_SYSTEM32}\AtBroker.exe",
    rf"{_SYSTEM32}\DisplaySwitch.exe",
)

_UTF16_UNIT_BYTES = 2
_VERSION_BLOCK_HEADER = struct.Struct("<HHH")
_VERSION_BLOCK_ALIGNMENT = 4
_FIXED_FILE_INFO = struct.Struct("<13I")
_FIXED_FILE_INFO_SIGNATURE = 0xFEEF04BD
_US_ENGLISH = 0x409
_UNICODE_CODE_PAGE = 0x4B0
_RT_VERSION = 16
_VERSION_RESOURCE_ID = 1
_SUBDIRECTORY = 0x80000000
_RESOURCE_LEVEL = struct.Struct("<IIHHHHII")
_ID_ENTRIES_PER_LEVEL = 1
_RESOURCE_DATA_ENTRY = struct.Struct("<IIII")
_PE_HEADER_POINTER_OFFSET = 0x3C
_DOS_HEADER_SIZE = 0x40
_DOS_HEADER = b"MZ".ljust(_PE_HEADER_POINTER_OFFSET, b"\0") + struct.pack(
    "<I", _DOS_HEADER_SIZE
)
_FILE_HEADER = struct.Struct("<4sHHIIIHH")
_MACHINE_AMD64 = 0x8664
_SECTION_COUNT = 1
_EXECUTABLE_IMAGE = 0x2
_OPTIONAL_HEADER_SIZE = 0xF0
_PE32_PLUS_MAGIC = 0x20B
_ALIGNMENTS_OFFSET = 32
_IMAGE_SIZES_OFFSET = 56
_DATA_DIRECTORY_COUNT_OFFSET = 108
_RESOURCE_DIRECTORY_OFFSET = 128
_DATA_DIRECTORY_COUNT = 16
_SECTION_HEADER = struct.Struct("<8sIIIIIIHHI")
_READABLE_DATA = 0x40000040
_SECTION_ALIGNMENT = 0x1000
_FILE_ALIGNMENT = 0x200
_RESOURCE_SECTION_RVA = _SECTION_ALIGNMENT
_HEADERS_SIZE = _FILE_ALIGNMENT


def _version_block(
    key: str,
    value: bytes = b"",
    *,
    is_text: bool = True,
    children: tuple[bytes, ...] = (),
) -> bytes:
    """Build one block of a version resource, its value and children 32-bit aligned."""
    body = f"{key}\0".encode("utf-16-le")
    for part in (value, *children):
        offset = _VERSION_BLOCK_HEADER.size + len(body)
        body += b"\0" * (-offset % _VERSION_BLOCK_ALIGNMENT) + part
    value_length = len(value) // _UTF16_UNIT_BYTES if is_text else len(value)
    length = _VERSION_BLOCK_HEADER.size + len(body)
    return _VERSION_BLOCK_HEADER.pack(length, value_length, is_text) + body


def _version_resource(strings: dict[str, str] | None) -> bytes:
    """Build a VS_VERSIONINFO holding these strings, or no string table for None."""
    language = struct.pack("<HH", _US_ENGLISH, _UNICODE_CODE_PAGE)
    translation = _version_block("Translation", language, is_text=False)
    children = [_version_block("VarFileInfo", children=(translation,))]
    if strings is not None:
        entries = tuple(
            _version_block(name, f"{text}\0".encode("utf-16-le"))
            for name, text in strings.items()
        )
        string_table = f"{_US_ENGLISH:04X}{_UNICODE_CODE_PAGE:04X}"
        table = _version_block(string_table, children=entries)
        children.insert(0, _version_block("StringFileInfo", children=(table,)))
    fixed = struct.pack("<I", _FIXED_FILE_INFO_SIGNATURE).ljust(
        _FIXED_FILE_INFO.size, b"\0"
    )
    return _version_block(
        "VS_VERSION_INFO", fixed, is_text=False, children=tuple(children)
    )


def _resource_directory(entry_id: int, entry_offset: int) -> bytes:
    """Pack a resource directory whose one ID entry points at an offset."""
    return _RESOURCE_LEVEL.pack(
        0, 0, 0, 0, 0, _ID_ENTRIES_PER_LEVEL, entry_id, entry_offset
    )


def _resource_section(version: bytes) -> bytes:
    """Lay out the resource tree RT_VERSION, ID 1, US English, then the version."""
    level = _RESOURCE_LEVEL.size
    tree = (
        _resource_directory(_RT_VERSION, _SUBDIRECTORY | level)
        + _resource_directory(_VERSION_RESOURCE_ID, _SUBDIRECTORY | 2 * level)
        + _resource_directory(_US_ENGLISH, 3 * level)
    )
    data_rva = _RESOURCE_SECTION_RVA + len(tree) + _RESOURCE_DATA_ENTRY.size
    return tree + _RESOURCE_DATA_ENTRY.pack(data_rva, len(version), 0, 0) + version


def _versioned_pe(strings: dict[str, str] | None) -> bytes:
    """Build a PE32+ image whose one section holds a version resource."""
    section = _resource_section(_version_resource(strings))
    raw_size = -(-len(section) // _FILE_ALIGNMENT) * _FILE_ALIGNMENT
    file_header = _FILE_HEADER.pack(
        b"PE\0\0",
        _MACHINE_AMD64,
        _SECTION_COUNT,
        0,
        0,
        0,
        _OPTIONAL_HEADER_SIZE,
        _EXECUTABLE_IMAGE,
    )
    optional_header = bytearray(_OPTIONAL_HEADER_SIZE)
    struct.pack_into("<H", optional_header, 0, _PE32_PLUS_MAGIC)
    struct.pack_into(
        "<II", optional_header, _ALIGNMENTS_OFFSET, _SECTION_ALIGNMENT, _FILE_ALIGNMENT
    )
    struct.pack_into(
        "<II",
        optional_header,
        _IMAGE_SIZES_OFFSET,
        _RESOURCE_SECTION_RVA + raw_size,
        _HEADERS_SIZE,
    )
    struct.pack_into(
        "<I", optional_header, _DATA_DIRECTORY_COUNT_OFFSET, _DATA_DIRECTORY_COUNT
    )
    struct.pack_into(
        "<II",
        optional_header,
        _RESOURCE_DIRECTORY_OFFSET,
        _RESOURCE_SECTION_RVA,
        len(section),
    )
    section_header = _SECTION_HEADER.pack(
        b".rsrc",
        len(section),
        _RESOURCE_SECTION_RVA,
        raw_size,
        _HEADERS_SIZE,
        0,
        0,
        0,
        0,
        _READABLE_DATA,
    )
    headers = _DOS_HEADER + file_header + bytes(optional_header) + section_header
    return headers.ljust(_HEADERS_SIZE, b"\0") + section.ljust(raw_size, b"\0")


def _tool_image(original_filename: str) -> bytes:
    """Build an executable whose version resource records an OriginalFilename."""
    return _versioned_pe({"OriginalFilename": original_filename})


def _signatures(signatures: dict[str, Signature]) -> AbstractContextManager[Any]:
    """Replace the scan's signature lookup with wired-in answers."""
    wired = {path.casefold(): signature for path, signature in signatures.items()}

    def _signature(_context: WindowsContext, windows_path: str) -> Signature:
        """Return the signature wired for a path, or an empty one when none was."""
        return wired.get(windows_path.casefold(), Signature())

    return patch.object(WindowsContext, "signature", _signature)


def test_unsigned_binary_is_reported(tmp_path: Path) -> None:
    """An accessibility EXE with no Microsoft signature is a replacement."""
    plugin = make_plugin(AccessibilityTools, tmp_path)
    setup_filesystem(plugin, {_SETHC: b"implant"})

    with _signatures({_CATALOG_REFERENCE: _MICROSOFT}):
        findings = plugin.run()

    assert [(f.path, f.value, f.resolve_target, f.access_gained) for f in findings] == [
        (_SETHC, _UNSIGNED_EVIDENCE, _SETHC, AccessLevel.SYSTEM)
    ]


def test_foreign_signer_is_named_in_the_value(tmp_path: Path) -> None:
    """A tool another publisher verifiably signed is reported with that name."""
    plugin = make_plugin(AccessibilityTools, tmp_path)
    setup_filesystem(plugin, {_SETHC: b"vendor-tool"})
    signers = {_CATALOG_REFERENCE: _MICROSOFT, _SETHC: Signature("Example Corp")}

    with _signatures(signers):
        findings = plugin.run()

    assert [finding.value for finding in findings] == [
        "Not the Microsoft-signed original (signer: Example Corp)"
    ]


def test_signature_that_fails_verification_is_reported(tmp_path: Path) -> None:
    """A copied Microsoft signature block names no signer, so the tool is shown."""
    plugin = make_plugin(AccessibilityTools, tmp_path)
    setup_filesystem(plugin, {_SETHC: b"implant-with-copied-signature"})
    signers = {_CATALOG_REFERENCE: _MICROSOFT, _SETHC: Signature(invalid=True)}

    with _signatures(signers):
        findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (_SETHC, _UNSIGNED_EVIDENCE)
    ]


def test_signed_binary_planted_under_another_name_is_reported(
    tmp_path: Path,
) -> None:
    """A Microsoft-signed cmd.exe copied over sethc.exe is a replacement."""
    plugin = make_plugin(AccessibilityTools, tmp_path)
    setup_filesystem(plugin, {_SETHC: _tool_image("Cmd.Exe")})
    signers = {_CATALOG_REFERENCE: _MICROSOFT, _SETHC: _MICROSOFT}

    with _signatures(signers):
        findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (
            _SETHC,
            "Microsoft-signed binary planted under another name "
            "(original filename: Cmd.Exe)",
        )
    ]


def test_every_lock_screen_tool_is_inspected(tmp_path: Path) -> None:
    """All seven binaries reachable from the lock screen are checked."""
    plugin = make_plugin(AccessibilityTools, tmp_path)
    setup_filesystem(plugin, dict.fromkeys(_LOCK_SCREEN_TOOLS, b"implant"))

    with _signatures({_CATALOG_REFERENCE: _MICROSOFT}):
        findings = plugin.run()

    assert [finding.path for finding in findings] == list(_LOCK_SCREEN_TOOLS)
    assert {finding.value for finding in findings} == {_UNSIGNED_EVIDENCE}


def test_signed_original_yields_no_row(tmp_path: Path) -> None:
    """A Microsoft-signed sethc.exe that records sethc.exe as its name is original."""
    plugin = make_plugin(AccessibilityTools, tmp_path)
    setup_filesystem(plugin, {_SETHC: _tool_image("sethc.exe")})
    signers = {_CATALOG_REFERENCE: _MICROSOFT, _SETHC: _MICROSOFT}

    with _signatures(signers):
        findings = plugin.run()

    assert findings == []
    assert ledger.failures() == ()


@pytest.mark.parametrize(
    ("tool_path", "original_name"),
    [
        (rf"{_SYSTEM32}\utilman.exe", "utilman2.exe"),
        (rf"{_SYSTEM32}\Magnify.exe", "ScreenMagnifier.exe"),
        (rf"{_SYSTEM32}\Narrator.exe", "SR.exe"),
        (rf"{_SYSTEM32}\AtBroker.exe", "ATBroker.exe"),
    ],
)
def test_shipped_internal_name_yields_no_row(
    tmp_path: Path, tool_path: str, original_name: str
) -> None:
    """Each name Windows 11 records for these tools marks the shipped original."""
    plugin = make_plugin(AccessibilityTools, tmp_path)
    setup_filesystem(plugin, {tool_path: _tool_image(original_name)})
    signers = {_CATALOG_REFERENCE: _MICROSOFT, tool_path: _MICROSOFT}

    with _signatures(signers):
        findings = plugin.run()

    assert findings == []


def test_version_resource_without_original_filename_yields_no_row(
    tmp_path: Path,
) -> None:
    """A signed tool whose string table records other names leaves its name unknown."""
    plugin = make_plugin(AccessibilityTools, tmp_path)
    image = _versioned_pe({"FileDescription": "Accessibility shortcut keys"})
    setup_filesystem(plugin, {_SETHC: image})
    signers = {_CATALOG_REFERENCE: _MICROSOFT, _SETHC: _MICROSOFT}

    with _signatures(signers):
        findings = plugin.run()

    assert findings == []
    assert ledger.failures() == ()


def test_version_resource_without_string_table_yields_no_row(
    tmp_path: Path,
) -> None:
    """A signed tool whose version resource holds no strings leaves its name unknown."""
    plugin = make_plugin(AccessibilityTools, tmp_path)
    setup_filesystem(plugin, {_SETHC: _versioned_pe(None)})
    signers = {_CATALOG_REFERENCE: _MICROSOFT, _SETHC: _MICROSOFT}

    with _signatures(signers):
        findings = plugin.run()

    assert findings == []
    assert ledger.failures() == ()


def test_signed_file_holding_no_pe_yields_no_row(tmp_path: Path) -> None:
    """A signed file lief parses to nothing records no name and no failure."""
    plugin = make_plugin(AccessibilityTools, tmp_path)
    setup_filesystem(plugin, {_SETHC: b"real-sethc"})
    signers = {_CATALOG_REFERENCE: _MICROSOFT, _SETHC: _MICROSOFT}

    with _signatures(signers):
        findings = plugin.run()

    assert findings == []
    assert ledger.failures() == ()


def test_folder_named_like_a_tool_is_left_out(tmp_path: Path) -> None:
    """A folder at a tool's path is left out, so the check compares nothing."""
    plugin = make_plugin(AccessibilityTools, tmp_path)
    (tmp_path / PureWindowsPath(_SETHC)).mkdir(parents=True)

    with _signatures({}):
        findings = plugin.run()

    assert findings == []
    assert ledger.failures() == ()


def test_absent_tools_yield_no_row_and_no_failure(tmp_path: Path) -> None:
    """A collection holding none of the tools yields no row and records no loss."""
    plugin = make_plugin(AccessibilityTools, tmp_path)

    with _signatures({_CATALOG_REFERENCE: _MICROSOFT}):
        findings = plugin.run()

    assert findings == []
    assert ledger.failures() == ()


def test_catalog_less_collection_is_recorded_as_one_failure(tmp_path: Path) -> None:
    """Seven unresolvable signatures are recorded as one missing catalog store."""
    plugin = make_plugin(AccessibilityTools, tmp_path)
    setup_filesystem(plugin, dict.fromkeys(_LOCK_SCREEN_TOOLS, b"real-binary"))

    with _signatures({}):
        findings = plugin.run()

    assert findings == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact, failure.error) == (
        "accessibility_tools",
        _CATALOG_STORE,
        "no catalog signature resolves for any of winlogon.exe, cmd.exe, "
        "notepad.exe, so the check skipped the 7 accessibility binaries collected",
    )


def test_embedded_signature_alone_still_records_the_missing_catalog(
    tmp_path: Path,
) -> None:
    """kernel32.dll carries its own signature, so the missing catalog is recorded."""
    plugin = make_plugin(AccessibilityTools, tmp_path)
    setup_filesystem(plugin, {_SETHC: b"real-sethc"})

    with _signatures({rf"{_SYSTEM32}\kernel32.dll": _MICROSOFT}):
        findings = plugin.run()

    assert findings == []
    assert [failure.artifact for failure in ledger.failures()] == [_CATALOG_STORE]


def test_oversized_tool_is_recorded_unparsed(tmp_path: Path) -> None:
    """A tool past the size bound is recorded before the PE parser sees it."""
    plugin = make_plugin(AccessibilityTools, tmp_path)
    setup_filesystem(plugin, {_SETHC: b"x" * 64})
    signers = {_CATALOG_REFERENCE: _MICROSOFT, _SETHC: _MICROSOFT}

    with _signatures(signers), patch(f"{_MODULE}._MAX_TOOL_BYTES", 16):
        findings = plugin.run()

    assert findings == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact, failure.error) == (
        "accessibility_tools",
        _SETHC,
        "ValueError: file exceeds 16 bytes",
    )


def test_file_content_reaches_the_parser_as_a_stream(tmp_path: Path) -> None:
    """A tool whose bytes spell a host path is handed to the parser as content."""
    plugin = make_plugin(AccessibilityTools, tmp_path)
    decoy = tmp_path / "decoy.bin"
    decoy.write_bytes(b"MZ")
    setup_filesystem(plugin, {_SETHC: str(decoy).encode()})
    signers = {_CATALOG_REFERENCE: _MICROSOFT, _SETHC: _MICROSOFT}

    with (
        _signatures(signers),
        patch(f"{_MODULE}.lief.PE.parse", return_value=None) as parse,
    ):
        findings = plugin.run()

    assert findings == []
    (stream,) = parse.call_args.args
    assert stream.read() == str(decoy).encode()
