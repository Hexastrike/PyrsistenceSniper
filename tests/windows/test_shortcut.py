"""Tests for the MS-SHLLINK parser that names what a shortcut launches."""

from __future__ import annotations

import contextlib
import struct
import uuid
from pathlib import Path, PureWindowsPath

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.windows.shortcut import (
    ShellLink,
    describe_shortcut_entry,
    parse_shell_link,
    read_shell_link,
    resolve_shortcut_target,
)

_HEADER_SIZE = 0x4C
_HEADER_SIZE_CLSID_AND_FLAGS = struct.Struct("<I16sI")
_LINK_CLSID = uuid.UUID("00021401-0000-0000-C000-000000000046").bytes_le
_LINK_FLAGS_OFFSET = 0x14
_UINT16 = struct.Struct("<H")
_UINT32 = struct.Struct("<I")
_TERMINAL_BLOCK = b"\x00\x00\x00\x00"

_HAS_LINK_TARGET_ID_LIST = 0x0001
_HAS_LINK_INFO = 0x0002
_HAS_RELATIVE_PATH = 0x0008
_HAS_ARGUMENTS = 0x0020
_IS_UNICODE = 0x0080
_FORCE_NO_LINK_INFO = 0x0100
_HAS_EXP_STRING = 0x0200

_ID_LIST_SIZE_OFFSET = _HEADER_SIZE
_ID_LIST_SIZE_PAST_THE_END = 0xFFF0
_CUT_ID_LIST_SIZE = 0x200
_TERMINAL_ID = b"\x00\x00"
_ITEM_TYPE_OFFSET = 2
_ROOT_CLSID_OFFSET = 4
_JUNCTION_ROOT_TYPE = 0x9F
_DRIVE_TYPE = 0x2F
_JUNCTION_DRIVE_TYPE = 0xAF
_REGISTERED_FOLDER_TYPE = 0x2E
_DRIVE_ITEM_SIZE = 25
_FOLDER_TYPE = 0x31
_FILE_TYPE = 0x32
_UNICODE_FILE_TYPE = 0x36
_JUNCTION_FILE_TYPE = 0xB2
_NETWORK_TYPE = 0x40
_UNICODE_NAME_FLAG = 0x04
_ENTRY_NAME_OFFSET = 14
_ENTRY_EXTENSION_HEADER = struct.Struct("<HHI8xH")
_ENTRY_EXTENSION_SIGNATURE = 0xBEEF0004
_LONG_NAME_VERSION = 3
_FILE_REFERENCE_VERSION = 7
_WINDOWS_11_EXTENSION_VERSION = 9
_LOWEST_LONG_NAME_OFFSET = 0x14
_LOWEST_LONG_NAME_OFFSET_WITH_FILE_REFERENCE = 0x26
_WINDOWS_11_LONG_NAME_OFFSET = 0x2E
_NOTEPAD_BLOCK_SIZE = 0x48
_CONTROL_PANEL_CLSID = "21EC2020-3AEA-1069-A2DD-08002B30309D"
_DOWNLOADS_CLSID = "088E3905-0323-4B02-9826-5D99428E115F"

# Shell items Windows 11 build 26200 wrote for System32\notepad.exe and cmd.exe.
_MY_COMPUTER_ITEM = bytes.fromhex("14001f50e04fd020ea3a6910a2d808002b30309d")
_C_DRIVE_ITEM = bytes.fromhex("19002f433a5c00000000000000000000000000000000000000")
_WINDOWS_ITEM = bytes.fromhex(
    "5600310000000000755d757a300057696e646f777300400009000400efbe755cb430765d8c7b2e00"
    "00004f000000000003000000000000000000000000000000a8201d01570069006e0064006f007700"
    "730000001600"
)
_SYSTEM32_ITEM = bytes.fromhex(
    "5a003100000000006c5de438100053797374656d33320000420009000400efbe755cb430765d8c7c"
    "2e0000007800000000000300000000000000000000000000000073965b0053007900730074006500"
    "6d003300320000001800"
)
_NOTEPAD_ITEM = bytes.fromhex(
    "62003200008005006b5d944020006e6f74657061642e65786500480009000400efbe6b5d9440765d"
    "af6c2e0000003ddb1b000000010000000000f8000000000000000000fdc9c9006e006f0074006500"
    "7000610064002e0065007800650000001a00"
)
_CMD_ITEM = bytes.fromhex(
    "56003200003005006b5d87402000636d642e65786500400009000400efbe6b5d8740765db47c2e00"
    "0000d0c81b00000001000000000004010000000000000000a5d8f80063006d0064002e0065007800"
    "650000001600"
)
_SYSTEM32_ITEMS = (_MY_COMPUTER_ITEM, _C_DRIVE_ITEM, _WINDOWS_ITEM, _SYSTEM32_ITEM)

# Shell items a Windows 11 host link holds for %USERPROFILE%\tools\hayabusa\carved.csv.
_USERS_FILES_ITEM = bytes.fromhex(
    "3a001f49471a0359723fa74489c55595fe6b30ee260001002600efbe3000000020527c2a35b9dc01"
    "466cc878216add0189400033226add011400"
)
_TOOLS_DELEGATE_ITEM = bytes.fromhex(
    "7c0074001a00434653461400310000000000285d73b51000746f6f6c73000000741a595e96dfd348"
    "8d671733bcee28bac5cdfadf9f6756418947c5c76bc0b67f3c0009000400efbec45c7d5f615d9a85"
    "2e0000004c040900000014000000000000000000000000000000e888cb0074006f006f006c007300"
    "00004000"
)
_TOOLS_SHORT_NAMED_DELEGATE_ITEM = _TOOLS_DELEGATE_ITEM.replace(
    b"tools\x00", b"TOO~1\x00"
)
_HAYABUSA_ITEM = bytes.fromhex(
    "5a00310000000000615d0087100068617961627573610000420009000400efbec45c7d5f615d0087"
    "2e000000500409000000130000000000000000000000000000009a63700068006100790061006200"
    "75007300610000001800"
)
_CARVED_CSV_ITEM = bytes.fromhex(
    "60003200cec90000615d288720006361727665642e6373760000460009000400efbe615df186615d"
    "28872e000000882800000000500100000000000000000000000000001ab5f1006300610072007600"
    "650064002e0063007300760000001a00"
)

_LINK_INFO_START = _HEADER_SIZE
_LINK_INFO_HEADER = struct.Struct("<7I")
_UNICODE_LINK_INFO_HEADER = struct.Struct("<9I")
_LINK_INFO_HEADER_SIZE = 0x1C
_SHORT_LINK_INFO_SIZE = _LINK_INFO_HEADER_SIZE - 1
_LINK_INFO_UNICODE_HEADER_SIZE = 0x24
_LINK_INFO_SIZE_FIELD = 0x00
_LINK_INFO_FLAGS_FIELD = 0x08
_LOCAL_BASE_PATH_OFFSET_FIELD = 0x10
_COMMON_PATH_SUFFIX_OFFSET_FIELD = 0x18
_LOCAL_BASE_PATH_OFFSET_UNICODE_FIELD = 0x1C
_VOLUME_ID_AND_LOCAL_BASE_PATH = 0x0001
_COMMON_NETWORK_RELATIVE_LINK_AND_PATH_SUFFIX = 0x0002

_BLOCK_HEADER = struct.Struct("<2I")
_MAX_EXTRA_DATA_BLOCK_SIZE = 0xFFFF
_ENVIRONMENT_BLOCK_SIGNATURE = 0xA0000001
_ENVIRONMENT_BLOCK_SIZE = 0x0314
_OVERSIZED_ENVIRONMENT_BLOCK_SIZE = 0x0400
_PROPERTY_STORE_BLOCK_SIGNATURE = 0xA0000009
_PROPERTY_STORE_BLOCK_SIZE = 0x10
_MAX_PATH = 260


_SECOND_NAME_OFFSET = _WINDOWS_11_LONG_NAME_OFFSET + len(
    "notepad.exe\x00".encode("utf-16-le")
)
_BLOCK_HEADER_READ_AS_NAME = (
    _ENTRY_EXTENSION_HEADER.pack(
        _NOTEPAD_BLOCK_SIZE,
        _WINDOWS_11_EXTENSION_VERSION,
        _ENTRY_EXTENSION_SIGNATURE,
        0,
    )
    .decode("utf-16-le")
    .partition("\x00")[0]
)

_OVERSIZED_LINK_BYTES = 1 << 21
_LOW_FLAG_BITS = 12


def _header(flags: int) -> bytes:
    """Build a ShellLinkHeader with these LinkFlags and zero in every later field."""
    leading = _HEADER_SIZE_CLSID_AND_FLAGS.pack(_HEADER_SIZE, _LINK_CLSID, flags)
    return leading.ljust(_HEADER_SIZE, b"\x00")


def _link_info(local_base_path: str) -> bytes:
    """Build an ANSI LinkInfo structure carrying one local base path."""
    encoded = local_base_path.encode("cp1252") + b"\x00"
    suffix_offset = _LINK_INFO_HEADER_SIZE + len(encoded)
    info_size = suffix_offset + len(b"\x00")
    header = _LINK_INFO_HEADER.pack(
        info_size,
        _LINK_INFO_HEADER_SIZE,
        _VOLUME_ID_AND_LOCAL_BASE_PATH,
        0,
        _LINK_INFO_HEADER_SIZE,
        0,
        suffix_offset,
    )
    return header + encoded + b"\x00"


def _unicode_link_info(ansi_path: str, unicode_path: str) -> bytes:
    """Build a LinkInfo structure carrying its base path in ANSI and in Unicode."""
    ansi = ansi_path.encode("cp1252") + b"\x00"
    unicode = unicode_path.encode("utf-16-le") + b"\x00\x00"
    ansi_suffix_offset = _LINK_INFO_UNICODE_HEADER_SIZE + len(ansi)
    unicode_base_offset = ansi_suffix_offset + len(b"\x00")
    unicode_suffix_offset = unicode_base_offset + len(unicode)
    info_size = unicode_suffix_offset + len(b"\x00\x00")
    header = _UNICODE_LINK_INFO_HEADER.pack(
        info_size,
        _LINK_INFO_UNICODE_HEADER_SIZE,
        _VOLUME_ID_AND_LOCAL_BASE_PATH,
        0,
        _LINK_INFO_UNICODE_HEADER_SIZE,
        0,
        ansi_suffix_offset,
        unicode_base_offset,
        unicode_suffix_offset,
    )
    return header + ansi + b"\x00" + unicode + b"\x00\x00"


def _string(text: str) -> bytes:
    """Encode one Unicode StringData string behind its character count."""
    return _UINT16.pack(len(text)) + text.encode("utf-16-le")


def _environment_block(
    unicode_target: str,
    *,
    ansi_target: str | None = None,
    block_size: int = _ENVIRONMENT_BLOCK_SIZE,
) -> bytes:
    """Build an environment block, its ANSI target the Unicode one unless given."""
    ansi = unicode_target if ansi_target is None else ansi_target
    ansi_field = ansi.ljust(_MAX_PATH, "\x00").encode("cp1252")
    unicode_field = unicode_target.ljust(_MAX_PATH, "\x00").encode("utf-16-le")
    block = _BLOCK_HEADER.pack(block_size, _ENVIRONMENT_BLOCK_SIGNATURE)
    return (block + ansi_field + unicode_field).ljust(block_size, b"\x00")


def _property_store_block(block_size: int) -> bytes:
    """Build a PropertyStore block of a size, its body zero-filled."""
    block = _BLOCK_HEADER.pack(block_size, _PROPERTY_STORE_BLOCK_SIGNATURE)
    return block.ljust(block_size, b"\x00")


def _extra_data_link(*blocks: bytes) -> bytes:
    """Build a link of a HasExpString header followed by these ExtraData blocks."""
    return _header(_HAS_EXP_STRING | _IS_UNICODE) + b"".join(blocks) + _TERMINAL_BLOCK


def build_shell_link(
    *,
    local_base_path: str = "",
    relative_path: str = "",
    arguments: str = "",
    environment_target: str = "",
    id_list: bytes = b"",
    force_no_link_info: bool = False,
) -> bytes:
    """Assemble a shell link from only the sections the caller asked for."""
    flags = _IS_UNICODE
    if id_list:
        flags |= _HAS_LINK_TARGET_ID_LIST
    if local_base_path:
        flags |= _HAS_LINK_INFO
    if relative_path:
        flags |= _HAS_RELATIVE_PATH
    if arguments:
        flags |= _HAS_ARGUMENTS
    if force_no_link_info:
        flags |= _FORCE_NO_LINK_INFO
    if environment_target:
        flags |= _HAS_EXP_STRING

    link = _header(flags)
    if id_list:
        link += _UINT16.pack(len(id_list)) + id_list
    if local_base_path:
        link += _link_info(local_base_path)
    for text in (relative_path, arguments):
        if text:
            link += _string(text)
    if environment_target:
        link += _environment_block(environment_target)
    return link + _TERMINAL_BLOCK


def _patched(
    data: bytes, offset: int, field_value: int, field: struct.Struct = _UINT32
) -> bytes:
    """Return the bytes with the field at an offset overwritten, a DWORD by default."""
    patched = bytearray(data)
    field.pack_into(patched, offset, field_value)
    return bytes(patched)


def _id_list(*items: bytes) -> bytes:
    """Join shell items into an IDList that ends in its TerminalID."""
    return b"".join(items) + _TERMINAL_ID


def _root_item(clsid: str) -> bytes:
    """Build a root folder item like the My Computer one, for another class id."""
    return _MY_COMPUTER_ITEM[:_ROOT_CLSID_OFFSET] + uuid.UUID(clsid).bytes_le


def _retyped(item: bytes, item_type: int) -> bytes:
    """Return a shell item with its type byte set to another type."""
    return item[:_ITEM_TYPE_OFFSET] + bytes([item_type]) + item[_ITEM_TYPE_OFFSET + 1 :]


def _cut_item(item: bytes, size: int) -> bytes:
    """Return the first bytes of a shell item, its size field set to their count."""
    return _patched(item[:size], 0, size, _UINT16)


def _drive_item(
    name: bytes, *, item_type: int = _DRIVE_TYPE, size: int = _DRIVE_ITEM_SIZE
) -> bytes:
    """Build a drive item of My Computer laid out as Windows writes one."""
    return (_UINT16.pack(size) + bytes([item_type]) + name).ljust(size, b"\x00")


def _entry_item(
    short_name: str,
    long_name: str | None = None,
    *,
    item_type: int = _FILE_TYPE,
    version: int = _WINDOWS_11_EXTENSION_VERSION,
    name_position: int = _WINDOWS_11_LONG_NAME_OFFSET,
    name_offset: int | None = None,
    block_size: int | None = None,
    block_offset: int | None = None,
) -> bytes:
    """Build a file entry item, with a 0xBEEF0004 block when it carries a long name."""
    encoding = "utf-16-le" if item_type & _UNICODE_NAME_FLAG else "cp1252"
    head = bytes([item_type]).ljust(_ENTRY_NAME_OFFSET - _UINT16.size, b"\x00")
    head += f"{short_name}\x00".encode(encoding)
    head += b"\x00" * (len(head) % 2)
    if long_name is None:
        return _UINT16.pack(_UINT16.size + len(head)) + head
    block_at = _UINT16.size + len(head)
    name_field = f"{long_name}\x00".encode("utf-16-le")
    block = bytearray(name_position + len(name_field) + _UINT16.size)
    block[name_position : name_position + len(name_field)] = name_field
    _ENTRY_EXTENSION_HEADER.pack_into(
        block,
        0,
        len(block) if block_size is None else block_size,
        version,
        _ENTRY_EXTENSION_SIGNATURE,
        name_position if name_offset is None else name_offset,
    )
    trailing_offset = block_at if block_offset is None else block_offset
    _UINT16.pack_into(block, len(block) - _UINT16.size, trailing_offset)
    return _UINT16.pack(block_at + len(block)) + head + bytes(block)


def _folder(long_name: str) -> bytes:
    """Build a folder entry carrying this long name behind the short name X."""
    return _entry_item("X", long_name, item_type=_FOLDER_TYPE)


_NOTEPAD_ID_LIST = _id_list(*_SYSTEM32_ITEMS, _NOTEPAD_ITEM)
_CMD_ID_LIST = _id_list(*_SYSTEM32_ITEMS, _CMD_ITEM)
_CONTROL_PANEL_ID_LIST = _id_list(_root_item(_CONTROL_PANEL_CLSID))
_DOWNLOADS_ID_LIST = _id_list(
    _root_item(_DOWNLOADS_CLSID), _entry_item("PAYLOAD.EXE", "payload.exe")
)
_CARVED_CSV_ID_LIST = _id_list(
    _USERS_FILES_ITEM, _TOOLS_DELEGATE_ITEM, _HAYABUSA_ITEM, _CARVED_CSV_ITEM
)
_WEBDAV_ENTRIES = (
    _C_DRIVE_ITEM,
    _entry_item("USERS", "Users", item_type=_FOLDER_TYPE),
    _entry_item("PUBLIC", "Public", item_type=_FOLDER_TYPE),
    _entry_item("UPDATE.EXE", r"\\attacker@80\dav\update.exe"),
)
_WEBDAV_ID_LIST = _id_list(_MY_COMPUTER_ITEM, *_WEBDAV_ENTRIES)
_DEVICE_UNC_ID_LIST = _id_list(
    _MY_COMPUTER_ITEM,
    _C_DRIVE_ITEM,
    _WINDOWS_ITEM,
    _entry_item("X.EXE", r"\\?\UNC\srv\share\x.exe"),
)

_MALFORMED_ENVIRONMENT_BLOCKS = [
    pytest.param(
        _BLOCK_HEADER.pack(_BLOCK_HEADER.size, _ENVIRONMENT_BLOCK_SIGNATURE),
        id="header_only",
    ),
    pytest.param(
        _environment_block(
            r"%windir%\system32\mspaint.exe",
            block_size=_OVERSIZED_ENVIRONMENT_BLOCK_SIZE,
        ),
        id="oversized",
    ),
    pytest.param(
        _environment_block(
            r"%windir%\system32\mspaint.exe", ansi_target="A" * _MAX_PATH
        ),
        id="ansi_target_unterminated",
    ),
    pytest.param(
        _environment_block(
            "A" * _MAX_PATH, ansi_target=r"%windir%\system32\mspaint.exe"
        ),
        id="unicode_target_unterminated",
    ),
]


def test_link_info_alone_names_its_base_path() -> None:
    """With no IDList and no environment target, LinkInfo names the target."""
    payload = r"C:\Users\bob\AppData\Local\Temp\svchost.exe"

    link = parse_shell_link(build_shell_link(local_base_path=payload))

    assert link.local_base_path == payload
    assert link.target_path(PureWindowsPath("Startup")) == payload


def test_relative_path_resolves_against_the_shortcut_folder() -> None:
    """A link carrying only RELATIVE_PATH names the file it reaches from its folder."""
    link = parse_shell_link(
        build_shell_link(
            relative_path=r"..\..\Windows\System32"
            r"\WindowsPowerShell\v1.0\powershell.exe",
            arguments=r"-ExecutionPolicy Bypass -File C:\evil.ps1",
        )
    )

    assert (
        link.target_path(PureWindowsPath(r"ProgramData\Startup"))
        == r"Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    )
    assert link.arguments == r"-ExecutionPolicy Bypass -File C:\evil.ps1"


def test_relative_path_climbing_past_the_root_stops_there() -> None:
    """A parent step at the drive root stays there, as Windows resolves paths."""
    link = parse_shell_link(build_shell_link(relative_path=r"..\..\..\..\evil.exe"))

    assert link.target_path(PureWindowsPath("Startup")) == "evil.exe"


@pytest.mark.parametrize(
    "relative_path",
    [
        pytest.param(r"..\..\..\evil.exe", id="climb"),
        pytest.param(r"\Tools\..\..\evil.exe", id="rooted_climb"),
    ],
)
def test_relative_climb_keeps_the_drive_of_an_anchored_folder(
    relative_path: str,
) -> None:
    """A climb stops at the drive root of an anchored folder, as PathCombineW does."""
    link = ShellLink(relative_path=relative_path)

    assert link.target_path(PureWindowsPath(r"C:\Startup")) == r"C:\evil.exe"


@pytest.mark.parametrize(
    ("relative_path", "named"),
    [
        pytest.param(
            r"\\?\C:\..\..\Windows\x.exe",
            r"\\?\C:\Windows\x.exe",
            id="win32_file_namespace",
        ),
        pytest.param(
            r"\\.\C:\..\..\b.exe", r"\\.\C:\b.exe", id="win32_device_namespace"
        ),
    ],
)
def test_relative_climb_stops_at_the_drive_of_a_device_path(
    relative_path: str, named: str
) -> None:
    """A climb in a device-prefixed RelativePath stops at the drive the prefix names."""
    link = ShellLink(relative_path=relative_path)

    assert link.target_path(PureWindowsPath("Startup")) == named


def test_relative_component_holding_a_colon_stays_below_the_folder() -> None:
    """A later component spelled like a drive names a stream below the link's folder."""
    link = ShellLink(relative_path=r"Tools\a:b.exe")

    assert (
        link.target_path(PureWindowsPath(r"C:\Startup")) == r"C:\Startup\Tools\a:b.exe"
    )


def test_environment_block_target_is_used_when_link_info_is_absent() -> None:
    """A shortcut whose target hides behind %windir% still names its binary."""
    link = parse_shell_link(
        build_shell_link(environment_target=r"%windir%\system32\mstsc.exe")
    )

    assert (
        link.target_path(PureWindowsPath("Startup")) == r"%windir%\system32\mstsc.exe"
    )


def test_environment_block_without_has_exp_string_names_no_target() -> None:
    """Windows reads the environment target only under the HasExpString flag."""
    link = parse_shell_link(
        _header(_IS_UNICODE)
        + _environment_block(r"%windir%\system32\mstsc.exe")
        + _TERMINAL_BLOCK
    )

    assert link.environment_target == ""
    assert link.target_path(PureWindowsPath("Startup")) == ""


def test_environment_target_outranks_link_info_without_an_id_list() -> None:
    """A link without an IDList launches its environment target over LinkInfo."""
    link = parse_shell_link(
        build_shell_link(
            local_base_path=r"C:\Windows\System32\cmd.exe",
            environment_target=r"%windir%\system32\mstsc.exe",
        )
    )

    assert link.local_base_path == r"C:\Windows\System32\cmd.exe"
    assert (
        link.target_path(PureWindowsPath("Startup")) == r"%windir%\system32\mstsc.exe"
    )


def test_link_info_stands_in_for_an_id_list_of_a_known_folder() -> None:
    """LinkInfo outranks the environment target beside an IDList of a known folder."""
    link = parse_shell_link(
        build_shell_link(
            local_base_path=r"C:\Windows\System32\cmd.exe",
            environment_target=r"%windir%\system32\mstsc.exe",
            id_list=_DOWNLOADS_ID_LIST,
        )
    )

    assert link.id_list_path == ""
    assert (
        link.target_path(PureWindowsPath("Startup")) == r"C:\Windows\System32\cmd.exe"
    )


@pytest.mark.parametrize(
    "link_bytes",
    [
        pytest.param(
            build_shell_link(
                id_list=_NOTEPAD_ID_LIST, local_base_path=r"C:\Windows\System32\cmd.exe"
            ),
            id="beside_link_info",
        ),
        pytest.param(
            build_shell_link(
                id_list=_NOTEPAD_ID_LIST,
                environment_target=r"%windir%\system32\mspaint.exe",
            ),
            id="beside_an_environment_target",
        ),
        pytest.param(
            build_shell_link(
                id_list=_NOTEPAD_ID_LIST,
                local_base_path=r"C:\Windows\System32\notepad.exe",
                environment_target=r"%windir%\system32\mspaint.exe",
                force_no_link_info=True,
            ),
            id="beside_barred_link_info_and_an_environment_target",
        ),
    ],
)
def test_id_list_drive_path_outranks_link_info_and_the_environment_target(
    link_bytes: bytes,
) -> None:
    """The file a Windows-written IDList names is the target, as Windows launches it."""
    link = parse_shell_link(link_bytes)

    assert link.id_list_path == r"C:\Windows\System32\notepad.exe"
    assert (
        link.target_path(PureWindowsPath("Startup"))
        == r"C:\Windows\System32\notepad.exe"
    )


@pytest.mark.parametrize(
    ("id_list", "named"),
    [
        pytest.param(
            _CMD_ID_LIST, r"C:\Windows\System32\cmd.exe", id="windows_written"
        ),
        pytest.param(
            _id_list(
                _MY_COMPUTER_ITEM,
                _drive_item(b"D:\\"),
                _WINDOWS_ITEM,
                _SYSTEM32_ITEM,
                _NOTEPAD_ITEM,
            ),
            r"D:\Windows\System32\notepad.exe",
            id="other_drive",
        ),
        pytest.param(
            _id_list(_MY_COMPUTER_ITEM, _drive_item(b"C:"), *_SYSTEM32_ITEMS[2:]),
            r"C:\Windows\System32",
            id="drive_name_without_its_separator",
        ),
        pytest.param(
            _id_list(
                _MY_COMPUTER_ITEM,
                _drive_item(b"C:\\", item_type=_JUNCTION_DRIVE_TYPE),
                *_SYSTEM32_ITEMS[2:],
                _NOTEPAD_ITEM,
            ),
            r"C:\Windows\System32\notepad.exe",
            id="junction_drive",
        ),
        pytest.param(
            _id_list(*_SYSTEM32_ITEMS, _retyped(_NOTEPAD_ITEM, _JUNCTION_FILE_TYPE)),
            r"C:\Windows\System32\notepad.exe",
            id="junction_entry",
        ),
        pytest.param(_id_list(_MY_COMPUTER_ITEM, _C_DRIVE_ITEM), "C:\\", id="drive"),
        pytest.param(
            _id_list(*_SYSTEM32_ITEMS, _entry_item("CALC.EXE", "")),
            r"C:\Windows\System32",
            id="empty_long_name",
        ),
        pytest.param(
            _id_list(
                *_SYSTEM32_ITEMS,
                _entry_item("..", "..", item_type=_FOLDER_TYPE),
                _NOTEPAD_ITEM,
            ),
            r"C:\Windows\notepad.exe",
            id="parent_step",
        ),
        pytest.param(
            _id_list(
                _MY_COMPUTER_ITEM,
                _C_DRIVE_ITEM,
                _entry_item("..", "..", item_type=_FOLDER_TYPE),
                _NOTEPAD_ITEM,
            ),
            r"C:\notepad.exe",
            id="parent_step_at_the_drive_root",
        ),
    ],
)
def test_id_list_of_my_computer_and_a_drive_names_its_path(
    id_list: bytes, named: str
) -> None:
    """The names of a drive item and its file entries spell the path Windows names."""
    link = parse_shell_link(build_shell_link(id_list=id_list))

    assert link.id_list_path == named


@pytest.mark.parametrize(
    ("entries", "named"),
    [
        pytest.param(
            _WEBDAV_ENTRIES,
            r"\\attacker@80\dav\update.exe",
            id="share_replacing_the_path",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _WINDOWS_ITEM,
                _entry_item("X", r"C:\Temp", item_type=_FOLDER_TYPE),
                _entry_item("X", "..", item_type=_FOLDER_TYPE),
                _entry_item("X.EXE", "x.exe"),
            ),
            r"C:\x.exe",
            id="parent_step_from_a_replacing_path",
        ),
        pytest.param(
            (_C_DRIVE_ITEM, _WINDOWS_ITEM, _entry_item("X.EXE", r"\\?\C:\x.exe")),
            r"C:\x.exe",
            id="device_prefix_dropped",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _WINDOWS_ITEM,
                _entry_item("X.EXE", r"\\?\UNC\srv\share\x.exe"),
            ),
            r"\\srv\share\x.exe",
            id="device_unc_prefix_naming_a_share",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _WINDOWS_ITEM,
                _entry_item("X.EXE", r"\\?\unc\srv\share\x.exe"),
            ),
            r"\\srv\share\x.exe",
            id="lower_case_device_unc_prefix_naming_a_share",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _entry_item("X", r"\\?\UNC\srv\share\a", item_type=_FOLDER_TYPE),
                _entry_item("X", "..", item_type=_FOLDER_TYPE),
                _entry_item("X", "..", item_type=_FOLDER_TYPE),
                _entry_item("X.EXE", "x.exe"),
            ),
            r"\\srv\x.exe",
            id="parent_steps_below_a_device_unc_share",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _entry_item("X", r"\\.\C:\a", item_type=_FOLDER_TYPE),
                _entry_item("X", "..", item_type=_FOLDER_TYPE),
                _entry_item("X", "..", item_type=_FOLDER_TYPE),
                _entry_item("X.EXE", "x.exe"),
            ),
            r"\x.exe",
            id="parent_steps_past_every_name_below_a_double_backslash",
        ),
        pytest.param(
            (_C_DRIVE_ITEM, _WINDOWS_ITEM, _entry_item("X.EXE", r"E:\x.exe")),
            r"E:\x.exe",
            id="drive_path_replacing_the_path",
        ),
        pytest.param(
            (_C_DRIVE_ITEM, _WINDOWS_ITEM, _entry_item("X.EXE", "C:x.exe")),
            "C:x.exe",
            id="drive_relative_name_replacing_the_path",
        ),
        pytest.param(
            (_C_DRIVE_ITEM, _WINDOWS_ITEM, _entry_item("X.EXE", "a:b.exe")),
            "a:b.exe",
            id="letter_and_colon_replacing_the_path",
        ),
        pytest.param(
            (_C_DRIVE_ITEM, _WINDOWS_ITEM, _entry_item("X.EXE", "1:x.exe")),
            r"C:\Windows\1:x.exe",
            id="digit_and_colon_appended",
        ),
        pytest.param(
            (_C_DRIVE_ITEM, _WINDOWS_ITEM, _entry_item("X.EXE", "?:x.exe")),
            r"C:\Windows\?:x.exe",
            id="question_mark_and_colon_appended",
        ),
        pytest.param(
            (_C_DRIVE_ITEM, _WINDOWS_ITEM, _entry_item("X.EXE", "//srv/share/x.exe")),
            r"C:\Windows\//srv/share/x.exe",
            id="forward_slashes_appended",
        ),
        pytest.param(
            (*_SYSTEM32_ITEMS[1:], _entry_item("X.EXE", r"\Temp\evil.exe")),
            r"C:\Windows\System32\Temp\evil.exe",
            id="leading_backslash_appended",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _entry_item("WINDOWS", "Windows\\", item_type=_FOLDER_TYPE),
                _SYSTEM32_ITEM,
                _NOTEPAD_ITEM,
            ),
            r"C:\Windows\System32\notepad.exe",
            id="trailing_backslash_counted_once",
        ),
        pytest.param(
            (
                *_SYSTEM32_ITEMS[1:],
                _entry_item(".", ".", item_type=_FOLDER_TYPE),
                _NOTEPAD_ITEM,
            ),
            r"C:\Windows\System32\notepad.exe",
            id="current_folder_step",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _entry_item("X", r"\\srv\share\a", item_type=_FOLDER_TYPE),
                _entry_item("X", "..", item_type=_FOLDER_TYPE),
                _entry_item("X", "..", item_type=_FOLDER_TYPE),
                _entry_item("X.EXE", "x.exe"),
            ),
            r"\\srv\x.exe",
            id="parent_steps_below_a_share",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _folder(r"\\srv\share\..\..\b"),
                _entry_item("X.EXE", "x.exe"),
            ),
            r"\\b\x.exe",
            id="parent_steps_inside_a_share_name_halting_at_the_share",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _folder(r"\\?\UNC\srv\..\x"),
                _entry_item("X.EXE", "x.exe"),
            ),
            r"\\x\x.exe",
            id="parent_step_inside_a_device_unc_name_halting_at_the_share",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _folder("\\\\\\srv\\a"),
                _folder(".."),
                _folder(".."),
                _entry_item("X.EXE", "x.exe"),
            ),
            r"\\x.exe",
            id="parent_steps_below_an_empty_first_name",
        ),
        pytest.param(
            (_C_DRIVE_ITEM, _folder("\\\\\\srv\\a"), _entry_item("X.EXE", "x.exe")),
            "\\\\\\srv\\a\\x.exe",
            id="three_leading_backslashes_kept",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _WINDOWS_ITEM,
                _entry_item("X.EXE", r"\\?\GLOBALROOT\Device\HarddiskVolume3\x.exe"),
            ),
            r"\\?\GLOBALROOT\Device\HarddiskVolume3\x.exe",
            id="device_path_of_a_device_object_kept",
        ),
        pytest.param(
            (_C_DRIVE_ITEM, _WINDOWS_ITEM, _entry_item("X.EXE", r"\\?\foo\x.exe")),
            r"\\?\foo\x.exe",
            id="device_path_of_a_plain_name_kept",
        ),
        pytest.param(
            (_C_DRIVE_ITEM, _folder("\\\\?\\"), _entry_item("X.EXE", "x.exe")),
            r"\\?\x.exe",
            id="device_prefix_alone_kept",
        ),
        pytest.param(
            (_C_DRIVE_ITEM, _folder(r"\\?\UNC"), _entry_item("X.EXE", "x.exe")),
            r"\\x.exe",
            id="device_unc_prefix_completed_by_the_next_name",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _folder(r"\\?\UNC/srv/share"),
                _entry_item("X.EXE", "x.exe"),
            ),
            r"\\?\UNC/srv/share\x.exe",
            id="device_unc_prefix_with_forward_slashes_kept",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _folder(r"\\?\C:\a\..\..\b"),
                _entry_item("X.EXE", "x.exe"),
            ),
            r"C:\b\x.exe",
            id="parent_steps_inside_a_device_drive_name_halting_at_the_drive",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _folder("\\\\?"),
                _folder("UNC"),
                _folder("srv"),
                _entry_item("X.EXE", "x.exe"),
            ),
            r"C:\?\UNC\srv\x.exe",
            id="device_prefix_without_its_backslash_appended",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _folder(r"\\?\foo"),
                _folder(".."),
                _entry_item("X.EXE", "x.exe"),
            ),
            r"\\?\x.exe",
            id="parent_step_below_a_device_name",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _folder(r"\\?\Volume{12345678-1234-1234-1234-123456789abc}"),
                _folder(".."),
                _entry_item("X.EXE", "x.exe"),
            ),
            r"\\?\Volume{12345678-1234-1234-1234-123456789abc}\x.exe",
            id="parent_step_halting_at_a_volume_root",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _folder(r"\\srv"),
                _folder(".."),
                _entry_item("X.EXE", "x.exe"),
            ),
            r"\x.exe",
            id="parent_step_past_a_lone_server_name",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _folder(r"\\srv"),
                _folder(".."),
                _folder(".."),
                _entry_item("X.EXE", "x.exe"),
            ),
            r"\x.exe",
            id="parent_step_halting_at_a_backslash_root",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _folder("\\\\"),
                _folder(".."),
                _entry_item("X.EXE", "x.exe"),
            ),
            r"\\x.exe",
            id="parent_step_halting_at_a_bare_double_backslash",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _WINDOWS_ITEM,
                _folder(r"\\a\.."),
                _entry_item("X.EXE", "x.exe"),
            ),
            r"\x.exe",
            id="parent_step_inside_a_lone_server_name",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _WINDOWS_ITEM,
                _folder("\u00e9:\\x"),
                _entry_item("X.EXE", "x.exe"),
            ),
            "\u00e9:\\x\\x.exe",
            id="latin_1_letter_and_colon_replacing_the_path",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _WINDOWS_ITEM,
                _folder("\u00aa:\\x"),
                _entry_item("X.EXE", "x.exe"),
            ),
            "C:\\Windows\\\u00aa:\\x\\x.exe",
            id="ordinal_indicator_and_colon_appended",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _WINDOWS_ITEM,
                _folder(r"C:a\..\.."),
                _entry_item("X.EXE", "x.exe"),
            ),
            r"\x.exe",
            id="parent_steps_past_a_drive_relative_name",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _WINDOWS_ITEM,
                _folder("C:.."),
                _entry_item("X.EXE", "x.exe"),
            ),
            r"C:\x.exe",
            id="dots_after_a_drive_colon_naming_its_root",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _WINDOWS_ITEM,
                _folder("a."),
                _entry_item("X.EXE", "x.exe"),
            ),
            r"C:\Windows\a\x.exe",
            id="trailing_dot_dropped",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _WINDOWS_ITEM,
                _folder("..."),
                _entry_item("X.EXE", "x.exe"),
            ),
            r"C:\Windows\x.exe",
            id="name_of_three_dots_dropped",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _WINDOWS_ITEM,
                _folder("a*.."),
                _entry_item("X.EXE", "x.exe"),
            ),
            r"C:\Windows\a*.\x.exe",
            id="one_dot_kept_after_an_asterisk",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _WINDOWS_ITEM,
                _folder("a\\\\b"),
                _entry_item("X.EXE", "x.exe"),
            ),
            r"C:\Windows\a\\b\x.exe",
            id="doubled_backslash_kept",
        ),
        pytest.param(
            (
                _C_DRIVE_ITEM,
                _WINDOWS_ITEM,
                _folder("\\"),
                _entry_item("X.EXE", "x.exe"),
            ),
            r"C:\Windows\x.exe",
            id="lone_backslash_adding_nothing",
        ),
    ],
)
def test_entry_names_combine_one_at_a_time_as_windows_combines_them(
    entries: tuple[bytes, ...], named: str
) -> None:
    """Each entry name is appended or replaces the path, as PathAppendW combines it."""
    link = parse_shell_link(
        build_shell_link(id_list=_id_list(_MY_COMPUTER_ITEM, *entries))
    )

    assert link.id_list_path == named


@pytest.mark.parametrize(
    ("names", "named"),
    [
        pytest.param(
            ("a" * 248,), "C:\\Windows\\" + "a" * 248, id="path_of_259_characters"
        ),
        pytest.param(
            ("a" * 249,), "C:\\Windows\\" + "a" * 249, id="path_of_260_characters"
        ),
        pytest.param(
            ("a" * 247 + "\\..",), r"C:\Windows", id="climb_back_below_max_path"
        ),
        pytest.param(
            ("a" * 248 + "\\..",), r"C:\Windows", id="climb_after_reaching_max_path"
        ),
        pytest.param(("C:" + "y" * 254,), "C:" + "y" * 254, id="drive_relative_of_256"),
        pytest.param(("C:" + "y" * 255,), "C:" + "y" * 255, id="drive_relative_of_257"),
        pytest.param(
            ("a" * 249, r"C:\Temp", "x.exe"),
            r"C:\Temp\x.exe",
            id="drive_path_after_max_path",
        ),
        pytest.param(
            ("a" * 249, r"\\?\C:\Temp", "x.exe"),
            r"C:\Temp\x.exe",
            id="device_drive_path_after_max_path",
        ),
        pytest.param(
            ("a" * 249, "C:x.exe"), "C:x.exe", id="drive_relative_name_after_max_path"
        ),
        pytest.param(
            ("a" * 249, r"\\srv\s", "x.exe"),
            r"\\srv\s\x.exe",
            id="share_after_max_path",
        ),
        pytest.param(
            ("a" * 249, "..", "x.exe"),
            r"C:\Windows\x.exe",
            id="climb_entry_after_max_path",
        ),
        pytest.param(
            ("a" * 249, "..", "..", "x.exe"),
            r"C:\x.exe",
            id="two_climb_entries_after_max_path",
        ),
        pytest.param(
            ("a" * 249, "x.exe."),
            "C:\\Windows\\" + "a" * 249 + "\\x.exe",
            id="trailing_dot_after_max_path",
        ),
        pytest.param(
            ("a" * 249, "...", "x.exe"),
            "C:\\Windows\\" + "a" * 249 + "\\x.exe",
            id="three_dots_after_max_path",
        ),
        pytest.param(
            ("a" * 249, "\\", "x.exe"),
            "C:\\Windows\\" + "a" * 249 + "\\x.exe",
            id="lone_backslash_after_max_path",
        ),
    ],
)
def test_path_past_max_path_keeps_its_long_names_over_link_info(
    names: tuple[str, ...], named: str
) -> None:
    """Names past a failed PathAppendW keep combining unbounded, outranking LinkInfo."""
    link = parse_shell_link(
        build_shell_link(
            id_list=_id_list(
                _MY_COMPUTER_ITEM,
                _C_DRIVE_ITEM,
                _WINDOWS_ITEM,
                *(_folder(name) for name in names),
            ),
            local_base_path=r"C:\Windows\System32\cmd.exe",
        )
    )

    assert link.id_list_path == named
    assert link.target_path(PureWindowsPath("Startup")) == named


@pytest.mark.parametrize(
    "id_list",
    [
        pytest.param(_WEBDAV_ID_LIST, id="webdav_name"),
        pytest.param(_DEVICE_UNC_ID_LIST, id="device_unc_name"),
        pytest.param(
            _id_list(
                _MY_COMPUTER_ITEM,
                _C_DRIVE_ITEM,
                _folder(r"\\?\UNC"),
                _entry_item("X.EXE", "x.exe"),
            ),
            id="device_unc_prefix_completed_by_the_next_name",
        ),
    ],
)
def test_entry_name_of_a_share_resolves_to_no_image_path(
    tmp_path: Path, id_list: bytes
) -> None:
    """An entry name of a share launches a file off the host, which the image lacks."""
    shortcut = tmp_path / "updater.lnk"
    shortcut.write_bytes(
        build_shell_link(
            id_list=id_list, local_base_path=r"C:\Windows\System32\cmd.exe"
        )
    )

    resolved = resolve_shortcut_target(
        "startup_folder", shortcut, r"ProgramData\Startup\updater.lnk", ""
    )

    assert resolved == ("", "")


@pytest.mark.parametrize(
    ("id_list", "named"),
    [
        pytest.param(
            _CARVED_CSV_ID_LIST,
            r"%USERPROFILE%\tools\hayabusa\carved.csv",
            id="windows_written",
        ),
        pytest.param(
            _id_list(
                _USERS_FILES_ITEM,
                _TOOLS_SHORT_NAMED_DELEGATE_ITEM,
                _HAYABUSA_ITEM,
                _CARVED_CSV_ITEM,
            ),
            r"%USERPROFILE%\tools\hayabusa\carved.csv",
            id="delegate_long_name_over_its_short_name",
        ),
        pytest.param(
            _id_list(_USERS_FILES_ITEM, _HAYABUSA_ITEM),
            r"%USERPROFILE%\hayabusa",
            id="plain_entry_below_the_root",
        ),
        pytest.param(_id_list(_USERS_FILES_ITEM), "%USERPROFILE%", id="root_alone"),
        pytest.param(
            _id_list(
                _USERS_FILES_ITEM,
                _entry_item("X", "..", item_type=_FOLDER_TYPE),
                _CARVED_CSV_ITEM,
            ),
            r"%USERPROFILE%\..\carved.csv",
            id="climb_past_the_root_kept",
        ),
        pytest.param(
            _id_list(_USERS_FILES_ITEM, _folder(r"\\?\C:\Tools"), _CARVED_CSV_ITEM),
            r"C:\Tools\carved.csv",
            id="device_drive_name_replacing_the_profile",
        ),
        pytest.param(
            _id_list(_USERS_FILES_ITEM, _folder("."), _CARVED_CSV_ITEM),
            r"%USERPROFILE%\carved.csv",
            id="current_folder_step_below_the_root",
        ),
        pytest.param(
            _id_list(
                _USERS_FILES_ITEM,
                _TOOLS_DELEGATE_ITEM,
                _folder("Desktop"),
                _folder("x.exe."),
            ),
            r"%USERPROFILE%\tools\Desktop\x.exe",
            id="trailing_dot_dropped",
        ),
        pytest.param(
            _id_list(
                _USERS_FILES_ITEM,
                _TOOLS_DELEGATE_ITEM,
                _folder("..."),
                _folder("x.exe"),
            ),
            r"%USERPROFILE%\tools\x.exe",
            id="name_of_three_dots_dropped",
        ),
        pytest.param(
            _id_list(
                _USERS_FILES_ITEM, _TOOLS_DELEGATE_ITEM, _folder("a."), _folder("x.exe")
            ),
            r"%USERPROFILE%\tools\a\x.exe",
            id="trailing_dot_of_a_folder_dropped",
        ),
        pytest.param(
            _id_list(
                _USERS_FILES_ITEM,
                _TOOLS_DELEGATE_ITEM,
                _folder("a\\\\b"),
                _folder("x.exe"),
            ),
            r"%USERPROFILE%\tools\a\\b\x.exe",
            id="doubled_backslash_kept",
        ),
        pytest.param(
            _id_list(
                _USERS_FILES_ITEM,
                _TOOLS_DELEGATE_ITEM,
                _folder("a*.."),
                _folder("x.exe"),
            ),
            r"%USERPROFILE%\tools\a*.\x.exe",
            id="star_and_dot_kept",
        ),
        pytest.param(
            _id_list(
                _USERS_FILES_ITEM,
                _TOOLS_DELEGATE_ITEM,
                _folder(".."),
                _folder(".."),
                _folder("Windows"),
                _folder("x.exe"),
            ),
            r"%USERPROFILE%\..\Windows\x.exe",
            id="climb_past_a_folder_and_the_root",
        ),
        pytest.param(
            _id_list(
                _USERS_FILES_ITEM,
                _TOOLS_DELEGATE_ITEM,
                _folder("a\\..\\..\\b"),
                _folder("x.exe"),
            ),
            r"%USERPROFILE%\b\x.exe",
            id="climbs_inside_one_name",
        ),
    ],
)
def test_profile_id_list_names_its_path_over_link_info(
    id_list: bytes, named: str
) -> None:
    """An IDList rooted at the profile names its file there, outranking LinkInfo."""
    link = parse_shell_link(
        build_shell_link(
            id_list=id_list, local_base_path=r"C:\Windows\System32\cmd.exe"
        )
    )

    assert link.id_list_path == named
    assert link.target_path(PureWindowsPath("Startup")) == named


@pytest.mark.parametrize(
    ("id_list", "username", "target"),
    [
        pytest.param(
            _CARVED_CSV_ID_LIST,
            "bob",
            r"Users\bob\tools\hayabusa\carved.csv",
            id="owner_known",
        ),
        pytest.param(
            _CARVED_CSV_ID_LIST,
            "",
            r"%USERPROFILE%\tools\hayabusa\carved.csv",
            id="owner_unknown",
        ),
        pytest.param(
            _id_list(
                _USERS_FILES_ITEM,
                _entry_item("X", "..", item_type=_FOLDER_TYPE),
                _CARVED_CSV_ITEM,
            ),
            "bob",
            r"Users\carved.csv",
            id="climb_past_the_profile",
        ),
        pytest.param(
            _id_list(
                _USERS_FILES_ITEM,
                _entry_item("X", "..", item_type=_FOLDER_TYPE),
                _entry_item("X", "..", item_type=_FOLDER_TYPE),
                _CARVED_CSV_ITEM,
            ),
            "bob",
            "carved.csv",
            id="climb_past_the_users_folder",
        ),
        pytest.param(
            _id_list(
                _USERS_FILES_ITEM,
                _entry_item("X", "%windir%", item_type=_FOLDER_TYPE),
                _CARVED_CSV_ITEM,
            ),
            "bob",
            r"Users\bob\%windir%\carved.csv",
            id="variable_in_a_name_kept_literal",
        ),
    ],
)
def test_profile_root_is_expanded_for_the_owning_user(
    tmp_path: Path, id_list: bytes, username: str, target: str
) -> None:
    """The profile root alone expands to the owner's folder, its names kept literal."""
    shortcut = tmp_path / "updater.lnk"
    shortcut.write_bytes(
        build_shell_link(
            id_list=id_list, local_base_path=r"C:\Windows\System32\cmd.exe"
        )
    )

    resolved = resolve_shortcut_target(
        "startup_folder", shortcut, r"ProgramData\Startup\updater.lnk", username
    )

    assert resolved == (target, "")


@pytest.mark.parametrize(
    "id_list",
    [
        pytest.param(_CONTROL_PANEL_ID_LIST, id="control_panel_root"),
        pytest.param(
            _id_list(*_SYSTEM32_ITEMS, _TOOLS_DELEGATE_ITEM),
            id="delegate_item_below_a_drive",
        ),
        pytest.param(
            _id_list(_USERS_FILES_ITEM, _retyped(_TOOLS_DELEGATE_ITEM, _NETWORK_TYPE)),
            id="delegate_signature_on_another_type",
        ),
        pytest.param(
            _id_list(_USERS_FILES_ITEM, _retyped(_HAYABUSA_ITEM, _NETWORK_TYPE)),
            id="network_item_below_the_profile",
        ),
        pytest.param(
            _id_list(
                _root_item(_CONTROL_PANEL_CLSID), *_SYSTEM32_ITEMS[1:], _NOTEPAD_ITEM
            ),
            id="drive_below_another_root",
        ),
        pytest.param(_id_list(_MY_COMPUTER_ITEM), id="my_computer_alone"),
        pytest.param(_TERMINAL_ID, id="terminal_id_alone"),
        pytest.param(
            _id_list(
                _retyped(_MY_COMPUTER_ITEM, _JUNCTION_ROOT_TYPE),
                *_SYSTEM32_ITEMS[1:],
                _NOTEPAD_ITEM,
            ),
            id="root_of_another_type",
        ),
        pytest.param(
            _id_list(
                _MY_COMPUTER_ITEM,
                _drive_item(b"C:\\", item_type=_REGISTERED_FOLDER_TYPE),
                _WINDOWS_ITEM,
            ),
            id="registered_folder_of_my_computer",
        ),
        pytest.param(
            _id_list(
                _MY_COMPUTER_ITEM,
                _drive_item(b"C:\\", size=_DRIVE_ITEM_SIZE - 1),
                _WINDOWS_ITEM,
            ),
            id="drive_item_below_its_size",
        ),
        pytest.param(
            _id_list(_MY_COMPUTER_ITEM, _drive_item(b"C:\\a"), _WINDOWS_ITEM),
            id="drive_name_of_four_characters",
        ),
        pytest.param(
            _id_list(*_SYSTEM32_ITEMS, _retyped(_NOTEPAD_ITEM, _NETWORK_TYPE)),
            id="network_item_below_the_drive",
        ),
        pytest.param(
            _id_list(*_SYSTEM32_ITEMS, _MY_COMPUTER_ITEM), id="root_below_an_entry"
        ),
        pytest.param(
            _id_list(
                *_SYSTEM32_ITEMS,
                _cut_item(_NOTEPAD_ITEM, _ENTRY_NAME_OFFSET + len("notepad.exe")),
            ),
            id="entry_name_without_a_nul",
        ),
        pytest.param(
            _id_list(*_SYSTEM32_ITEMS, _cut_item(_NOTEPAD_ITEM, _ENTRY_NAME_OFFSET)),
            id="entry_without_a_name",
        ),
        pytest.param(
            _id_list(*_SYSTEM32_ITEMS, _UINT16.pack(1)), id="item_of_one_byte"
        ),
        pytest.param(
            _id_list(
                *_SYSTEM32_ITEMS,
                _patched(
                    _NOTEPAD_ITEM,
                    0,
                    len(_NOTEPAD_ITEM) + len(_TERMINAL_ID) + 1,
                    _UINT16,
                ),
            ),
            id="item_past_the_id_list",
        ),
        pytest.param(b"".join((*_SYSTEM32_ITEMS, _NOTEPAD_ITEM)), id="no_terminal_id"),
    ],
)
def test_id_list_of_another_shape_names_no_path(id_list: bytes) -> None:
    """An IDList of any other shape names no path, leaving LinkInfo the target."""
    link = parse_shell_link(
        build_shell_link(
            id_list=id_list, local_base_path=r"C:\Windows\System32\cmd.exe"
        )
    )

    assert link.id_list_path == ""
    assert (
        link.target_path(PureWindowsPath("Startup")) == r"C:\Windows\System32\cmd.exe"
    )


@pytest.mark.parametrize(
    ("entry", "name"),
    [
        pytest.param(
            _entry_item("CALC.EXE", "notepad.exe"),
            "notepad.exe",
            id="long_name_over_short_name",
        ),
        pytest.param(
            _entry_item(
                "CALC.EXE",
                "notepad.exe\x00write.exe",
                name_offset=_SECOND_NAME_OFFSET,
            ),
            "write.exe",
            id="long_name_where_its_offset_points",
        ),
        pytest.param(
            _entry_item("CALC.EXE", "notepad.exe", version=_LONG_NAME_VERSION - 1),
            "CALC.EXE",
            id="version_before_long_names",
        ),
        pytest.param(
            _entry_item(
                "CALC.EXE",
                "notepad.exe",
                version=_LONG_NAME_VERSION,
                name_position=_LOWEST_LONG_NAME_OFFSET,
            ),
            "notepad.exe",
            id="lowest_offset_of_version_3",
        ),
        pytest.param(
            _entry_item(
                "CALC.EXE",
                "notepad.exe",
                version=_LONG_NAME_VERSION,
                name_position=_LOWEST_LONG_NAME_OFFSET - _UINT16.size,
            ),
            "CALC.EXE",
            id="below_the_lowest_offset_of_version_3",
        ),
        pytest.param(
            _entry_item(
                "CALC.EXE",
                "notepad.exe",
                version=_FILE_REFERENCE_VERSION,
                name_position=_LOWEST_LONG_NAME_OFFSET_WITH_FILE_REFERENCE,
            ),
            "notepad.exe",
            id="lowest_offset_of_version_7",
        ),
        pytest.param(
            _entry_item(
                "CALC.EXE",
                "notepad.exe",
                name_position=_LOWEST_LONG_NAME_OFFSET_WITH_FILE_REFERENCE
                - _UINT16.size,
            ),
            "CALC.EXE",
            id="below_the_lowest_offset_of_version_9",
        ),
        pytest.param(
            _entry_item("CALC.EXE", "notepad.exe", name_offset=0),
            _BLOCK_HEADER_READ_AS_NAME,
            id="zero_offset_reading_the_block_header",
        ),
        pytest.param(
            _entry_item("CALC.EXE", "notepad.exe", name_offset=_NOTEPAD_BLOCK_SIZE),
            "CALC.EXE",
            id="offset_at_the_block_end",
        ),
        pytest.param(
            _entry_item(
                "CALC.EXE",
                "notepad.exe",
                block_size=_NOTEPAD_BLOCK_SIZE - len(b"\x00\x00") - _UINT16.size,
            ),
            "CALC.EXE",
            id="long_name_without_a_nul_in_the_block",
        ),
        pytest.param(
            _entry_item("CALC.EXE", "notepad.exe", block_size=_NOTEPAD_BLOCK_SIZE + 1),
            "CALC.EXE",
            id="block_past_the_item",
        ),
        pytest.param(
            _entry_item("CALC.EXE", "notepad.exe", block_offset=_ENTRY_NAME_OFFSET),
            "CALC.EXE",
            id="offset_word_missing_the_block",
        ),
        pytest.param(
            _entry_item("notepad.exe", item_type=_UNICODE_FILE_TYPE),
            "notepad.exe",
            id="unicode_short_name",
        ),
    ],
)
def test_file_entry_is_named_as_windows_reads_it(entry: bytes, name: str) -> None:
    """An entry takes the long name Windows finds in its block, else its short name."""
    link = parse_shell_link(build_shell_link(id_list=_id_list(*_SYSTEM32_ITEMS, entry)))

    assert link.id_list_path == rf"C:\Windows\System32\{name}"


def test_id_list_size_past_the_end_leaves_the_id_list_target_alone() -> None:
    """An IDListSize past the file leaves the IDList target and no later section."""
    honest = build_shell_link(
        id_list=_CMD_ID_LIST,
        local_base_path=r"C:\Windows\System32\cmd.exe",
        relative_path=r"..\..\System32\cmd.exe",
        arguments="/c calc.exe",
    )

    link = parse_shell_link(
        _patched(honest, _ID_LIST_SIZE_OFFSET, _ID_LIST_SIZE_PAST_THE_END, _UINT16)
    )

    assert link == ShellLink(
        has_id_list=True, id_list_path=r"C:\Windows\System32\cmd.exe"
    )


def test_entry_the_end_of_the_file_cuts_keeps_its_short_name() -> None:
    """An IDList the file cuts is zero-filled past its end, so a cut entry is named."""
    block_start = len(_entry_item("CALC.EXE"))
    link = parse_shell_link(
        _header(_HAS_LINK_TARGET_ID_LIST)
        + _UINT16.pack(_ID_LIST_SIZE_PAST_THE_END)
        + b"".join(_SYSTEM32_ITEMS)
        + _entry_item("CALC.EXE", "notepad.exe")[:block_start]
    )

    assert link.id_list_path == r"C:\Windows\System32\CALC.EXE"


def test_id_list_cut_inside_its_first_item_names_no_target() -> None:
    """An IDList the file cuts in its first item names nothing, and nothing follows."""
    link = parse_shell_link(
        _header(_HAS_LINK_TARGET_ID_LIST | _HAS_ARGUMENTS | _IS_UNICODE)
        + _UINT16.pack(_CUT_ID_LIST_SIZE)
        + _MY_COMPUTER_ITEM[:_ROOT_CLSID_OFFSET]
    )

    assert link.target_path(PureWindowsPath("Startup")) == ""
    assert link.arguments == ""


@pytest.mark.parametrize(
    "bytes_kept",
    [
        pytest.param(0, id="at_its_start"),
        pytest.param(_UINT16.size, id="inside_its_size_field"),
        pytest.param(_LINK_INFO_HEADER_SIZE, id="inside_its_body"),
    ],
)
def test_link_info_the_file_cuts_after_an_id_list_leaves_the_id_list_target(
    bytes_kept: int,
) -> None:
    """A link cut inside the LinkInfo after its IDList is named by the IDList alone."""
    honest = build_shell_link(
        id_list=_CMD_ID_LIST,
        local_base_path=r"C:\Windows\System32\cmd.exe",
        arguments="/c calc.exe",
    )
    link_info_start = _ID_LIST_SIZE_OFFSET + _UINT16.size + len(_CMD_ID_LIST)

    link = parse_shell_link(honest[: link_info_start + bytes_kept])

    assert link == ShellLink(
        has_id_list=True, id_list_path=r"C:\Windows\System32\cmd.exe"
    )


def test_first_environment_block_names_the_target() -> None:
    """The first well-formed block carrying the environment signature decides."""
    link = parse_shell_link(
        _extra_data_link(
            _environment_block(r"%windir%\system32\mstsc.exe"),
            _environment_block(r"%windir%\system32\mspaint.exe"),
        )
    )

    assert link.environment_target == r"%windir%\system32\mstsc.exe"


def test_empty_target_of_the_first_environment_block_decides() -> None:
    """An empty target in the first well-formed block leaves a later block unused."""
    link = parse_shell_link(
        _extra_data_link(
            _environment_block(""), _environment_block(r"%windir%\system32\mstsc.exe")
        )
    )

    assert link.environment_target == ""


@pytest.mark.parametrize(
    ("unicode_target", "ansi_target", "named"),
    [
        pytest.param(
            r"%windir%\system32\mstsc.exe",
            r"%windir%\system32\mspaint.exe",
            r"%windir%\system32\mstsc.exe",
            id="unicode_first",
        ),
        pytest.param(
            "",
            r"%windir%\system32\mspaint.exe",
            r"%windir%\system32\mspaint.exe",
            id="ansi_beside_empty_unicode",
        ),
    ],
)
def test_unicode_environment_target_outranks_the_ansi_one(
    unicode_target: str, ansi_target: str, named: str
) -> None:
    """The Unicode target names the file, and an empty one leaves the ANSI target."""
    link = parse_shell_link(
        _extra_data_link(_environment_block(unicode_target, ansi_target=ansi_target))
    )

    assert link.environment_target == named


@pytest.mark.parametrize("malformed_block", _MALFORMED_ENVIRONMENT_BLOCKS)
def test_malformed_environment_block_ahead_of_a_valid_one_is_passed_over(
    malformed_block: bytes,
) -> None:
    """A block of another size or with an unterminated target yields to the next."""
    link = parse_shell_link(
        _extra_data_link(
            malformed_block, _environment_block(r"%windir%\system32\mstsc.exe")
        )
    )

    assert link.environment_target == r"%windir%\system32\mstsc.exe"


@pytest.mark.parametrize("malformed_block", _MALFORMED_ENVIRONMENT_BLOCKS)
def test_lone_malformed_environment_block_names_no_target(
    malformed_block: bytes,
) -> None:
    """Windows uses no target from a block it passes over."""
    link = parse_shell_link(_extra_data_link(malformed_block))

    assert link.environment_target == ""


@pytest.mark.parametrize(
    "block_size",
    [
        pytest.param(_PROPERTY_STORE_BLOCK_SIZE, id="property_store_size"),
        pytest.param(_MAX_EXTRA_DATA_BLOCK_SIZE, id="largest_size"),
    ],
)
def test_block_of_another_signature_is_stepped_over(block_size: int) -> None:
    """The walk steps over a PropertyStore block to the environment block after it."""
    link = parse_shell_link(
        _extra_data_link(
            _property_store_block(block_size),
            _environment_block(r"%windir%\system32\mstsc.exe"),
        )
    )

    assert link.environment_target == r"%windir%\system32\mstsc.exe"


@pytest.mark.parametrize(
    "leading_block",
    [
        pytest.param(_UINT32.pack(_BLOCK_HEADER.size - 1), id="below_its_header"),
        pytest.param(
            _property_store_block(_MAX_EXTRA_DATA_BLOCK_SIZE + 1), id="above_0xffff"
        ),
    ],
)
def test_block_size_below_eight_or_above_0xffff_ends_the_walk(
    leading_block: bytes,
) -> None:
    """A block size Windows refuses ends the ExtraData walk before a later block."""
    link = parse_shell_link(
        _extra_data_link(
            leading_block, _environment_block(r"%windir%\system32\mstsc.exe")
        )
    )

    assert link.environment_target == ""


def test_shortcut_to_a_virtual_folder_names_no_file() -> None:
    """Control Panel style links carry an id list only and target no file."""
    link = parse_shell_link(build_shell_link(id_list=_CONTROL_PANEL_ID_LIST))

    assert link == ShellLink(has_id_list=True)
    assert link.target_path(PureWindowsPath("Startup")) == ""


def test_link_info_is_read_where_the_id_list_ends() -> None:
    """A link that carries both sections has its LinkInfo read after the IDList."""
    link = parse_shell_link(
        build_shell_link(
            id_list=_DOWNLOADS_ID_LIST,
            local_base_path=r"C:\Program Files\Vendor\agent.exe",
        )
    )

    assert link.local_base_path == r"C:\Program Files\Vendor\agent.exe"


def test_unicode_link_info_path_outranks_the_ansi_one() -> None:
    """A name the ANSI code page lacks is read from the Unicode base path."""
    link_info = _unicode_link_info(
        r"C:\Users\??\agent.exe", "C:\\Users\\\u5f20\u4f1f\\agent.exe"
    )

    link = parse_shell_link(_header(_HAS_LINK_INFO) + link_info + _TERMINAL_BLOCK)

    assert link.local_base_path == "C:\\Users\\\u5f20\u4f1f\\agent.exe"


def test_unicode_header_without_a_unicode_path_keeps_the_ansi_one() -> None:
    """A zero LocalBasePathOffsetUnicode leaves the ANSI base path in use."""
    link_info = _patched(
        _unicode_link_info(
            r"C:\Users\??\agent.exe", "C:\\Users\\\u5f20\u4f1f\\agent.exe"
        ),
        _LOCAL_BASE_PATH_OFFSET_UNICODE_FIELD,
        0,
    )

    link = parse_shell_link(_header(_HAS_LINK_INFO) + link_info + _TERMINAL_BLOCK)

    assert link.local_base_path == r"C:\Users\??\agent.exe"


def test_non_shell_link_bytes_are_refused() -> None:
    """A file that carries the .lnk name alone fails the header check."""
    with pytest.raises(ValueError, match="header and class id"):
        parse_shell_link(b"\xff" * 128)


def test_truncated_shell_link_is_refused() -> None:
    """A link shorter than its own header is refused."""
    with pytest.raises(ValueError, match="header needs"):
        parse_shell_link(_header(0)[:-1])


def test_string_running_past_the_end_keeps_the_part_the_link_holds() -> None:
    """A link cut inside its arguments keeps its LinkInfo path and their first part."""
    honest = build_shell_link(
        local_base_path=r"C:\Windows\System32\cmd.exe", arguments="/c calc.exe"
    )
    arguments_start = honest.index("/c calc.exe".encode("utf-16-le"))
    cut = arguments_start + len("/c c".encode("utf-16-le"))

    link = parse_shell_link(honest[:cut])

    assert link.local_base_path == r"C:\Windows\System32\cmd.exe"
    assert link.arguments == "/c c"


def test_string_cut_inside_a_character_keeps_that_character() -> None:
    """Windows reads a cut string into a zeroed buffer, so a lone byte stays."""
    honest = build_shell_link(arguments="/c calc.exe")
    arguments_start = honest.index("/c calc.exe".encode("utf-16-le"))
    cut = arguments_start + len("/c c".encode("utf-16-le")) + 1

    link = parse_shell_link(honest[:cut])

    assert link.arguments == "/c ca"


def test_string_whose_count_the_end_cuts_is_empty() -> None:
    """A link ending inside a character count keeps the sections before it."""
    honest = build_shell_link(
        local_base_path=r"C:\Windows\System32\cmd.exe", arguments="/c calc.exe"
    )
    count_start = honest.index("/c calc.exe".encode("utf-16-le")) - _UINT16.size

    link = parse_shell_link(honest[: count_start + 1])

    assert link.local_base_path == r"C:\Windows\System32\cmd.exe"
    assert link.arguments == ""


def test_string_data_ends_at_its_first_nul() -> None:
    """Windows keeps a StringData string up to its first NUL character."""
    link = parse_shell_link(build_shell_link(arguments="/c calc.exe\x00-hidden"))

    assert link.arguments == "/c calc.exe"


@pytest.mark.parametrize("info_size", [0, 2, 4, 8, _SHORT_LINK_INFO_SIZE])
def test_link_info_smaller_than_its_header_is_read_past(info_size: int) -> None:
    """Windows steps over at least the size field and reads the StringData after it."""
    link_info = _patched(
        _link_info(r"C:\Windows\System32\cmd.exe"), _LINK_INFO_SIZE_FIELD, info_size
    )
    read_length = max(info_size, _UINT32.size)

    link = parse_shell_link(
        _header(_HAS_LINK_INFO | _HAS_ARGUMENTS | _IS_UNICODE)
        + link_info[:read_length]
        + _string("/c calc.exe")
        + _TERMINAL_BLOCK
    )

    assert link.local_base_path == ""
    assert link.arguments == "/c calc.exe"


def test_link_info_below_its_header_size_names_no_path_held_inside_it() -> None:
    """A LinkInfo under 0x1C bytes names no path, even one its offset finds inside."""
    base_path = b"AB" + b"\x00"
    base_offset = _SHORT_LINK_INFO_SIZE - len(base_path)
    header = _LINK_INFO_HEADER.pack(
        _SHORT_LINK_INFO_SIZE,
        _LINK_INFO_HEADER_SIZE,
        _VOLUME_ID_AND_LOCAL_BASE_PATH,
        0,
        base_offset,
        0,
        0,
    )

    link = parse_shell_link(
        _header(_HAS_LINK_INFO | _HAS_ARGUMENTS | _IS_UNICODE)
        + header[:base_offset]
        + base_path
        + _string("/c calc.exe")
        + _TERMINAL_BLOCK
    )

    assert link.local_base_path == ""
    assert link.arguments == "/c calc.exe"


def test_link_info_without_a_local_base_path_names_no_path() -> None:
    """A LinkInfo whose flags announce a network path alone names no local path."""
    link_info = _patched(
        _link_info(r"C:\Windows\System32\cmd.exe"),
        _LINK_INFO_FLAGS_FIELD,
        _COMMON_NETWORK_RELATIVE_LINK_AND_PATH_SUFFIX,
    )

    link = parse_shell_link(_header(_HAS_LINK_INFO) + link_info + _TERMINAL_BLOCK)

    assert link.local_base_path == ""


def test_link_info_too_small_for_its_unicode_offsets_names_no_path() -> None:
    """A LinkInfo announcing Unicode offsets past its size is read past."""
    link_info = _patched(
        _unicode_link_info(
            r"C:\Users\??\agent.exe", "C:\\Users\\\u5f20\u4f1f\\agent.exe"
        ),
        _LINK_INFO_SIZE_FIELD,
        _LINK_INFO_HEADER_SIZE,
    )

    link = parse_shell_link(
        _header(_HAS_LINK_INFO | _HAS_EXP_STRING | _IS_UNICODE)
        + link_info[:_LINK_INFO_HEADER_SIZE]
        + _environment_block(r"%windir%\system32\mstsc.exe")
        + _TERMINAL_BLOCK
    )

    assert link.local_base_path == ""
    assert link.environment_target == r"%windir%\system32\mstsc.exe"


def test_link_info_running_past_the_end_of_the_link_is_refused() -> None:
    """A LinkInfo past the end of a link without an IDList is refused as truncated."""
    honest = build_shell_link(local_base_path=r"C:\Windows\System32\cmd.exe")
    size_field = _LINK_INFO_START + _LINK_INFO_SIZE_FIELD

    with pytest.raises(ValueError, match="runs past end of link"):
        parse_shell_link(_patched(honest, size_field, len(honest)))


def test_link_info_size_field_the_end_of_the_link_cuts_is_refused() -> None:
    """A link without an IDList that ends inside the LinkInfo size field is refused."""
    with pytest.raises(ValueError, match="runs past end of link"):
        parse_shell_link(
            _header(_HAS_LINK_INFO | _HAS_ARGUMENTS | _IS_UNICODE) + _UINT16.pack(0)
        )


def test_link_info_offset_past_the_structure_names_no_path() -> None:
    """LinkInfo strings stay inside LinkInfoSize, so an offset past it names no path."""
    honest = build_shell_link(
        local_base_path=r"C:\Windows\System32\cmd.exe",
        relative_path=r"..\..\System32\cmd.exe",
    )
    (info_size,) = _UINT32.unpack_from(honest, _LINK_INFO_START + _LINK_INFO_SIZE_FIELD)
    base_offset_field = _LINK_INFO_START + _LOCAL_BASE_PATH_OFFSET_FIELD

    link = parse_shell_link(_patched(honest, base_offset_field, info_size))

    assert link.local_base_path == ""
    assert (
        link.target_path(PureWindowsPath(r"Windows\Temp\Startup"))
        == r"Windows\System32\cmd.exe"
    )


def test_zero_suffix_offset_adds_nothing_to_the_base_path() -> None:
    """A CommonPathSuffixOffset of zero names no suffix."""
    honest = build_shell_link(local_base_path=r"C:\Windows\System32\cmd.exe")
    suffix_offset_field = _LINK_INFO_START + _COMMON_PATH_SUFFIX_OFFSET_FIELD

    link = parse_shell_link(_patched(honest, suffix_offset_field, 0))

    assert link.local_base_path == r"C:\Windows\System32\cmd.exe"


def test_force_no_link_info_still_reads_past_the_link_info_structure() -> None:
    """The flag bars LinkInfo as the target and leaves its bytes in the stream."""
    link = parse_shell_link(
        build_shell_link(
            local_base_path=r"C:\Windows\System32\cmd.exe",
            relative_path=r"..\..\System32\cmd.exe",
            arguments="/c calc.exe",
            force_no_link_info=True,
        )
    )

    assert link.local_base_path == ""
    assert link.relative_path == r"..\..\System32\cmd.exe"
    assert link.arguments == "/c calc.exe"
    assert (
        link.target_path(PureWindowsPath(r"Windows\Temp\Startup"))
        == r"Windows\System32\cmd.exe"
    )


def test_flipping_force_no_link_info_on_a_full_link_still_names_the_payload() -> None:
    """Setting ForceNoLinkInfo on a full link still yields its target and arguments."""
    honest = build_shell_link(
        local_base_path=r"C:\Windows\System32\cmd.exe",
        relative_path=r"..\..\System32\cmd.exe",
        arguments="/c calc.exe",
        id_list=_DOWNLOADS_ID_LIST,
    )
    (flags,) = _UINT32.unpack_from(honest, _LINK_FLAGS_OFFSET)

    link = parse_shell_link(
        _patched(honest, _LINK_FLAGS_OFFSET, flags | _FORCE_NO_LINK_INFO)
    )

    assert link.arguments == "/c calc.exe"
    assert (
        link.target_path(PureWindowsPath(r"Windows\Temp\Startup"))
        == r"Windows\System32\cmd.exe"
    )


@pytest.mark.parametrize(
    ("force_no_link_info", "named"),
    [
        pytest.param(False, r"C:\Windows\System32\cmd.exe", id="link_info_in_use"),
        pytest.param(True, r"%windir%\system32\mstsc.exe", id="link_info_barred"),
    ],
)
def test_force_no_link_info_hands_the_target_to_the_environment_block(
    force_no_link_info: bool, named: str
) -> None:
    """Beside an IDList of a known folder, barred LinkInfo yields to the environment."""
    link = parse_shell_link(
        build_shell_link(
            local_base_path=r"C:\Windows\System32\cmd.exe",
            environment_target=r"%windir%\system32\mstsc.exe",
            id_list=_DOWNLOADS_ID_LIST,
            force_no_link_info=force_no_link_info,
        )
    )

    assert link.target_path(PureWindowsPath("Startup")) == named


def test_force_no_link_info_without_link_info_skips_nothing() -> None:
    """A link carrying no LinkInfo keeps its StringData where it is."""
    link = parse_shell_link(
        build_shell_link(
            relative_path=r"..\..\System32\cmd.exe",
            arguments="/c calc.exe",
            force_no_link_info=True,
        )
    )

    assert link.relative_path == r"..\..\System32\cmd.exe"
    assert link.arguments == "/c calc.exe"


def test_link_info_of_size_zero_under_force_no_link_info_is_read_past() -> None:
    """A barred LinkInfo of size zero is stepped over to the StringData after it."""
    flags = _HAS_LINK_INFO | _HAS_ARGUMENTS | _IS_UNICODE | _FORCE_NO_LINK_INFO

    link = parse_shell_link(
        _header(flags) + _UINT32.pack(0) + _string("/c calc.exe") + _TERMINAL_BLOCK
    )

    assert link.arguments == "/c calc.exe"


def test_an_ordinary_link_info_shortcut_keeps_its_string_data() -> None:
    """An ordinary link uses its LinkInfo path and reads the StringData after it."""
    link = parse_shell_link(
        build_shell_link(
            local_base_path=r"C:\Program Files\Vendor\agent.exe",
            relative_path=r"..\..\Vendor\agent.exe",
            arguments="-silent",
        )
    )

    assert link.local_base_path == r"C:\Program Files\Vendor\agent.exe"
    assert link.relative_path == r"..\..\Vendor\agent.exe"
    assert link.arguments == "-silent"


def _link_with_every_section() -> bytes:
    """Build a link carrying every section the parser reads, for the damage tests."""
    return build_shell_link(
        local_base_path=r"C:\Windows\System32\cmd.exe",
        relative_path=r"..\..\System32\cmd.exe",
        arguments="/c calc.exe",
        environment_target=r"%windir%\system32\cmd.exe",
        id_list=_NOTEPAD_ID_LIST,
    )


def _parse_allowing_only_refusal(data: bytes) -> None:
    """Parse a damaged link, letting anything but the documented ValueError escape."""
    with contextlib.suppress(ValueError):
        parse_shell_link(data).target_path(PureWindowsPath("Startup"))


def test_every_truncation_of_a_link_parses_or_is_refused() -> None:
    """Every prefix of a link parses or raises ValueError."""
    link = _link_with_every_section()
    for length in range(len(link) + 1):
        _parse_allowing_only_refusal(link[:length])


def test_single_byte_corruption_anywhere_parses_or_is_refused() -> None:
    """Damage to any offset, length or string byte parses or raises ValueError."""
    link = _link_with_every_section()
    for position in range(len(link)):
        for replacement_byte in (0x00, 0x01, 0x7F, 0xFF):
            corrupted = bytearray(link)
            corrupted[position] = replacement_byte
            _parse_allowing_only_refusal(bytes(corrupted))


def test_every_pattern_of_the_low_link_flags_parses_or_is_refused() -> None:
    """Every pattern of the low twelve LinkFlags bits parses or is refused."""
    link = _link_with_every_section()
    for flags in range(1 << _LOW_FLAG_BITS):
        _parse_allowing_only_refusal(_patched(link, _LINK_FLAGS_OFFSET, flags))


def test_read_shell_link_refuses_an_oversized_file(tmp_path: Path) -> None:
    """A file past the shortcut size bound is refused before it is parsed."""
    oversized = tmp_path / "huge.lnk"
    oversized.write_bytes(
        build_shell_link(local_base_path=r"C:\Program Files\Vendor\agent.exe").ljust(
            _OVERSIZED_LINK_BYTES
        )
    )

    with pytest.raises(ValueError, match="exceeds"):
        read_shell_link(oversized)


def test_read_shell_link_reads_a_file_from_disk(tmp_path: Path) -> None:
    """The file-reading entry point returns the same fields as the byte parser."""
    shortcut = tmp_path / "agent.lnk"
    shortcut.write_bytes(
        build_shell_link(local_base_path=r"C:\Program Files\Vendor\agent.exe")
    )

    assert (
        read_shell_link(shortcut).local_base_path
        == r"C:\Program Files\Vendor\agent.exe"
    )


def test_resolve_shortcut_target_names_the_payload_and_its_arguments(
    tmp_path: Path,
) -> None:
    """A dropped shortcut resolves to the binary it launches and its arguments."""
    shortcut = tmp_path / "updater.lnk"
    shortcut.write_bytes(
        build_shell_link(
            local_base_path=r"C:\Program Files\Vendor\agent.exe", arguments="-silent"
        )
    )

    resolved = resolve_shortcut_target(
        "startup_folder", shortcut, r"ProgramData\Startup\updater.lnk", ""
    )

    assert resolved == (r"Program Files\Vendor\agent.exe", "-silent")


@pytest.mark.parametrize(
    ("link_bytes", "target"),
    [
        pytest.param(
            build_shell_link(
                id_list=_NOTEPAD_ID_LIST, local_base_path=r"C:\Windows\System32\cmd.exe"
            ),
            r"Windows\System32\notepad.exe",
            id="id_list_target",
        ),
        pytest.param(
            build_shell_link(local_base_path=r"C:\%windir%\agent.exe"),
            r"%windir%\agent.exe",
            id="link_info_path_kept_literal",
        ),
        pytest.param(
            build_shell_link(environment_target=r"%windir%\system32\mstsc.exe"),
            r"Windows\system32\mstsc.exe",
            id="environment_target_expanded",
        ),
    ],
)
def test_resolve_shortcut_target_expands_the_environment_target_alone(
    tmp_path: Path, link_bytes: bytes, target: str
) -> None:
    """The environment target alone has its variables expanded, as Windows does."""
    shortcut = tmp_path / "updater.lnk"
    shortcut.write_bytes(link_bytes)

    resolved = resolve_shortcut_target(
        "startup_folder", shortcut, r"ProgramData\Startup\updater.lnk", ""
    )

    assert resolved == (target, "")


def test_resolve_shortcut_target_of_a_link_naming_no_file_is_empty(
    tmp_path: Path,
) -> None:
    """A link to a virtual folder names no payload and records no lost coverage."""
    shortcut = tmp_path / "Control Panel.lnk"
    shortcut.write_bytes(build_shell_link(id_list=_CONTROL_PANEL_ID_LIST))

    resolved = resolve_shortcut_target(
        "startup_folder", shortcut, r"ProgramData\Startup\Control Panel.lnk", ""
    )

    assert resolved == ("", "")
    assert ledger.failures() == ()


def test_resolve_shortcut_target_records_a_link_that_fails_to_parse(
    tmp_path: Path,
) -> None:
    """A .lnk that fails to parse names no payload and is recorded as lost coverage."""
    broken = tmp_path / "broken.lnk"
    broken.write_bytes(b"\xff" * 128)

    resolved = resolve_shortcut_target(
        "startup_folder", broken, r"ProgramData\Startup\broken.lnk", ""
    )

    assert resolved == ("", "")
    (failure,) = ledger.failures()
    assert failure.label == f"startup_folder artifact {broken}"
    assert "ValueError" in failure.error


def test_resolve_shortcut_target_leaves_a_plain_file_alone(tmp_path: Path) -> None:
    """A dropped executable is its own payload, so it is left unparsed."""
    dropped = tmp_path / "payload.exe"
    dropped.write_bytes(b"MZ")

    resolved = resolve_shortcut_target(
        "startup_folder", dropped, r"ProgramData\Startup\payload.exe", ""
    )

    assert resolved == ("", "")


def test_describe_shortcut_entry_joins_the_target_and_its_arguments() -> None:
    """An entry naming a target is described by that target and its arguments."""
    described = describe_shortcut_entry(
        Path("updater.lnk"), r"Vendor\agent.exe", "-silent"
    )

    assert described == r"Vendor\agent.exe -silent"


def test_describe_shortcut_entry_falls_back_to_the_file_name() -> None:
    """An entry naming no target is still reported, under the name it carries."""
    assert describe_shortcut_entry(Path("updater.lnk"), "", "") == ("updater.lnk")
