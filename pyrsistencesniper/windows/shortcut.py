"""Parser for the target a Windows shell link names, per the MS-SHLLINK format."""

from __future__ import annotations

import math
import re
import struct
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass, replace
from pathlib import Path, PureWindowsPath

from pyrsistencesniper.core.filesystem import read_bounded
from pyrsistencesniper.core.ledger import record_artifact_failure
from pyrsistencesniper.windows.paths import (
    expand_command_line,
    expand_env_vars,
    image_relative_path,
)

_MAX_SHELL_LINK_BYTES = 1 << 20
_MAX_PATH = 260
_LONGEST_DRIVE_RELATIVE_PATH = 256

_HEADER_SIZE = 0x4C
_HEADER_SIZE_CLSID_AND_FLAGS = struct.Struct("<I16sI")
_LINK_CLSID = uuid.UUID("00021401-0000-0000-C000-000000000046").bytes_le
_UINT16 = struct.Struct("<H")
_UINT32 = struct.Struct("<I")

_HAS_LINK_TARGET_ID_LIST = 0x0001
_HAS_LINK_INFO = 0x0002
_HAS_NAME = 0x0004
_HAS_RELATIVE_PATH = 0x0008
_HAS_WORKING_DIR = 0x0010
_HAS_ARGUMENTS = 0x0020
_HAS_ICON_LOCATION = 0x0040
_IS_UNICODE = 0x0080
_FORCE_NO_LINK_INFO = 0x0100
_HAS_EXP_STRING = 0x0200

_STRING_DATA_FLAGS = (
    _HAS_NAME,
    _HAS_RELATIVE_PATH,
    _HAS_WORKING_DIR,
    _HAS_ARGUMENTS,
    _HAS_ICON_LOCATION,
)

_ITEM_TYPE_OFFSET = 2
_ITEM_GROUP_MASK = 0x70
_ROOT_FOLDER_TYPE = 0x1F
_ROOT_CLSID_FIELD = slice(4, 20)
_MY_COMPUTER_CLSID = uuid.UUID("20D04FE0-3AEA-1069-A2D8-08002B30309D").bytes_le
_USERS_FILES_CLSID = uuid.UUID("59031A47-3F72-44A7-89C5-5595FE6B30EE").bytes_le
_DELEGATE_TYPE = 0x74
_DELEGATE_SIGNATURE_FIELD = slice(6, 10)
_DELEGATE_ENTRY_OFFSET = 10
_DRIVE_GROUP = 0x20
_REGISTERED_FOLDER_TYPE = 0x2E
_DRIVE_ITEM_SIZE = 25
_DRIVE_NAME_FIELD = slice(3, 7)
_FILE_ENTRY_GROUP = 0x30
_UNICODE_NAME_FLAG = 0x04
_ENTRY_NAME_OFFSET = 14
_ENTRY_EXTENSION_HEADER = struct.Struct("<HHI8xH")
_ENTRY_EXTENSION_SIGNATURE = 0xBEEF0004
_LONG_NAME_VERSION = 3
_FILE_REFERENCE_VERSION = 7
_LOWEST_LONG_NAME_OFFSET = 0x14
_LOWEST_LONG_NAME_OFFSET_WITH_FILE_REFERENCE = 0x26

_LINK_INFO_HEADER = struct.Struct("<7I")
_LINK_INFO_UNICODE_OFFSETS = struct.Struct("<2I")
_LINK_INFO_UNICODE_HEADER_SIZE = (
    _LINK_INFO_HEADER.size + _LINK_INFO_UNICODE_OFFSETS.size
)
_VOLUME_ID_AND_LOCAL_BASE_PATH = 0x0001

_BLOCK_SIZE_AND_SIGNATURE = struct.Struct("<2I")
_MAX_EXTRA_DATA_BLOCK_SIZE = 0xFFFF
_ENVIRONMENT_BLOCK_SIGNATURE = 0xA0000001
_ENVIRONMENT_TARGETS = struct.Struct("<260s520s")
_ENVIRONMENT_BLOCK_SIZE = _BLOCK_SIZE_AND_SIGNATURE.size + _ENVIRONMENT_TARGETS.size

_ANSI_ENCODING = "cp1252"
_PROFILE_ROOT = "%USERPROFILE%"
_NUL_FOLDER = "\\\x00"
_DEVICE_PREFIX = "\\\\?\\"
_DEVICE_UNC_PREFIX = "\\\\?\\UNC\\"
_DRIVE_LENGTH = len("C:")
_VOLUME_ROOT = re.compile(
    r"\\\\\?\\Volume\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}",
    re.IGNORECASE | re.ASCII,
)


@dataclass(frozen=True, slots=True)
class ShellLink:
    """The fields of a shell link that decide what it launches, arguments included."""

    has_id_list: bool = False
    id_list_path: str = ""
    local_base_path: str = ""
    environment_target: str = ""
    relative_path: str = ""
    arguments: str = ""

    def target_path(self, link_directory: PureWindowsPath) -> str:
        """Return the path this link launches, or empty when it names no file."""
        if self.has_id_list:
            # Windows writes LinkInfo naming the file its IDList names.
            named = self.id_list_path or self.local_base_path or self.environment_target
        else:
            named = self.environment_target or self.local_base_path
        if named or not self.relative_path:
            return named
        joined = link_directory / self.relative_path
        names = joined.parts[1:] if joined.anchor else joined.parts
        return joined.anchor + "\\".join(_resolved_names(names))


def _resolved_names(names: Iterable[str]) -> list[str]:
    """Apply the parent steps of pathlib parts, a climb past the first one dropped."""
    kept: list[str] = []
    for name in names:
        if name != "..":
            kept.append(name)
        elif kept:
            kept.pop()
    return kept


def _starts_with_drive(path: str) -> bool:
    """Report whether a path starts with a colon after an ASCII or Latin-1 letter."""
    letter = path[:1]
    return (
        path[1:_DRIVE_LENGTH] == ":"
        and letter.isalpha()
        and (letter.isascii() or "\u00c0" <= letter <= "\u00ff")
    )


def _root(path: str) -> tuple[str, int]:
    """Return the root that parent steps stop at, as Windows keeps it, and its end."""
    if path[: len(_DEVICE_UNC_PREFIX)].upper() == _DEVICE_UNC_PREFIX:
        return "\\\\", len(_DEVICE_UNC_PREFIX)
    kept_from = 0
    volume = _VOLUME_ROOT.match(path)
    if volume:
        named = volume.end()
    elif path.startswith(_DEVICE_PREFIX) and _starts_with_drive(
        path[len(_DEVICE_PREFIX) :]
    ):
        kept_from = len(_DEVICE_PREFIX)
        named = kept_from + _DRIVE_LENGTH
    elif path.startswith("\\\\"):
        return "\\\\", len("\\\\")
    elif path.startswith("\\"):
        return "\\", len("\\")
    elif _starts_with_drive(path):
        named = _DRIVE_LENGTH
    else:
        return "", 0
    end = named + 1 if path[named : named + 1] == "\\" else named
    return path[kept_from:end], end


def _dots_stepped(path: str, position: int, kept: list[str], root_length: int) -> int:
    """Apply the dot step at a position of a path to the kept text, and pass over it."""
    parent = path.startswith("..", position)
    if parent and kept[-1:] == ["*"]:
        kept.append(".")
        return position + 1
    step = ".." if parent else "."
    end = position + len(step)
    following = path[end : end + 1]
    if following not in ("\\", "") or kept[-1:] not in ([], ["\\"]):
        kept.extend(step)
        return end
    if kept[-1:] == ["\\"] and len(kept) > root_length:
        kept.pop()
        if parent:
            while kept and kept.pop() != "\\":
                pass
        return end
    return end + 1 if following == "\\" else end


def _walked(text: str, kept: list[str], root_length: int, limit: float) -> bool:
    """Walk a text onto the kept characters as PathAppendW does, False at the limit."""
    position = 0
    while position < len(text) and len(kept) < limit:
        if text[position] == ".":
            position = _dots_stepped(text, position, kept, root_length)
        else:
            kept.append(text[position])
            position += 1
    if len(kept) >= limit:
        return False
    while kept[-1:] == ["."] and kept[-2:-1] != ["*"]:
        if len(kept) == len("C:.") and kept[1] == ":":
            kept[-1] = "\\"
            break
        kept.pop()
    return True


def _completed(kept: list[str]) -> str:
    """Return the kept text, a lone drive or an empty text completed by a backslash."""
    path = "".join(kept) or "\\"
    if len(path) == _DRIVE_LENGTH and _starts_with_drive(path):
        return path + "\\"
    return path


def _canonicalized(path: str) -> str:
    """Resolve the dot steps of a path as PathAppendW does, empty when it overflows."""
    root, start = _root(path)
    kept = list(root)
    if not _walked(path[start:], kept, len(root), _MAX_PATH):
        return ""
    canonical = _completed(kept)
    if (
        _starts_with_drive(canonical)
        and "\\" not in canonical
        and len(canonical) > _LONGEST_DRIVE_RELATIVE_PATH
    ):
        return ""
    return canonical


def _stripped_name(name: str) -> str:
    """Return an entry name without the leading backslashes PathAppendW drops."""
    if name.startswith(_DEVICE_PREFIX) or (
        name.startswith("\\\\") and not name.startswith("\\\\?")
    ):
        return name
    return name.lstrip("\\")


def _replaces_path(stripped_name: str) -> bool:
    """Report whether a stripped entry name is a share, device or drive path."""
    return stripped_name.startswith("\\") or _starts_with_drive(stripped_name)


def _combined(path: str, stripped_name: str) -> str:
    """Join a stripped name to a path, a share, device or drive name replacing it."""
    if _replaces_path(stripped_name):
        return stripped_name
    if not stripped_name:
        return path
    return path.removesuffix("\\") + "\\" + stripped_name


def _appended_unbounded(kept: list[str], root_length: int, stripped_name: str) -> None:
    """Append a stripped entry name to the kept characters as PathAppendW does."""
    if stripped_name:
        separator = "" if kept[-1:] == ["\\"] else "\\"
        _walked(separator + stripped_name, kept, root_length, math.inf)


def _appended_names(path: str, names: Iterable[str]) -> str:
    """Append entry names as PathAppendW does, unbounded past a failed append."""
    unbounded: list[str] | None = None
    root_length = 0
    for name in names:
        stripped = _stripped_name(name)
        if unbounded is not None and not _replaces_path(stripped):
            _appended_unbounded(unbounded, root_length, stripped)
            continue
        combined = _combined(path, stripped)
        path = _canonicalized(combined)
        unbounded = None
        if not path:
            root, start = _root(combined)
            unbounded, root_length = list(root), len(root)
            _walked(combined[start:], unbounded, root_length, math.inf)
    return path if unbounded is None else _completed(unbounded)


def _null_terminated_text(field: bytes, encoding: str) -> str:
    """Decode the text of a field up to its first NUL, the whole field without one."""
    return field.decode(encoding, "replace").partition("\x00")[0]


def _fixed_field_text(field: bytes, encoding: str) -> str | None:
    """Decode a fixed-size text field up to its NUL, or None when it holds none."""
    text, nul, _ = field.decode(encoding, "replace").partition("\x00")
    return text if nul else None


def _is_root_folder(item: bytes, clsid: bytes) -> bool:
    """Report whether a shell item is the root folder item of this class id."""
    return (
        len(item) >= _ROOT_CLSID_FIELD.stop
        and item[_ITEM_TYPE_OFFSET] == _ROOT_FOLDER_TYPE
        and item[_ROOT_CLSID_FIELD] == clsid
    )


def _drive_root(item: bytes) -> str:
    """Return the root a drive item names, or empty for any other item."""
    if len(item) < _DRIVE_ITEM_SIZE:
        return ""
    item_type = item[_ITEM_TYPE_OFFSET]
    if (
        item_type & _ITEM_GROUP_MASK != _DRIVE_GROUP
        or item_type == _REGISTERED_FOLDER_TYPE
    ):
        return ""
    name = _fixed_field_text(item[_DRIVE_NAME_FIELD], _ANSI_ENCODING)
    return "" if name is None else name.removesuffix("\\") + "\\"


def _long_name(item: bytes) -> str | None:
    """Return the long name an entry's 0xBEEF0004 block holds, or None without one."""
    (block_offset,) = _UINT16.unpack_from(item, len(item) - _UINT16.size)
    block = item[block_offset:]
    if len(block) < _ENTRY_EXTENSION_HEADER.size:
        return None
    block_size, version, signature, name_offset = _ENTRY_EXTENSION_HEADER.unpack_from(
        block
    )
    if (
        signature != _ENTRY_EXTENSION_SIGNATURE
        or version < _LONG_NAME_VERSION
        or block_size > len(block)
    ):
        return None
    lowest_offset = (
        _LOWEST_LONG_NAME_OFFSET_WITH_FILE_REFERENCE
        if version >= _FILE_REFERENCE_VERSION
        else _LOWEST_LONG_NAME_OFFSET
    )
    # Windows reads a name offset of zero from the start of the block.
    if 0 < name_offset < lowest_offset:
        return None
    return _fixed_field_text(block[name_offset:block_size], "utf-16-le")


def _entry_name(item: bytes, entry_offset: int = 0) -> str | None:
    """Return the name of the file entry at an offset of an item, None for no entry."""
    if len(item) <= entry_offset + _ENTRY_NAME_OFFSET:
        return None
    item_type = item[entry_offset + _ITEM_TYPE_OFFSET]
    if item_type & _ITEM_GROUP_MASK != _FILE_ENTRY_GROUP:
        return None
    encoding = "utf-16-le" if item_type & _UNICODE_NAME_FLAG else _ANSI_ENCODING
    primary_name = _fixed_field_text(
        item[entry_offset + _ENTRY_NAME_OFFSET :], encoding
    )
    if primary_name is None:
        return None
    long_name = _long_name(item)
    return primary_name if long_name is None else long_name


def _profile_entry_name(item: bytes) -> str | None:
    """Return the name of a profile entry, a CFSF delegate item wrapping its entry."""
    if (
        item[_DELEGATE_SIGNATURE_FIELD] == b"CFSF"
        and item[_ITEM_TYPE_OFFSET] == _DELEGATE_TYPE
    ):
        return _entry_name(item, _DELEGATE_ENTRY_OFFSET)
    return _entry_name(item)


def _shell_items(id_list: bytes) -> list[bytes]:
    """Return the shell items of an IDList, or none when no TerminalID ends them."""
    items: list[bytes] = []
    offset = 0
    while offset + _UINT16.size <= len(id_list):
        (item_size,) = _UINT16.unpack_from(id_list, offset)
        if item_size == 0:
            return items
        end = offset + item_size
        if item_size < _UINT16.size or end > len(id_list):
            return []
        items.append(id_list[offset:end])
        offset = end
    return []


def _entry_names(
    entries: Iterable[bytes], name_of: Callable[[bytes], str | None]
) -> list[str] | None:
    """Return the name of each file entry, or None when another item is among them."""
    names: list[str] = []
    for entry in entries:
        name = name_of(entry)
        if name is None:
            return None
        names.append(name)
    return names


def _profile_path(names: list[str]) -> str:
    """Return the path profile entry names spell, a climb above the profile kept."""
    stripped = [_stripped_name(name) for name in names]
    for position, name in enumerate(stripped):
        if _replaces_path(name):
            return _appended_names("", names[position:])
    # NUL folders stand in for the folders above the profile; entry names hold no NUL.
    climbs = sum(name.count("..") for name in stripped)
    kept = list(_PROFILE_ROOT + _NUL_FOLDER * climbs)
    for name in stripped:
        _appended_unbounded(kept, 0, name)
    below = "".join(kept)[len(_PROFILE_ROOT) :]
    position = 0
    while below.startswith(_NUL_FOLDER, position):
        position += len(_NUL_FOLDER)
    climbs_above = climbs - position // len(_NUL_FOLDER)
    return _PROFILE_ROOT + "\\.." * climbs_above + below[position:]


def _id_list_path(items: list[bytes]) -> str:
    """Return the path of a drive or profile IDList and its file entries, else empty."""
    if not items:
        return ""
    root, *entries = items
    if _is_root_folder(root, _USERS_FILES_CLSID):
        names = _entry_names(entries, _profile_entry_name)
        return "" if names is None else _profile_path(names)
    if not (_is_root_folder(root, _MY_COMPUTER_CLSID) and entries):
        return ""
    drive, *entries = entries
    path = _drive_root(drive)
    names = _entry_names(entries, _entry_name)
    if not path or names is None:
        return ""
    return _appended_names(path, names)


def _read_id_list(data: bytes, offset: int) -> tuple[str, int]:
    """Return an IDList's path and end, zero-filling the bytes the file lacks."""
    (id_list_size,) = _UINT16.unpack_from(data, offset)
    start = offset + _UINT16.size
    end = start + id_list_size
    id_list = data[start:end].ljust(id_list_size, b"\x00")
    return _id_list_path(_shell_items(id_list)), end


def _link_info_string(link_info: bytes, offset: int, encoding: str) -> str:
    """Decode the LinkInfo string at an offset, where an offset of zero names none."""
    return _null_terminated_text(link_info[offset:], encoding) if offset else ""


def _link_info_path(link_info: bytes) -> str:
    """Return the local path a LinkInfo names, empty when it is too small for one."""
    if len(link_info) < _LINK_INFO_HEADER.size:
        return ""
    (
        _info_size,
        header_size,
        info_flags,
        _volume_id_offset,
        base_offset,
        _network_link_offset,
        suffix_offset,
    ) = _LINK_INFO_HEADER.unpack_from(link_info)
    if not info_flags & _VOLUME_ID_AND_LOCAL_BASE_PATH:
        return ""

    encoding = _ANSI_ENCODING
    if header_size >= _LINK_INFO_UNICODE_HEADER_SIZE:
        if len(link_info) < _LINK_INFO_UNICODE_HEADER_SIZE:
            return ""
        unicode_base_offset, unicode_suffix_offset = (
            _LINK_INFO_UNICODE_OFFSETS.unpack_from(link_info, _LINK_INFO_HEADER.size)
        )
        if unicode_base_offset:
            base_offset, suffix_offset = unicode_base_offset, unicode_suffix_offset
            encoding = "utf-16-le"
    base_path = _link_info_string(link_info, base_offset, encoding)
    return base_path + _link_info_string(link_info, suffix_offset, encoding)


def _link_info_end(data: bytes, offset: int) -> int:
    """Return the offset past a LinkInfo, which spans at least its own size field."""
    if offset + _UINT32.size > len(data):
        return offset + _UINT32.size
    info_size: int = _UINT32.unpack_from(data, offset)[0]
    return offset + max(info_size, _UINT32.size)


def _read_string_data(
    data: bytes, offset: int, flags: int
) -> tuple[dict[int, str], int]:
    """Read the announced StringData strings into zeroed buffers, as Windows does."""
    if flags & _IS_UNICODE:
        encoding, character_size = "utf-16-le", 2
    else:
        encoding, character_size = _ANSI_ENCODING, 1
    strings: dict[int, str] = {}
    for flag in _STRING_DATA_FLAGS:
        if not flags & flag:
            continue
        start = offset + _UINT16.size
        if start > len(data):
            break
        (character_count,) = _UINT16.unpack_from(data, offset)
        field_size = character_count * character_size
        offset = start + field_size
        field = data[start:offset].ljust(field_size, b"\x00")
        strings[flag] = _null_terminated_text(field, encoding)
    return strings, offset


def _environment_target(block: bytes) -> str | None:
    """Return an environment block's target, or None when a target field lacks a NUL."""
    ansi_field, unicode_field = _ENVIRONMENT_TARGETS.unpack_from(
        block, _BLOCK_SIZE_AND_SIGNATURE.size
    )
    ansi_target = _fixed_field_text(ansi_field, _ANSI_ENCODING)
    unicode_target = _fixed_field_text(unicode_field, "utf-16-le")
    if ansi_target is None or unicode_target is None:
        return None
    return unicode_target or ansi_target


def _read_environment_target(data: bytes, offset: int) -> str:
    """Return the target of the first well-formed environment block of ExtraData."""
    while offset + _BLOCK_SIZE_AND_SIGNATURE.size <= len(data):
        block_size, signature = _BLOCK_SIZE_AND_SIGNATURE.unpack_from(data, offset)
        end = offset + block_size
        if (
            block_size < _BLOCK_SIZE_AND_SIGNATURE.size
            or block_size > _MAX_EXTRA_DATA_BLOCK_SIZE
            or end > len(data)
        ):
            return ""
        if (
            signature == _ENVIRONMENT_BLOCK_SIGNATURE
            and block_size == _ENVIRONMENT_BLOCK_SIZE
        ):
            target = _environment_target(data[offset:end])
            if target is not None:
                return target
        offset = end
    return ""


def _parse(data: bytes) -> ShellLink:
    """Walk a link's sections, reading past a LinkInfo that ForceNoLinkInfo bars."""
    if len(data) < _HEADER_SIZE:
        raise ValueError(
            f"shell link is {len(data)} bytes, header needs {_HEADER_SIZE}"
        )
    header_size, clsid, flags = _HEADER_SIZE_CLSID_AND_FLAGS.unpack_from(data)
    if header_size != _HEADER_SIZE or clsid != _LINK_CLSID:
        raise ValueError("file lacks the shell link header and class id")

    offset = _HEADER_SIZE
    has_id_list = bool(flags & _HAS_LINK_TARGET_ID_LIST)
    id_list_path = ""
    if has_id_list:
        id_list_path, offset = _read_id_list(data, offset)

    local_base_path = ""
    if flags & _HAS_LINK_INFO:
        link_info_end = _link_info_end(data, offset)
        link_info_cut = link_info_end > len(data)
        if link_info_cut and has_id_list:
            return ShellLink(has_id_list=True, id_list_path=id_list_path)
        if link_info_cut:
            raise ValueError("LinkInfo runs past end of link")
        if not flags & _FORCE_NO_LINK_INFO:
            local_base_path = _link_info_path(data[offset:link_info_end])
        offset = link_info_end

    strings, offset = _read_string_data(data, offset, flags)
    environment_target = ""
    if flags & _HAS_EXP_STRING:
        environment_target = _read_environment_target(data, offset)
    return ShellLink(
        has_id_list=has_id_list,
        id_list_path=id_list_path,
        local_base_path=local_base_path,
        environment_target=environment_target,
        relative_path=strings.get(_HAS_RELATIVE_PATH, ""),
        arguments=strings.get(_HAS_ARGUMENTS, "").strip(),
    )


def parse_shell_link(data: bytes) -> ShellLink:
    """Parse shell link bytes, raising ValueError for a malformed link."""
    try:
        return _parse(data)
    except struct.error as error:
        raise ValueError(f"malformed shell link: {error}") from error


def read_shell_link(path: Path) -> ShellLink:
    """Parse a shell link file, raising ValueError for an oversized or malformed one."""
    return parse_shell_link(read_bounded(path, _MAX_SHELL_LINK_BYTES))


def _with_profile_expanded(path: str, username: str) -> str:
    """Expand the profile root an IDList path starts from, leaving its names literal."""
    if not path.startswith(_PROFILE_ROOT):
        return path
    return expand_command_line(_PROFILE_ROOT, username) + path[len(_PROFILE_ROOT) :]


def resolve_shortcut_target(
    check_id: str, entry: Path, artifact: str, username: str
) -> tuple[str, str]:
    """Return the image path and arguments of the payload a shortcut launches."""
    if entry.suffix.lower() != ".lnk":
        return "", ""
    try:
        link = read_shell_link(entry)
    except (OSError, ValueError) as error:
        record_artifact_failure(check_id, entry, error)
        return "", ""
    expanded = replace(
        link,
        id_list_path=_with_profile_expanded(link.id_list_path, username),
        environment_target=expand_env_vars(link.environment_target, username),
    )
    target = expanded.target_path(PureWindowsPath(artifact).parent)
    if not target:
        return "", ""
    return image_relative_path(target), link.arguments


def describe_shortcut_entry(entry: Path, target: str, arguments: str) -> str:
    """Name the binary the entry runs, falling back to the file's own name."""
    if not target:
        return entry.name
    return f"{target} {arguments}".strip()
