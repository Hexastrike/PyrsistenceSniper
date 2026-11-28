"""Parser for the paths and modification times of the in-use files of an $MFT."""

from __future__ import annotations

import struct
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import IO, NamedTuple

ROOT_RECORD = 5

_TICKS_PER_MICROSECOND = 10

_DEFAULT_RECORD_SIZE = 1024
_RECORD_SIZES = frozenset({_DEFAULT_RECORD_SIZE, 2048, 4096})
_RECORD_USA_FIELDS_OFFSET = 0x04
_RECORD_SEQUENCE_NUMBER_OFFSET = 0x10
_RECORD_FIRST_ATTRIBUTE_OFFSET = 0x14
_RECORD_FLAGS_OFFSET = 0x16
_RECORD_SIZE_OFFSET = 0x1C
_RECORD_BASE_REFERENCE_OFFSET = 0x20
_RECORD_IN_USE = 0x01
_RECORD_NUMBER_BITS = 48
_RECORD_NUMBER_MASK = (1 << _RECORD_NUMBER_BITS) - 1

_FIXUP_STRIDE = 512
_FIXUP_SIZE = 2
_MIN_USA_ENTRIES = 2

_ATTRIBUTE_END = 0xFFFFFFFF
_ATTRIBUTE_NON_RESIDENT_OFFSET = 0x08
_ATTRIBUTE_VALUE_LENGTH_OFFSET = 0x10
_RESIDENT_HEADER_SIZE = 0x18
_STANDARD_INFORMATION_TYPE = 0x10
_FILE_NAME_TYPE = 0x30

_SI_MODIFIED_OFFSET = 0x08
_SI_TIMESTAMPS_SIZE = 0x20
_FN_PARENT_OFFSET = 0x00
_FN_MODIFIED_OFFSET = 0x10
_FN_NAME_LENGTH_OFFSET = 0x40
_FN_NAMESPACE_OFFSET = 0x41
_FN_NAME_OFFSET = 0x42
_WIN32_NAMESPACE = 1
_DOS_NAMESPACE = 2
_NAME_ENCODING = "utf-16-le"
_NAME_ERRORS = "surrogatepass"
_UTF16_UNIT_SIZE = 2

_MAX_WINDOWS_PATH_UNITS = 32_767


def from_filetime(filetime: int) -> datetime:
    """Convert a Windows FILETIME (100 ns ticks since 1601) to aware UTC."""
    elapsed = timedelta(microseconds=filetime // _TICKS_PER_MICROSECOND)
    return datetime(1601, 1, 1, tzinfo=UTC) + elapsed


@dataclass(frozen=True, slots=True)
class MftEntry:
    """An in-use file's record number with its $SI and one link's $FN write time."""

    record_number: int
    si_modified: datetime | None
    fn_modified: datetime | None


@dataclass(frozen=True, slots=True)
class MftLink:
    """A name of an in-use file in a directory, its paired 8.3 aliases and its entry."""

    directory: int
    name: str
    aliases: tuple[str, ...]
    entry: MftEntry


class _FileName(NamedTuple):
    """One $FILE_NAME attribute: a name of the file inside a parent directory."""

    parent: int
    name: str
    namespace: int
    modified: datetime | None


class _Record(NamedTuple):
    """What one in-use FILE record states about the file it belongs to."""

    base_reference: int
    sequence_number: int
    si_modified: datetime | None
    names: tuple[_FileName, ...]


class _Link(NamedTuple):
    """A name of a file in a directory, with the 8.3 aliases paired with it."""

    parent: int
    name: str
    modified: datetime | None
    aliases: tuple[str, ...]


class _File(NamedTuple):
    """An in-use file: the links it is listed under and its $SI write time."""

    links: tuple[_Link, ...]
    si_modified: datetime | None


def parse_mft(handle: IO[bytes]) -> Iterator[MftLink]:
    """Yield each link of an in-use file that resolves to a full path, with aliases."""
    files = _read_files(handle)
    path_units: dict[int, int | None] = {ROOT_RECORD: 0}
    for number, file in files.items():
        if number == ROOT_RECORD:
            continue
        for link in file.links:
            directory_units = _directory_units(link.parent, files, path_units)
            if _joined_units(directory_units, link.name) is None:
                continue
            entry = MftEntry(number, file.si_modified, link.modified)
            yield MftLink(link.parent, link.name, link.aliases, entry)


def _read_files(handle: IO[bytes]) -> dict[int, _File]:
    """Read the in-use files of the stream with names from their extension records."""
    bases: dict[int, _Record] = {}
    extension_names: dict[int, list[_FileName]] = {}
    for number, raw in _iter_records(handle):
        record = _read_record(raw)
        if record is None:
            continue
        if record.base_reference:
            extension_names.setdefault(record.base_reference, []).extend(record.names)
        else:
            bases[number] = record
    files: dict[int, _File] = {}
    for number, base in bases.items():
        reference = (base.sequence_number << _RECORD_NUMBER_BITS) | number
        links = _links([*base.names, *extension_names.get(reference, ())])
        if links:
            files[number] = _File(links, base.si_modified)
    return files


def _record_size(handle: IO[bytes]) -> int:
    """Return the record size the first FILE record declares, else 1024, and rewind."""
    first = handle.read(_DEFAULT_RECORD_SIZE)
    handle.seek(0)
    if len(first) < _DEFAULT_RECORD_SIZE or not first.startswith(b"FILE"):
        return _DEFAULT_RECORD_SIZE
    declared = int(struct.unpack_from("<I", first, _RECORD_SIZE_OFFSET)[0])
    return declared if declared in _RECORD_SIZES else _DEFAULT_RECORD_SIZE


def _iter_records(handle: IO[bytes]) -> Iterator[tuple[int, bytes]]:
    """Yield each FILE record of the stream with its record number."""
    record_size = _record_size(handle)
    for number, record in enumerate(iter(lambda: handle.read(record_size), b"")):
        if len(record) < record_size:
            return
        if record.startswith(b"FILE"):
            yield number, record


def _apply_fixups(record: bytes) -> bytes | None:
    """Apply a record's fixups, None when a stride is torn or the array is invalid."""
    usa_offset, usa_count = struct.unpack_from("<HH", record, _RECORD_USA_FIELDS_OFFSET)
    usa_end = usa_offset + usa_count * _FIXUP_SIZE
    if usa_count < _MIN_USA_ENTRIES or usa_end > len(record):
        return None
    update_sequence_number = record[usa_offset : usa_offset + _FIXUP_SIZE]
    restored = bytearray(record)
    for index in range(1, usa_count):
        stride_end = index * _FIXUP_STRIDE
        stamp = slice(stride_end - _FIXUP_SIZE, stride_end)
        if stride_end > len(record) or record[stamp] != update_sequence_number:
            return None
        saved = usa_offset + index * _FIXUP_SIZE
        restored[stamp] = record[saved : saved + _FIXUP_SIZE]
    return bytes(restored)


def _read_record(raw: bytes) -> _Record | None:
    """Read an in-use FILE record, None when its fixups fail or it is out of use."""
    record = _apply_fixups(raw)
    if record is None:
        return None
    flags = struct.unpack_from("<H", record, _RECORD_FLAGS_OFFSET)[0]
    if not flags & _RECORD_IN_USE:
        return None
    si_modified: datetime | None = None
    names: list[_FileName] = []
    for kind, value in _resident_values(record):
        if kind == _STANDARD_INFORMATION_TYPE and len(value) >= _SI_TIMESTAMPS_SIZE:
            si_modified = _filetime(value, _SI_MODIFIED_OFFSET)
        elif kind == _FILE_NAME_TYPE:
            name = _file_name(value)
            if name is not None:
                names.append(name)
    base_reference = struct.unpack_from("<Q", record, _RECORD_BASE_REFERENCE_OFFSET)[0]
    sequence = struct.unpack_from("<H", record, _RECORD_SEQUENCE_NUMBER_OFFSET)[0]
    return _Record(base_reference, sequence, si_modified, tuple(names))


def _resident_values(record: bytes) -> Iterator[tuple[int, bytes]]:
    """Yield the type and value of each resident attribute up to the end marker."""
    offset = struct.unpack_from("<H", record, _RECORD_FIRST_ATTRIBUTE_OFFSET)[0]
    while offset + _RESIDENT_HEADER_SIZE <= len(record):
        kind, length = struct.unpack_from("<II", record, offset)
        if (
            kind == _ATTRIBUTE_END
            or length < _RESIDENT_HEADER_SIZE
            or offset + length > len(record)
        ):
            return
        if record[offset + _ATTRIBUTE_NON_RESIDENT_OFFSET] == 0:
            value_length, value_offset = struct.unpack_from(
                "<IH", record, offset + _ATTRIBUTE_VALUE_LENGTH_OFFSET
            )
            value_start = offset + value_offset
            if value_start + value_length <= offset + length:
                yield kind, record[value_start : value_start + value_length]
        offset += length


def _file_name(value: bytes) -> _FileName | None:
    """Unpack a $FILE_NAME value, None when its name is empty or overruns the value."""
    if len(value) < _FN_NAME_OFFSET:
        return None
    name_length = value[_FN_NAME_LENGTH_OFFSET]
    name_end = _FN_NAME_OFFSET + name_length * _UTF16_UNIT_SIZE
    if name_length == 0 or name_end > len(value):
        return None
    parent = struct.unpack_from("<Q", value, _FN_PARENT_OFFSET)[0]
    return _FileName(
        parent=parent & _RECORD_NUMBER_MASK,
        name=value[_FN_NAME_OFFSET:name_end].decode(_NAME_ENCODING, _NAME_ERRORS),
        namespace=value[_FN_NAMESPACE_OFFSET],
        modified=_filetime(value, _FN_MODIFIED_OFFSET),
    )


def _filetime(value: bytes, offset: int) -> datetime | None:
    """Read the FILETIME at an offset of a value, None past what a datetime holds."""
    try:
        return from_filetime(struct.unpack_from("<Q", value, offset)[0])
    except OverflowError:
        return None


def _links(names: Sequence[_FileName]) -> tuple[_Link, ...]:
    """Return a file's links with their 8.3 aliases, a lone alias taken as the link."""
    link_names = [name for name in names if name.namespace != _DOS_NAMESPACE]
    aliases = [name for name in names if name.namespace == _DOS_NAMESPACE]
    if not link_names:
        link_names, aliases = aliases[:1], aliases[1:]
    partners = _alias_partners(link_names)
    paired: dict[int, list[str]] = {}
    for alias in aliases:
        if alias.parent in partners:
            paired.setdefault(partners[alias.parent], []).append(alias.name)
    return tuple(
        _Link(name.parent, name.name, name.modified, tuple(paired.get(index, ())))
        for index, name in enumerate(link_names)
    )


def _alias_partners(link_names: Sequence[_FileName]) -> dict[int, int]:
    """Map each folder to the index of its Win32 name, else of its first name."""
    first_names: dict[int, int] = {}
    win32_names: dict[int, int] = {}
    for index, name in enumerate(link_names):
        first_names.setdefault(name.parent, index)
        if name.namespace == _WIN32_NAMESPACE:
            win32_names.setdefault(name.parent, index)
    return first_names | win32_names


def _directory_units(
    number: int, files: Mapping[int, _File], path_units: dict[int, int | None]
) -> int | None:
    """Return the memoized UTF-16 length of a directory's path, None without a path."""
    chain: dict[int, _Link] = {}
    current = number
    while current not in path_units:
        file = files.get(current)
        if file is None or current in chain:
            for lost in (*chain, current):
                path_units[lost] = None
            return None
        chain[current] = file.links[0]
        current = file.links[0].parent
    units = path_units[current]
    for walked, link in reversed(chain.items()):
        units = _joined_units(units, link.name)
        path_units[walked] = units
    return units


def _joined_units(directory_units: int | None, name: str) -> int | None:
    """Return the length of a name joined to a directory, None past the path limit."""
    if directory_units is None:
        return None
    separator_units = 1 if directory_units else 0
    units = directory_units + separator_units + _utf16_units(name)
    return units if units <= _MAX_WINDOWS_PATH_UNITS else None


def _utf16_units(text: str) -> int:
    """Count the UTF-16 code units a text takes, the unit Windows bounds paths in."""
    return len(text.encode(_NAME_ENCODING, _NAME_ERRORS)) // _UTF16_UNIT_SIZE
