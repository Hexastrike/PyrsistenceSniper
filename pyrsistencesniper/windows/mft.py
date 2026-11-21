"""Minimal $MFT parser: FILE records, $SI and $FN timestamps, full paths."""

from __future__ import annotations

import logging
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import IO, NamedTuple

logger = logging.getLogger(__name__)

_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)
_FILE_SIGNATURE = b"FILE"
# A record is 1024 bytes on most volumes and 4096 on 4K-native ones. The size a
# volume uses is stated in each record header and read from the first one.
_DEFAULT_RECORD_SIZE = 1024
_RECORD_SIZES = frozenset({1024, 2048, 4096})
_RECORD_SIZE_OFFSET = 0x1C
_SECTOR_SIZE = 512
_FLAGS_OFFSET = 0x16
_FLAG_IN_USE = 0x01
_ROOT_RECORD = 5
_ATTR_END = 0xFFFFFFFF
_ATTR_STANDARD_INFORMATION = 0x10
_ATTR_FILE_NAME = 0x30
_NAMESPACE_DOS = 2
_MAX_PATH_DEPTH = 255
_MIN_ATTR_LENGTH = 24
_MIN_SI_LENGTH = 32
_MIN_FN_LENGTH = 0x42
_MIN_USA_ENTRIES = 2


def from_filetime(filetime: int) -> datetime:
    """Convert a Windows FILETIME (100 ns ticks since 1601) to aware UTC."""
    return _FILETIME_EPOCH + timedelta(microseconds=filetime // 10)


@dataclass(frozen=True, slots=True)
class MftEntry:
    """Modification times and full path recovered from one $MFT FILE record."""

    record_number: int
    path: str
    si_modified: datetime | None
    fn_modified: datetime | None


class _FileName(NamedTuple):
    """The fields of one $FILE_NAME attribute this parser uses."""

    parent: int
    modified: datetime
    namespace: int
    name: str


class _RawRecord(NamedTuple):
    """Per-record fields collected before paths can be resolved."""

    parent: int
    name: str
    si_modified: datetime | None
    fn_modified: datetime | None


def parse_mft(handle: IO[bytes]) -> Iterator[MftEntry]:
    """Yield an MftEntry per resolvable FILE record in the stream."""
    # Corrupt records are skipped one by one; extension records (non-zero base
    # reference) are dropped because they never carry their own identity.
    raw: dict[int, _RawRecord] = {}
    for number, record in _iter_records(handle):
        try:
            parsed = _parse_record(record)
        except (struct.error, ValueError, UnicodeDecodeError, OverflowError):
            logger.debug("Skipping unparsable MFT record %d", number, exc_info=True)
            continue
        if parsed is not None:
            raw[number] = parsed

    paths: dict[int, str | None] = {_ROOT_RECORD: ""}
    for number, entry in raw.items():
        path = _resolve_path(number, raw, paths)
        if path:
            yield MftEntry(number, path, entry.si_modified, entry.fn_modified)


def _record_size(handle: IO[bytes]) -> int:
    """Return the record size the first FILE record declares, then rewind."""
    header = handle.read(_RECORD_SIZE_OFFSET + 4)
    handle.seek(0)
    if len(header) < _RECORD_SIZE_OFFSET + 4 or not header.startswith(_FILE_SIGNATURE):
        return _DEFAULT_RECORD_SIZE
    declared = int(struct.unpack_from("<I", header, _RECORD_SIZE_OFFSET)[0])
    return declared if declared in _RECORD_SIZES else _DEFAULT_RECORD_SIZE


def _iter_records(handle: IO[bytes]) -> Iterator[tuple[int, bytes]]:
    """Yield each fixed-size FILE record in the stream with its number."""
    record_size = _record_size(handle)
    number = 0
    while True:
        record = handle.read(record_size)
        if len(record) < record_size:
            return
        if record.startswith(_FILE_SIGNATURE):
            yield number, record
        number += 1


def _apply_fixups(record: bytes) -> bytes:
    """Restore the per-sector bytes NTFS replaced with the update sequence."""
    usa_offset, usa_count = struct.unpack_from("<HH", record, 4)
    if usa_count < _MIN_USA_ENTRIES or usa_offset + usa_count * 2 > len(record):
        raise ValueError("invalid update sequence array")
    fixed = bytearray(record)
    usn = record[usa_offset : usa_offset + 2]
    for index in range(1, usa_count):
        sector_end = index * _SECTOR_SIZE
        if sector_end > len(fixed) or fixed[sector_end - 2 : sector_end] != usn:
            raise ValueError("update sequence mismatch")
        saved = usa_offset + index * 2
        fixed[sector_end - 2 : sector_end] = record[saved : saved + 2]
    return bytes(fixed)


def _resident_attributes(record: bytes) -> Iterator[tuple[int, bytes]]:
    """Yield the type and value of every resident attribute of a FILE record."""
    offset = struct.unpack_from("<H", record, 0x14)[0]
    while offset + 8 <= len(record):
        attr_type, attr_length = struct.unpack_from("<II", record, offset)
        if (
            attr_type == _ATTR_END
            or attr_length < _MIN_ATTR_LENGTH
            or offset + attr_length > len(record)
        ):
            return
        is_resident = record[offset + 8] == 0
        if is_resident:
            value_length = struct.unpack_from("<I", record, offset + 0x10)[0]
            value_start = offset + struct.unpack_from("<H", record, offset + 0x14)[0]
            if value_start + value_length <= offset + attr_length:
                yield attr_type, record[value_start : value_start + value_length]
        offset += attr_length


def _parse_record(record: bytes) -> _RawRecord | None:
    """Read one base FILE record into its name, parent and modification times."""
    fixed = _apply_fixups(record)
    base_reference = struct.unpack_from("<Q", fixed, 0x20)[0]
    # A record no longer in use still names the file it once described. Left
    # in, it would answer for a live file that has taken over the same path.
    in_use = struct.unpack_from("<H", fixed, _FLAGS_OFFSET)[0] & _FLAG_IN_USE
    if base_reference != 0 or not in_use:
        return None

    si_modified: datetime | None = None
    file_name: _FileName | None = None
    for attr_type, value in _resident_attributes(fixed):
        if attr_type == _ATTR_STANDARD_INFORMATION and len(value) >= _MIN_SI_LENGTH:
            si_modified = from_filetime(struct.unpack_from("<Q", value, 8)[0])
        elif attr_type == _ATTR_FILE_NAME and len(value) >= _MIN_FN_LENGTH:
            candidate = _parse_file_name(value)
            # The first $FN wins; only an 8.3 DOS short name is replaced by a
            # later long one.
            if candidate is not None and (
                file_name is None
                or (
                    file_name.namespace == _NAMESPACE_DOS
                    and candidate.namespace != _NAMESPACE_DOS
                )
            ):
                file_name = candidate

    if file_name is None or not file_name.name:
        return None
    return _RawRecord(file_name.parent, file_name.name, si_modified, file_name.modified)


def _parse_file_name(value: bytes) -> _FileName | None:
    """Unpack a $FN attribute into parent, modification time, namespace and name."""
    name_end = 0x42 + value[0x40] * 2
    if name_end > len(value):
        return None
    return _FileName(
        parent=struct.unpack_from("<Q", value, 0)[0] & 0x0000FFFFFFFFFFFF,
        modified=from_filetime(struct.unpack_from("<Q", value, 0x10)[0]),
        namespace=value[0x41],
        name=value[0x42:name_end].decode("utf-16-le"),
    )


def _resolve_path(
    number: int,
    raw: dict[int, _RawRecord],
    paths: dict[int, str | None],
) -> str | None:
    """Walk parent references to a full path, memoizing every record on the way."""
    chain: list[int] = []
    current = number
    while current not in paths:
        entry = raw.get(current)
        if entry is None or len(chain) > _MAX_PATH_DEPTH or current in chain:
            for orphan in chain:
                paths[orphan] = None
            paths[current] = None
            return None
        chain.append(current)
        current = entry.parent

    for record in reversed(chain):
        parent_path = paths[current]
        if parent_path is None:
            paths[record] = None
        else:
            name = raw[record].name
            paths[record] = f"{parent_path}\\{name}" if parent_path else name
        current = record
    return paths[number]
