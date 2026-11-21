"""Tests for the $MFT parser: records, fixups, attributes, paths and timestamps."""

from __future__ import annotations

import io
import struct
from collections.abc import Sequence
from datetime import UTC, datetime

import pytest
from pyrsistencesniper.windows.mft import MftEntry, from_filetime, parse_mft

_SECTOR_SIZE = 512
_USA_OFFSET = 0x30
_ATTR_HEADER_SIZE = 0x18
_ATTR_END = 0xFFFFFFFF
_ATTR_STANDARD_INFORMATION = 0x10
_ATTR_FILE_NAME = 0x30
_ATTR_DATA = 0x80
_USN = b"\x99\x99"
_FLAG_IN_USE = 0x01
_ROOT = 5
_NAMESPACE_POSIX = 0
_NAMESPACE_WIN32 = 1
_NAMESPACE_DOS = 2
_MAX_DEPTH = 255

_CREATED_FT = 134291499241660537
SI_MODIFIED_FT = 134291499251660537
FN_MODIFIED_FT = 134291499271660537
_OTHER_FN_MODIFIED_FT = 134291499291660537

SI_MODIFIED_DT = datetime(2026, 7, 21, 23, 25, 25, 166053, tzinfo=UTC)
FN_MODIFIED_DT = datetime(2026, 7, 21, 23, 25, 27, 166053, tzinfo=UTC)
_OTHER_FN_MODIFIED_DT = datetime(2026, 7, 21, 23, 25, 29, 166053, tzinfo=UTC)


def resident_attribute(attr_type: int, value: bytes) -> bytes:
    """Build one resident attribute, padded to the 8-byte alignment NTFS uses."""
    length = _ATTR_HEADER_SIZE + len(value)
    length += (-length) % 8
    attribute = bytearray(length)
    struct.pack_into("<II", attribute, 0x00, attr_type, length)
    struct.pack_into("<I", attribute, 0x10, len(value))
    struct.pack_into("<H", attribute, 0x14, _ATTR_HEADER_SIZE)
    attribute[_ATTR_HEADER_SIZE : _ATTR_HEADER_SIZE + len(value)] = value
    return bytes(attribute)


def standard_information(modified_filetime: int = SI_MODIFIED_FT) -> bytes:
    """Build a $STANDARD_INFORMATION attribute carrying one modification time."""
    value = struct.pack(
        "<QQQQ", _CREATED_FT, modified_filetime, modified_filetime, modified_filetime
    )
    return resident_attribute(_ATTR_STANDARD_INFORMATION, value)


def file_name(
    parent: int,
    name: str,
    modified_filetime: int = FN_MODIFIED_FT,
    namespace: int = _NAMESPACE_WIN32,
) -> bytes:
    """Build a $FILE_NAME attribute naming a file below a parent record."""
    encoded = name.encode("utf-16-le")
    value = bytearray(0x42 + len(encoded))
    struct.pack_into("<QQ", value, 0x00, parent, _CREATED_FT)
    struct.pack_into("<QQQ", value, 0x10, *(modified_filetime,) * 3)
    value[0x40] = len(encoded) // 2
    value[0x41] = namespace
    value[0x42:] = encoded
    return resident_attribute(_ATTR_FILE_NAME, bytes(value))


def build_file_record(
    record_number: int,
    parent: int,
    name: str,
    si_modified_filetime: int = SI_MODIFIED_FT,
    fn_modified_filetime: int = FN_MODIFIED_FT,
    *,
    base_reference: int = 0,
    record_size: int = 1024,
    attributes: Sequence[bytes] | None = None,
) -> bytes:
    """Build a FILE record with valid fixups, of a live file unless told otherwise."""
    usa_count = record_size // _SECTOR_SIZE + 1
    attributes_offset = _USA_OFFSET + usa_count * 2
    attributes_offset += (-attributes_offset) % 8
    record = bytearray(record_size)
    record[0:4] = b"FILE"
    struct.pack_into("<HH", record, 0x04, _USA_OFFSET, usa_count)
    struct.pack_into("<HH", record, 0x10, 1, 1)
    struct.pack_into("<HH", record, 0x14, attributes_offset, _FLAG_IN_USE)
    struct.pack_into("<I", record, 0x1C, record_size)
    struct.pack_into("<Q", record, 0x20, base_reference)
    struct.pack_into("<I", record, 0x2C, record_number)

    if attributes is None:
        attributes = (
            standard_information(si_modified_filetime),
            file_name(parent, name, fn_modified_filetime),
        )
    offset = attributes_offset
    for attribute in attributes:
        record[offset : offset + len(attribute)] = attribute
        offset += len(attribute)
    struct.pack_into("<II", record, offset, _ATTR_END, 0)
    struct.pack_into("<I", record, 0x18, offset + 8)

    record[_USA_OFFSET : _USA_OFFSET + 2] = _USN
    for index in range(1, usa_count):
        sector_end = index * _SECTOR_SIZE
        saved = _USA_OFFSET + index * 2
        record[saved : saved + 2] = record[sector_end - 2 : sector_end]
        record[sector_end - 2 : sector_end] = _USN
    return bytes(record)


def _padding(count: int, record_size: int = 1024) -> bytes:
    """Return blank records so the next record lands on a chosen number."""
    return bytes(record_size * count)


def _entries(data: bytes) -> list[MftEntry]:
    """Parse raw bytes as an $MFT and collect the entries into a list."""
    return list(parse_mft(io.BytesIO(data)))


def _paths(data: bytes) -> dict[int, str]:
    """Parse raw bytes as an $MFT and map each record number to its path."""
    return {entry.record_number: entry.path for entry in _entries(data)}


def _patched(attribute: bytes, offset: int, fmt: str, value: int) -> bytes:
    """Return an attribute with one header field overwritten."""
    patched = bytearray(attribute)
    struct.pack_into(fmt, patched, offset, value)
    return bytes(patched)


@pytest.mark.parametrize(
    ("filetime", "expected"),
    [
        pytest.param(0, datetime(1601, 1, 1, tzinfo=UTC), id="epoch"),
        pytest.param(
            134291499241660537,
            datetime(2026, 7, 21, 23, 25, 24, 166053, tzinfo=UTC),
            id="known_value",
        ),
    ],
)
def test_from_filetime(filetime: int, expected: datetime) -> None:
    """A FILETIME counts 100 ns ticks from 1601 and converts to aware UTC."""
    assert from_filetime(filetime) == expected
    assert from_filetime(filetime).utcoffset() == expected.utcoffset()


def test_record_under_the_root_yields_its_name_and_both_modification_times() -> None:
    """A child of the root needs no parent lookup, and both write times decode."""
    entries = _entries(build_file_record(0, parent=_ROOT, name="evil.exe"))

    assert entries == [MftEntry(0, "evil.exe", SI_MODIFIED_DT, FN_MODIFIED_DT)]


def test_parent_chain_reconstructs_the_full_path() -> None:
    """Full paths are what lookups key on, whichever record comes first."""
    data = _padding(6)
    data += build_file_record(6, parent=7, name="evil.exe")
    data += build_file_record(7, parent=8, name="System32")
    data += build_file_record(8, parent=_ROOT, name="Windows")

    assert _paths(data) == {
        6: r"Windows\System32\evil.exe",
        7: r"Windows\System32",
        8: "Windows",
    }


@pytest.mark.parametrize("record_size", [1024, 2048, 4096])
def test_record_size_is_read_from_the_first_record(record_size: int) -> None:
    """A 4K-native volume stores larger records, and each still parses whole."""
    long_name = "n" * 200
    data = _padding(6, record_size)
    data += build_file_record(6, parent=_ROOT, name="Windows", record_size=record_size)
    data += build_file_record(7, parent=6, name=long_name, record_size=record_size)
    header = build_file_record(0, parent=_ROOT, name="$MFT", record_size=record_size)

    assert _paths(header + data[record_size:]) == {
        0: "$MFT",
        6: "Windows",
        7: f"Windows\\{long_name}",
    }


def test_record_size_no_volume_uses_falls_back_to_the_default() -> None:
    """A first record declaring a size NTFS never uses is read at 1024 bytes."""
    header = bytearray(build_file_record(0, parent=_ROOT, name="first.exe"))
    struct.pack_into("<I", header, 0x1C, 3000)
    data = bytes(header) + build_file_record(1, parent=_ROOT, name="second.exe")

    assert _paths(data) == {0: "first.exe", 1: "second.exe"}


def test_extension_record_is_skipped() -> None:
    """An extension record repeats its base file's name and would double-count."""
    data = build_file_record(
        0, parent=_ROOT, name="ghost.exe", base_reference=0x0001000000000006
    )
    data += build_file_record(1, parent=_ROOT, name="real.exe")

    assert _paths(data) == {1: "real.exe"}


def test_record_no_longer_in_use_does_not_answer_for_a_live_file() -> None:
    """A deleted file's record is skipped, so the live record of that name answers."""
    deleted = bytearray(build_file_record(0, parent=_ROOT, name="svc.exe"))
    struct.pack_into("<H", deleted, 0x16, 0)
    data = bytes(deleted) + build_file_record(1, parent=_ROOT, name="svc.exe")

    assert _paths(data) == {1: "svc.exe"}


def test_root_directory_record_is_not_an_entry_of_its_own() -> None:
    """The root has no path below itself, so it yields no entry to look up."""
    data = _padding(_ROOT) + build_file_record(_ROOT, parent=_ROOT, name=".")
    data += build_file_record(_ROOT + 1, parent=_ROOT, name="boot.ini")

    assert _paths(data) == {_ROOT + 1: "boot.ini"}


@pytest.mark.parametrize(
    ("first_namespace", "second_namespace", "expected"),
    [
        pytest.param(
            _NAMESPACE_DOS,
            _NAMESPACE_WIN32,
            MftEntry(0, "second.exe", SI_MODIFIED_DT, _OTHER_FN_MODIFIED_DT),
            id="long_name_replaces_a_short_one",
        ),
        pytest.param(
            _NAMESPACE_WIN32,
            _NAMESPACE_DOS,
            MftEntry(0, "first.exe", SI_MODIFIED_DT, FN_MODIFIED_DT),
            id="short_name_never_replaces_a_long_one",
        ),
        pytest.param(
            _NAMESPACE_WIN32,
            _NAMESPACE_POSIX,
            MftEntry(0, "first.exe", SI_MODIFIED_DT, FN_MODIFIED_DT),
            id="first_long_name_wins",
        ),
        pytest.param(
            _NAMESPACE_DOS,
            _NAMESPACE_DOS,
            MftEntry(0, "first.exe", SI_MODIFIED_DT, FN_MODIFIED_DT),
            id="first_short_name_stays",
        ),
    ],
)
def test_file_name_choice_between_two_names(
    first_namespace: int, second_namespace: int, expected: MftEntry
) -> None:
    """Evidence paths are long names; an 8.3 alias would never match a lookup."""
    record = build_file_record(
        0,
        parent=_ROOT,
        name="",
        attributes=(
            standard_information(),
            file_name(_ROOT, "first.exe", FN_MODIFIED_FT, first_namespace),
            file_name(_ROOT, "second.exe", _OTHER_FN_MODIFIED_FT, second_namespace),
        ),
    )

    assert _entries(record) == [expected]


def test_record_with_a_torn_sector_is_skipped_and_the_next_one_parses() -> None:
    """A failed fixup means torn data; parsing must go on to the next record."""
    torn = bytearray(build_file_record(0, parent=_ROOT, name="broken.exe"))
    torn[_SECTOR_SIZE - 2] ^= 0xFF
    data = bytes(torn) + build_file_record(1, parent=_ROOT, name="ok.exe")

    assert _paths(data) == {1: "ok.exe"}


@pytest.mark.parametrize(
    ("usa_offset", "usa_count"),
    [
        pytest.param(_USA_OFFSET, 1, id="too_few_entries"),
        pytest.param(_USA_OFFSET, 0x400, id="array_longer_than_the_record"),
        pytest.param(0x3FE, 3, id="array_starting_at_the_record_end"),
    ],
)
def test_record_with_an_invalid_update_sequence_array_is_skipped(
    usa_offset: int, usa_count: int
) -> None:
    """An update sequence array that cannot lie in the record is never applied."""
    damaged = bytearray(build_file_record(0, parent=_ROOT, name="broken.exe"))
    struct.pack_into("<HH", damaged, 0x04, usa_offset, usa_count)
    data = bytes(damaged) + build_file_record(1, parent=_ROOT, name="ok.exe")

    assert _paths(data) == {1: "ok.exe"}


def test_truncated_final_record_is_ignored() -> None:
    """A short tail from a partial acquisition costs only the last record."""
    data = build_file_record(0, parent=_ROOT, name="kept.exe")
    data += b"FILE" + bytes(100)

    assert _paths(data) == {0: "kept.exe"}


def test_record_with_an_out_of_range_filetime_is_skipped() -> None:
    """A FILETIME no datetime can hold costs only its own record."""
    wiped = build_file_record(
        0, parent=_ROOT, name="wiped.exe", si_modified_filetime=0xFFFFFFFFFFFFFFFF
    )
    data = wiped + build_file_record(1, parent=_ROOT, name="ok.exe")

    assert _paths(data) == {1: "ok.exe"}


@pytest.mark.parametrize(
    "attributes",
    [
        pytest.param(
            (
                _patched(standard_information(), 0x04, "<I", 0),
                file_name(_ROOT, "evil.exe"),
            ),
            id="attribute_of_no_length",
        ),
        pytest.param(
            (
                _patched(standard_information(), 0x04, "<I", 0x10000),
                file_name(_ROOT, "evil.exe"),
            ),
            id="attribute_running_past_the_record",
        ),
        pytest.param(
            (
                standard_information(),
                _patched(
                    file_name(_ROOT, "evil.exe"), _ATTR_HEADER_SIZE + 0x40, "B", 200
                ),
            ),
            id="name_longer_than_its_attribute",
        ),
        pytest.param(
            (
                standard_information(),
                resident_attribute(_ATTR_FILE_NAME, bytes(0x41)),
            ),
            id="file_name_shorter_than_its_header",
        ),
        pytest.param(
            (standard_information(), file_name(_ROOT, "")), id="empty_file_name"
        ),
        pytest.param((standard_information(),), id="no_file_name"),
    ],
)
def test_record_whose_file_name_cannot_be_read_is_dropped(
    attributes: tuple[bytes, ...],
) -> None:
    """A malformed attribute ends the walk of its record and costs nothing more."""
    damaged = build_file_record(0, parent=_ROOT, name="", attributes=attributes)
    data = damaged + build_file_record(1, parent=_ROOT, name="ok.exe")

    assert _paths(data) == {1: "ok.exe"}


@pytest.mark.parametrize(
    "first_attribute",
    [
        pytest.param(
            _patched(standard_information(), 0x10, "<I", 0x1000),
            id="value_running_past_its_attribute",
        ),
        pytest.param(
            resident_attribute(_ATTR_STANDARD_INFORMATION, bytes(24)),
            id="standard_information_too_short",
        ),
        pytest.param(
            _patched(file_name(_ROOT, "decoy.exe"), 0x08, "B", 1),
            id="non_resident_attribute",
        ),
        pytest.param(
            resident_attribute(_ATTR_DATA, b"MZ" + bytes(62)), id="unrelated_attribute"
        ),
    ],
)
def test_attribute_that_cannot_be_used_is_passed_over(first_attribute: bytes) -> None:
    """An unusable attribute is skipped and the file name after it is still read."""
    record = build_file_record(
        0,
        parent=_ROOT,
        name="",
        attributes=(first_attribute, file_name(_ROOT, "evil.exe")),
    )

    assert _entries(record) == [MftEntry(0, "evil.exe", None, FN_MODIFIED_DT)]


def test_parent_cycle_yields_none_of_its_records() -> None:
    """Records naming each other as parent have no path, and the walk still ends."""
    data = _padding(6)
    data += build_file_record(6, parent=7, name="a")
    data += build_file_record(7, parent=8, name="b")
    data += build_file_record(8, parent=6, name="c")
    data += build_file_record(9, parent=9, name="own_parent")
    data += build_file_record(10, parent=7, name="below_the_cycle.exe")
    data += build_file_record(11, parent=_ROOT, name="ok.exe")

    assert _paths(data) == {11: "ok.exe"}


def test_orphaned_parent_yields_neither_the_record_nor_what_lies_below() -> None:
    """A record whose parent is not in the $MFT has no path to report."""
    data = _padding(6)
    data += build_file_record(6, parent=99, name="orphan")
    data += build_file_record(7, parent=6, name="below_the_orphan.exe")
    data += build_file_record(8, parent=_ROOT, name="ok.exe")

    assert _paths(data) == {8: "ok.exe"}


def _nested_chain(depth: int) -> bytes:
    """Build records nested to a depth, deepest first so no parent is known yet."""
    data = _padding(6)
    for index in range(depth):
        number = 6 + index
        parent = _ROOT if index == depth - 1 else number + 1
        data += build_file_record(number, parent=parent, name=f"d{index}")
    return data


def test_path_at_the_depth_bound_is_resolved() -> None:
    """The deepest path NTFS can hold still resolves in one walk."""
    depth = _MAX_DEPTH + 1

    paths = _paths(_nested_chain(depth))

    assert len(paths) == depth
    assert paths[6] == "\\".join(f"d{index}" for index in reversed(range(depth)))


def test_path_past_the_depth_bound_is_dropped() -> None:
    """A chain longer than any real path is refused."""
    assert _paths(_nested_chain(_MAX_DEPTH + 2)) == {}
