"""Tests for the $MFT parser: records, fixups, attributes, names, paths and times."""

from __future__ import annotations

import io
import struct
from collections.abc import Sequence
from datetime import UTC, datetime

import pytest
from pyrsistencesniper.windows.mft import MftEntry, MftLink, from_filetime, parse_mft

ROOT_RECORD = 5
POSIX_NAMESPACE = 0
DOS_NAMESPACE = 2

_RECORD_SIZE = 1024
_RECORD_USA_FIELDS_OFFSET = 0x04
_RECORD_SEQUENCE_NUMBER_OFFSET = 0x10
_RECORD_FIRST_ATTRIBUTE_OFFSET = 0x14
_RECORD_FLAGS_OFFSET = 0x16
_RECORD_BYTES_IN_USE_OFFSET = 0x18
_RECORD_SIZE_OFFSET = 0x1C
_RECORD_BASE_REFERENCE_OFFSET = 0x20
_RECORD_NUMBER_OFFSET = 0x2C
_RECORD_NUMBER_BITS = 48
_USA_OFFSET = 0x30
_UPDATE_SEQUENCE_NUMBER = b"\x99\x99"
_FIXUP_SIZE = len(_UPDATE_SEQUENCE_NUMBER)
_FIXUP_STRIDE = 512
_RECORD_IN_USE = 0x01
_SEQUENCE_NUMBER = 1
_LINK_COUNT = 1
CHAIN_START_RECORD = ROOT_RECORD + 1

_ATTRIBUTE_ALIGNMENT = 8
_ATTRIBUTE_TYPE_OFFSET = 0x00
_ATTRIBUTE_LENGTH_OFFSET = 0x04
_ATTRIBUTE_NON_RESIDENT_OFFSET = 0x08
_ATTRIBUTE_VALUE_LENGTH_OFFSET = 0x10
_RESIDENT_HEADER_SIZE = 0x18
_ATTRIBUTE_END = 0xFFFFFFFF
_ATTRIBUTE_END_SIZE = 8
_STANDARD_INFORMATION_TYPE = 0x10
_FILE_NAME_TYPE = 0x30
_DATA_TYPE = 0x80

_FN_PARENT_OFFSET = 0x00
_FN_MODIFIED_OFFSET = 0x10
_FN_NAME_LENGTH_OFFSET = 0x40
_FN_NAMESPACE_OFFSET = 0x41
_FN_NAME_OFFSET = 0x42
_NAME_ENCODING = "utf-16-le"
_NAME_ERRORS = "surrogatepass"
_UTF16_UNIT_SIZE = 2
_WIN32_NAMESPACE = 1

NTFS_NAME_UNITS = 255
_MAX_WINDOWS_PATH_UNITS = 32_767
_FILETIME_PAST_YEAR_9999 = 0xFFFF_FFFF_FFFF_FFFF

_CREATED_FT = 134_291_499_241_660_537
SI_MODIFIED_FT = 134_291_499_251_660_537
_FN_MODIFIED_FT = 134_291_499_271_660_537
_OTHER_FN_MODIFIED_FT = 134_291_499_291_660_537

SI_MODIFIED_DT = datetime(2026, 7, 21, 23, 25, 25, 166053, tzinfo=UTC)
FN_MODIFIED_DT = datetime(2026, 7, 21, 23, 25, 27, 166053, tzinfo=UTC)
_OTHER_FN_MODIFIED_DT = datetime(2026, 7, 21, 23, 25, 29, 166053, tzinfo=UTC)


def _aligned(offset: int) -> int:
    """Round an offset up to the 8-byte alignment NTFS keeps attributes at."""
    return offset + (-offset) % _ATTRIBUTE_ALIGNMENT


def _resident_attribute(attribute_type: int, value: bytes) -> bytes:
    """Build one resident attribute, padded to the 8-byte alignment NTFS uses."""
    length = _aligned(_RESIDENT_HEADER_SIZE + len(value))
    attribute = bytearray(length)
    struct.pack_into("<II", attribute, _ATTRIBUTE_TYPE_OFFSET, attribute_type, length)
    struct.pack_into(
        "<IH",
        attribute,
        _ATTRIBUTE_VALUE_LENGTH_OFFSET,
        len(value),
        _RESIDENT_HEADER_SIZE,
    )
    attribute[_RESIDENT_HEADER_SIZE : _RESIDENT_HEADER_SIZE + len(value)] = value
    return bytes(attribute)


def _standard_information(modified_filetime: int = SI_MODIFIED_FT) -> bytes:
    """Build a $STANDARD_INFORMATION attribute carrying one modification time."""
    value = struct.pack(
        "<QQQQ", _CREATED_FT, modified_filetime, modified_filetime, modified_filetime
    )
    return _resident_attribute(_STANDARD_INFORMATION_TYPE, value)


def file_name(
    parent: int,
    name: str,
    modified_filetime: int = _FN_MODIFIED_FT,
    namespace: int = _WIN32_NAMESPACE,
) -> bytes:
    """Build a $FILE_NAME attribute naming a file below a parent record."""
    encoded = name.encode(_NAME_ENCODING, _NAME_ERRORS)
    value = bytearray(_FN_NAME_OFFSET + len(encoded))
    struct.pack_into("<QQ", value, _FN_PARENT_OFFSET, parent, _CREATED_FT)
    struct.pack_into("<QQQ", value, _FN_MODIFIED_OFFSET, *(modified_filetime,) * 3)
    value[_FN_NAME_LENGTH_OFFSET] = len(encoded) // _UTF16_UNIT_SIZE
    value[_FN_NAMESPACE_OFFSET] = namespace
    value[_FN_NAME_OFFSET:] = encoded
    return _resident_attribute(_FILE_NAME_TYPE, bytes(value))


def build_file_record(
    record_number: int,
    parent: int,
    name: str,
    si_modified_filetime: int = SI_MODIFIED_FT,
    fn_modified_filetime: int = _FN_MODIFIED_FT,
    *,
    base_reference: int = 0,
    record_size: int = _RECORD_SIZE,
    attributes: Sequence[bytes] | None = None,
) -> bytes:
    """Build an in-use FILE record with valid fixups, holding $SI and $FN by default."""
    usa_count = record_size // _FIXUP_STRIDE + 1
    attributes_offset = _aligned(_USA_OFFSET + usa_count * _FIXUP_SIZE)
    record = bytearray(record_size)
    record[:4] = b"FILE"
    struct.pack_into("<HH", record, _RECORD_USA_FIELDS_OFFSET, _USA_OFFSET, usa_count)
    struct.pack_into(
        "<HH", record, _RECORD_SEQUENCE_NUMBER_OFFSET, _SEQUENCE_NUMBER, _LINK_COUNT
    )
    struct.pack_into(
        "<HH", record, _RECORD_FIRST_ATTRIBUTE_OFFSET, attributes_offset, _RECORD_IN_USE
    )
    struct.pack_into("<I", record, _RECORD_SIZE_OFFSET, record_size)
    struct.pack_into("<Q", record, _RECORD_BASE_REFERENCE_OFFSET, base_reference)
    struct.pack_into("<I", record, _RECORD_NUMBER_OFFSET, record_number)

    if attributes is None:
        attributes = (
            _standard_information(si_modified_filetime),
            file_name(parent, name, fn_modified_filetime),
        )
    offset = attributes_offset
    for attribute in attributes:
        record[offset : offset + len(attribute)] = attribute
        offset += len(attribute)
    struct.pack_into("<II", record, offset, _ATTRIBUTE_END, 0)
    struct.pack_into(
        "<I", record, _RECORD_BYTES_IN_USE_OFFSET, offset + _ATTRIBUTE_END_SIZE
    )

    record[_USA_OFFSET : _USA_OFFSET + _FIXUP_SIZE] = _UPDATE_SEQUENCE_NUMBER
    for index in range(1, usa_count):
        stride_end = index * _FIXUP_STRIDE
        stamp = slice(stride_end - _FIXUP_SIZE, stride_end)
        saved = _USA_OFFSET + index * _FIXUP_SIZE
        record[saved : saved + _FIXUP_SIZE] = record[stamp]
        record[stamp] = _UPDATE_SEQUENCE_NUMBER
    return bytes(record)


def _reference(record_number: int) -> int:
    """Return a record's file reference with the sequence number the builder writes."""
    return (_SEQUENCE_NUMBER << _RECORD_NUMBER_BITS) | record_number


def _padding(count: int, record_size: int = _RECORD_SIZE) -> bytes:
    """Return blank records so the next record lands on a chosen number."""
    return bytes(record_size * count)


def _links(mft: bytes) -> list[MftLink]:
    """Parse raw bytes as an $MFT and collect its links into a list."""
    return list(parse_mft(io.BytesIO(mft)))


def _entries(mft: bytes) -> list[MftEntry]:
    """Parse raw bytes as an $MFT and list the entry of each link."""
    return [link.entry for link in _links(mft)]


def _names(mft: bytes) -> list[tuple[int, int, str]]:
    """Parse raw bytes as an $MFT and list each link's record, folder and name."""
    return [
        (link.entry.record_number, link.directory, link.name) for link in _links(mft)
    ]


def _utf16_units(text: str) -> int:
    """Count the UTF-16 code units a text takes."""
    return len(text.encode(_NAME_ENCODING, _NAME_ERRORS)) // _UTF16_UNIT_SIZE


def _patched(attribute: bytes, offset: int, fmt: str, value: int) -> bytes:
    """Return an attribute with the field at an offset overwritten."""
    patched = bytearray(attribute)
    struct.pack_into(fmt, patched, offset, value)
    return bytes(patched)


def nested_chain(names: Sequence[str]) -> bytes:
    """Build nested folders, the deepest first and the last directly below the root."""
    mft = _padding(CHAIN_START_RECORD)
    for index, name in enumerate(names):
        number = CHAIN_START_RECORD + index
        parent = ROOT_RECORD if index == len(names) - 1 else number + 1
        mft += build_file_record(number, parent=parent, name=name)
    return mft


@pytest.mark.parametrize(
    ("filetime", "expected"),
    [
        pytest.param(0, datetime(1601, 1, 1, tzinfo=UTC), id="epoch"),
        pytest.param(
            _CREATED_FT,
            datetime(2026, 7, 21, 23, 25, 24, 166053, tzinfo=UTC),
            id="known_value",
        ),
    ],
)
def test_filetime_converts_to_aware_utc(filetime: int, expected: datetime) -> None:
    """A FILETIME counts 100 ns ticks from 1601 and converts to aware UTC."""
    assert from_filetime(filetime) == expected
    assert from_filetime(filetime).utcoffset() == expected.utcoffset()


def test_record_under_the_root_yields_its_name_and_both_modification_times() -> None:
    """A child of the root needs no parent lookup, and both write times decode."""
    links = _links(build_file_record(0, parent=ROOT_RECORD, name="evil.exe"))

    assert links == [
        MftLink(
            ROOT_RECORD,
            "evil.exe",
            (),
            MftEntry(0, SI_MODIFIED_DT, FN_MODIFIED_DT),
        )
    ]


def test_parent_chain_reconstructs_the_full_path() -> None:
    """A child listed before its parents still resolves to a full path."""
    mft = _padding(6)
    mft += build_file_record(6, parent=7, name="evil.exe")
    mft += build_file_record(7, parent=8, name="System32")
    mft += build_file_record(8, parent=ROOT_RECORD, name="Windows")

    assert _names(mft) == [
        (6, 7, "evil.exe"),
        (7, 8, "System32"),
        (8, ROOT_RECORD, "Windows"),
    ]


@pytest.mark.parametrize("record_size", [_RECORD_SIZE, 2048, 4096])
def test_record_size_is_read_from_the_first_record(record_size: int) -> None:
    """A 4K-native volume stores larger records, and each still parses whole."""
    long_name = "n" * 200
    mft = _padding(6, record_size)
    mft += build_file_record(
        6, parent=ROOT_RECORD, name="Windows", record_size=record_size
    )
    mft += build_file_record(7, parent=6, name=long_name, record_size=record_size)
    header = build_file_record(
        0, parent=ROOT_RECORD, name="$MFT", record_size=record_size
    )

    assert _names(header + mft[record_size:]) == [
        (0, ROOT_RECORD, "$MFT"),
        (6, ROOT_RECORD, "Windows"),
        (7, 6, long_name),
    ]


def test_record_size_outside_the_ntfs_sizes_falls_back_to_1024_bytes() -> None:
    """A first record declaring a size other than 1024, 2048 or 4096 reads at 1024."""
    header = bytearray(build_file_record(0, parent=ROOT_RECORD, name="first.exe"))
    struct.pack_into("<I", header, _RECORD_SIZE_OFFSET, 3000)
    mft = bytes(header) + build_file_record(1, parent=ROOT_RECORD, name="second.exe")

    assert _names(mft) == [
        (0, ROOT_RECORD, "first.exe"),
        (1, ROOT_RECORD, "second.exe"),
    ]


def test_freed_record_leaves_the_live_file_of_its_name_to_answer() -> None:
    """A record out of use still names its old file and is skipped for the live one."""
    freed = bytearray(build_file_record(0, parent=ROOT_RECORD, name="svc.exe"))
    struct.pack_into("<H", freed, _RECORD_FLAGS_OFFSET, 0)
    mft = bytes(freed) + build_file_record(1, parent=ROOT_RECORD, name="svc.exe")

    assert _names(mft) == [(1, ROOT_RECORD, "svc.exe")]


def test_root_directory_yields_no_entry_of_its_own() -> None:
    """The root has no path below itself, so only its children are entries."""
    mft = _padding(ROOT_RECORD)
    mft += build_file_record(ROOT_RECORD, parent=ROOT_RECORD, name=".")
    mft += build_file_record(ROOT_RECORD + 1, parent=ROOT_RECORD, name="boot.ini")

    assert _names(mft) == [(ROOT_RECORD + 1, ROOT_RECORD, "boot.ini")]


@pytest.mark.parametrize(
    ("first_namespace", "second_namespace", "expected"),
    [
        pytest.param(
            DOS_NAMESPACE,
            _WIN32_NAMESPACE,
            MftLink(
                ROOT_RECORD,
                "second.exe",
                ("first.exe",),
                MftEntry(0, SI_MODIFIED_DT, _OTHER_FN_MODIFIED_DT),
            ),
            id="long_name_after_the_alias",
        ),
        pytest.param(
            _WIN32_NAMESPACE,
            DOS_NAMESPACE,
            MftLink(
                ROOT_RECORD,
                "first.exe",
                ("second.exe",),
                MftEntry(0, SI_MODIFIED_DT, FN_MODIFIED_DT),
            ),
            id="long_name_before_the_alias",
        ),
        pytest.param(
            DOS_NAMESPACE,
            DOS_NAMESPACE,
            MftLink(
                ROOT_RECORD,
                "first.exe",
                ("second.exe",),
                MftEntry(0, SI_MODIFIED_DT, FN_MODIFIED_DT),
            ),
            id="aliases_alone",
        ),
    ],
)
def test_dos_alias_goes_with_the_long_name_and_alone_names_the_file(
    first_namespace: int, second_namespace: int, expected: MftLink
) -> None:
    """An 8.3 alias joins the long name beside it, or names a file that has none."""
    record = build_file_record(
        0,
        parent=ROOT_RECORD,
        name="",
        attributes=(
            _standard_information(),
            file_name(ROOT_RECORD, "first.exe", _FN_MODIFIED_FT, first_namespace),
            file_name(
                ROOT_RECORD, "second.exe", _OTHER_FN_MODIFIED_FT, second_namespace
            ),
        ),
    )

    assert _links(record) == [expected]


def test_every_long_name_of_a_hard_linked_file_is_a_link_with_its_own_aliases() -> None:
    """Each hard link resolves in its own folder with its own $FN time and aliases."""
    mft = _padding(6)
    mft += build_file_record(6, parent=ROOT_RECORD, name="System32")
    mft += build_file_record(7, parent=ROOT_RECORD, name="WinSxS")
    mft += build_file_record(
        8,
        parent=ROOT_RECORD,
        name="",
        attributes=(
            _standard_information(),
            file_name(6, "kernelbase.dll", _FN_MODIFIED_FT, _WIN32_NAMESPACE),
            file_name(6, "KERNEL~1.DLL", _FN_MODIFIED_FT, DOS_NAMESPACE),
            file_name(7, "kernelbase.dll", _OTHER_FN_MODIFIED_FT, POSIX_NAMESPACE),
        ),
    )

    assert [link for link in _links(mft) if link.entry.record_number == 8] == [
        MftLink(
            6,
            "kernelbase.dll",
            ("KERNEL~1.DLL",),
            MftEntry(8, SI_MODIFIED_DT, FN_MODIFIED_DT),
        ),
        MftLink(
            7,
            "kernelbase.dll",
            (),
            MftEntry(8, SI_MODIFIED_DT, _OTHER_FN_MODIFIED_DT),
        ),
    ]


@pytest.mark.parametrize(
    ("names", "expected"),
    [
        pytest.param(
            (
                ("Long Name.txt", _WIN32_NAMESPACE),
                ("LONGNA~1.TXT", DOS_NAMESPACE),
                ("other.txt", POSIX_NAMESPACE),
            ),
            [("Long Name.txt", ("LONGNA~1.TXT",)), ("other.txt", ())],
            id="hard_link_after_the_win32_name",
        ),
        pytest.param(
            (
                ("other.txt", POSIX_NAMESPACE),
                ("LONGNA~1.TXT", DOS_NAMESPACE),
                ("Long Name.txt", _WIN32_NAMESPACE),
            ),
            [("other.txt", ()), ("Long Name.txt", ("LONGNA~1.TXT",))],
            id="hard_link_before_the_win32_name",
        ),
        pytest.param(
            (
                ("first.txt", POSIX_NAMESPACE),
                ("FIRST~1.TXT", DOS_NAMESPACE),
                ("second.txt", POSIX_NAMESPACE),
            ),
            [("first.txt", ("FIRST~1.TXT",)), ("second.txt", ())],
            id="folder_without_a_win32_name",
        ),
    ],
)
def test_alias_pairs_with_the_win32_name_of_its_folder_else_its_first_name(
    names: tuple[tuple[str, int], ...],
    expected: list[tuple[str, tuple[str, ...]]],
) -> None:
    """An 8.3 alias goes to its folder's Win32 name, else to the first name there."""
    record = build_file_record(
        0,
        parent=ROOT_RECORD,
        name="",
        attributes=tuple(
            file_name(ROOT_RECORD, name, namespace=namespace)
            for name, namespace in names
        ),
    )

    assert [(link.name, link.aliases) for link in _links(record)] == expected


def test_each_alias_stays_on_one_link_however_many_names_share_its_folder() -> None:
    """Extension records adding names to one folder leave every alias on one link."""
    extensions = 50
    mft = _padding(6) + build_file_record(6, parent=ROOT_RECORD, name="base.exe")
    for index in range(extensions):
        mft += build_file_record(
            7 + index,
            parent=ROOT_RECORD,
            name="",
            base_reference=_reference(6),
            attributes=(
                file_name(ROOT_RECORD, f"long{index}.exe"),
                file_name(ROOT_RECORD, f"LONG{index}~1.EXE", namespace=DOS_NAMESPACE),
            ),
        )

    links = _links(mft)

    assert len(links) == extensions + 1
    assert sum(len(link.aliases) for link in links) == extensions


def test_alias_in_a_folder_without_a_name_of_its_file_is_left_out() -> None:
    """An 8.3 alias in a folder holding no name of its file pairs with no link."""
    mft = _padding(6) + build_file_record(6, parent=ROOT_RECORD, name="Tools")
    mft += build_file_record(
        7,
        parent=ROOT_RECORD,
        name="",
        attributes=(
            file_name(ROOT_RECORD, "evil payload.exe"),
            file_name(6, "EVILPA~1.EXE", namespace=DOS_NAMESPACE),
        ),
    )

    assert [(link.directory, link.name, link.aliases) for link in _links(mft)] == [
        (ROOT_RECORD, "Tools", ()),
        (ROOT_RECORD, "evil payload.exe", ()),
    ]


def test_long_name_in_an_extension_record_names_the_folder_and_its_files() -> None:
    """A base record can keep only its 8.3 alias while an extension holds the name."""
    mft = _padding(6)
    mft += build_file_record(
        6,
        parent=ROOT_RECORD,
        name="",
        attributes=(
            _standard_information(),
            file_name(ROOT_RECORD, "AMD64_~1", namespace=DOS_NAMESPACE),
        ),
    )
    mft += build_file_record(
        7,
        parent=ROOT_RECORD,
        name="",
        base_reference=_reference(6),
        attributes=(file_name(ROOT_RECORD, "amd64_microsoft-windows-kernel32"),),
    )
    mft += build_file_record(8, parent=6, name="evil.dll")

    assert [
        (link.entry.record_number, link.directory, link.name, link.aliases)
        for link in _links(mft)
    ] == [
        (6, ROOT_RECORD, "amd64_microsoft-windows-kernel32", ("AMD64_~1",)),
        (8, 6, "evil.dll", ()),
    ]


def test_extension_record_of_an_earlier_file_in_the_slot_is_left_out() -> None:
    """An extension naming an older sequence number belongs to a file since deleted."""
    reused = bytearray(build_file_record(6, parent=ROOT_RECORD, name="live.exe"))
    struct.pack_into("<H", reused, _RECORD_SEQUENCE_NUMBER_OFFSET, _SEQUENCE_NUMBER + 1)
    stale = build_file_record(
        7,
        parent=ROOT_RECORD,
        name="",
        base_reference=_reference(6),
        attributes=(file_name(ROOT_RECORD, "stale.exe"),),
    )

    assert _names(_padding(6) + bytes(reused) + stale) == [(6, ROOT_RECORD, "live.exe")]


def test_extension_record_without_its_base_record_yields_nothing() -> None:
    """An extension record has no identity of its own, so alone it yields no entry."""
    mft = build_file_record(
        0, parent=ROOT_RECORD, name="ghost.exe", base_reference=_reference(6)
    )
    mft += build_file_record(1, parent=ROOT_RECORD, name="real.exe")

    assert _names(mft) == [(1, ROOT_RECORD, "real.exe")]


def test_record_with_a_torn_sector_is_skipped_and_the_next_one_parses() -> None:
    """A failed fixup marks torn data, and parsing goes on with the next record."""
    torn = bytearray(build_file_record(0, parent=ROOT_RECORD, name="broken.exe"))
    torn[_FIXUP_STRIDE - 1] ^= 0xFF
    mft = bytes(torn) + build_file_record(1, parent=ROOT_RECORD, name="ok.exe")

    assert _names(mft) == [(1, ROOT_RECORD, "ok.exe")]


@pytest.mark.parametrize(
    ("usa_offset", "usa_count"),
    [
        pytest.param(_USA_OFFSET, 1, id="too_few_entries"),
        pytest.param(_USA_OFFSET, 0x400, id="array_longer_than_the_record"),
        pytest.param(
            _RECORD_SIZE - _FIXUP_SIZE, 3, id="array_starting_at_the_record_end"
        ),
    ],
)
def test_record_with_an_invalid_update_sequence_array_is_skipped(
    usa_offset: int, usa_count: int
) -> None:
    """An update sequence array too short or reaching past its record drops it."""
    damaged = bytearray(build_file_record(0, parent=ROOT_RECORD, name="broken.exe"))
    struct.pack_into("<HH", damaged, _RECORD_USA_FIELDS_OFFSET, usa_offset, usa_count)
    mft = bytes(damaged) + build_file_record(1, parent=ROOT_RECORD, name="ok.exe")

    assert _names(mft) == [(1, ROOT_RECORD, "ok.exe")]


def test_truncated_final_record_is_ignored() -> None:
    """A short tail from a partial acquisition costs only the last record."""
    mft = build_file_record(0, parent=ROOT_RECORD, name="kept.exe")
    mft += b"FILE" + bytes(100)

    assert _names(mft) == [(0, ROOT_RECORD, "kept.exe")]


def test_folder_with_times_past_year_9999_keeps_its_path_and_its_files() -> None:
    """A FILETIME no datetime holds leaves that time empty and the paths intact."""
    mft = _padding(6)
    mft += build_file_record(
        6,
        parent=ROOT_RECORD,
        name="Evil",
        si_modified_filetime=_FILETIME_PAST_YEAR_9999,
        fn_modified_filetime=_FILETIME_PAST_YEAR_9999,
    )
    mft += build_file_record(7, parent=6, name="payload.exe")

    assert _entries(mft) == [
        MftEntry(6, None, None),
        MftEntry(7, SI_MODIFIED_DT, FN_MODIFIED_DT),
    ]


def test_name_with_an_unpaired_surrogate_keeps_its_record_and_the_files_below() -> None:
    """NTFS stores a name as raw UTF-16 units, so an unpaired surrogate stays as is."""
    mft = _padding(6)
    mft += build_file_record(6, parent=ROOT_RECORD, name="Evil\ud800")
    mft += build_file_record(7, parent=6, name="payload.exe")

    assert _names(mft) == [(6, ROOT_RECORD, "Evil\ud800"), (7, 6, "payload.exe")]


@pytest.mark.parametrize(
    "attributes",
    [
        pytest.param(
            (
                _patched(_standard_information(), _ATTRIBUTE_LENGTH_OFFSET, "<I", 0),
                file_name(ROOT_RECORD, "evil.exe"),
            ),
            id="attribute_of_no_length",
        ),
        pytest.param(
            (
                _patched(
                    _standard_information(), _ATTRIBUTE_LENGTH_OFFSET, "<I", 0x10000
                ),
                file_name(ROOT_RECORD, "evil.exe"),
            ),
            id="attribute_running_past_the_record",
        ),
        pytest.param(
            (
                _standard_information(),
                _patched(
                    file_name(ROOT_RECORD, "evil.exe"),
                    _RESIDENT_HEADER_SIZE + _FN_NAME_LENGTH_OFFSET,
                    "B",
                    200,
                ),
            ),
            id="name_longer_than_its_attribute",
        ),
        pytest.param(
            (
                _standard_information(),
                _resident_attribute(_FILE_NAME_TYPE, bytes(_FN_NAMESPACE_OFFSET)),
            ),
            id="file_name_shorter_than_its_header",
        ),
        pytest.param(
            (_standard_information(), file_name(ROOT_RECORD, "")),
            id="empty_file_name",
        ),
        pytest.param((_standard_information(),), id="no_file_name"),
    ],
)
def test_record_without_a_readable_file_name_is_dropped(
    attributes: tuple[bytes, ...],
) -> None:
    """A record whose name is missing, empty or malformed is dropped, the next kept."""
    damaged = build_file_record(0, parent=ROOT_RECORD, name="", attributes=attributes)
    mft = damaged + build_file_record(1, parent=ROOT_RECORD, name="ok.exe")

    assert _names(mft) == [(1, ROOT_RECORD, "ok.exe")]


@pytest.mark.parametrize(
    "first_attribute",
    [
        pytest.param(
            _patched(
                _standard_information(), _ATTRIBUTE_VALUE_LENGTH_OFFSET, "<I", 0x1000
            ),
            id="value_running_past_its_attribute",
        ),
        pytest.param(
            _resident_attribute(_STANDARD_INFORMATION_TYPE, bytes(24)),
            id="standard_information_too_short",
        ),
        pytest.param(
            _patched(
                file_name(ROOT_RECORD, "decoy.exe"),
                _ATTRIBUTE_NON_RESIDENT_OFFSET,
                "B",
                1,
            ),
            id="non_resident_attribute",
        ),
        pytest.param(
            _resident_attribute(_DATA_TYPE, b"MZ" + bytes(62)), id="unrelated_attribute"
        ),
        pytest.param(file_name(ROOT_RECORD, ""), id="empty_file_name"),
    ],
)
def test_unusable_attribute_is_passed_over(first_attribute: bytes) -> None:
    """An unusable attribute is skipped and the file name after it is still read."""
    record = build_file_record(
        0,
        parent=ROOT_RECORD,
        name="",
        attributes=(first_attribute, file_name(ROOT_RECORD, "evil.exe")),
    )

    assert _entries(record) == [MftEntry(0, None, FN_MODIFIED_DT)]


def test_record_filled_to_its_last_bytes_keeps_the_name_it_holds() -> None:
    """A walk reaching the final bytes of a full record still yields its name."""
    named = (_standard_information(), file_name(ROOT_RECORD, "evil.exe"))
    unfilled = build_file_record(0, parent=ROOT_RECORD, name="", attributes=named)
    in_use = struct.unpack_from("<I", unfilled, _RECORD_BYTES_IN_USE_OFFSET)[0]
    filler_size = _RECORD_SIZE - _ATTRIBUTE_END_SIZE - in_use
    filler = _resident_attribute(_DATA_TYPE, bytes(filler_size - _RESIDENT_HEADER_SIZE))
    record = build_file_record(
        0, parent=ROOT_RECORD, name="", attributes=(*named, filler)
    )

    assert _names(record) == [(0, ROOT_RECORD, "evil.exe")]


def test_parent_cycle_yields_none_of_its_records() -> None:
    """Records naming each other as parent have no path, and the walk still ends."""
    mft = _padding(6)
    mft += build_file_record(6, parent=7, name="a")
    mft += build_file_record(7, parent=8, name="b")
    mft += build_file_record(8, parent=6, name="c")
    mft += build_file_record(9, parent=9, name="own_parent")
    mft += build_file_record(10, parent=7, name="below_the_cycle.exe")
    mft += build_file_record(11, parent=ROOT_RECORD, name="ok.exe")

    assert _names(mft) == [(11, ROOT_RECORD, "ok.exe")]


def test_orphaned_parent_yields_neither_the_record_nor_what_lies_below() -> None:
    """A record whose parent is missing from the $MFT has no path, nor its children."""
    mft = _padding(6)
    mft += build_file_record(6, parent=99, name="orphan")
    mft += build_file_record(7, parent=6, name="below_the_orphan.exe")
    mft += build_file_record(8, parent=ROOT_RECORD, name="ok.exe")

    assert _names(mft) == [(8, ROOT_RECORD, "ok.exe")]


def test_folders_nested_300_deep_resolve_with_the_deepest_record_first() -> None:
    """Windows bounds a path by its length alone, so 300 nested folders resolve."""
    names = [f"d{index}" for index in range(300)]

    links = _names(nested_chain(names))

    assert len(links) == len(names)
    assert links[0] == (CHAIN_START_RECORD, CHAIN_START_RECORD + 1, names[0])


@pytest.mark.parametrize(
    "name",
    [
        pytest.param("n" * NTFS_NAME_UNITS, id="ascii_names"),
        pytest.param("\U0001d538" * (NTFS_NAME_UNITS // 2), id="names_outside_the_bmp"),
    ],
)
def test_path_longer_than_windows_allows_is_dropped_and_its_folders_kept(
    name: str,
) -> None:
    """A path past 32,767 UTF-16 units yields no entry, and the folders above it do."""
    folders_that_fit = (_MAX_WINDOWS_PATH_UNITS + 1) // (_utf16_units(name) + 1)

    links = _names(nested_chain([name] * (folders_that_fit + 1)))

    deepest_kept = CHAIN_START_RECORD + 1
    kept = sorted(record_number for record_number, _, _ in links)
    assert kept == list(range(deepest_kept, deepest_kept + folders_that_fit))
