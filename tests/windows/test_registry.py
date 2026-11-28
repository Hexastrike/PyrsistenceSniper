"""Tests for opening and repairing hives, reading their keys, and rendering values."""

from __future__ import annotations

import logging
import struct
from pathlib import Path

import pyregf
import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import CheckFailure, SourceRecord, SourceStatus
from pyrsistencesniper.windows import registry as registry_module
from pyrsistencesniper.windows.registry import (
    HIVE_NOT_READ,
    HiveHeader,
    Registry,
    RegistryNode,
    commands_below,
    hive_key,
    read_hive_header,
    registry_key_join,
    registry_value_strings,
    registry_value_to_str,
)

from ..plugins.windows.conftest import LiteralDefaultValue, stored_data
from .conftest import FakeHive, FakeKey, FakeValue, HiveFiles, UnresolvablePath

_BIN_SIZE = 4096
_HEADER_SIZE = 512
_BASE_BLOCK_SIZE = 4096
_SEQUENCES_AT = 4
_BINS_SIZE_AT = 40
_SPARE_WORD_AT = 0xB0
_CHECKSUM_AT = 508
_BIN_POSITION_AT = 4
_UINT32 = struct.Struct("<I")
_UINT32_PAIR = struct.Struct("<II")
_DEPTH_LIMIT = 64
_KELVIN_KEY = "\u212aey"
_CLSID = "{11111111-2222-3333-4444-555555555555}"
_NATIVE_SERVER = r"C:\Windows\System32\native.dll"
_WOW64_SERVER = r"C:\Windows\SysWOW64\wow64.dll"


def _base_block(
    primary: int = 7, secondary: int = 7, bins_size: int = _BIN_SIZE
) -> bytes:
    """Build a REGF base block holding the sequence numbers and the bin extent."""
    block = bytearray(_BASE_BLOCK_SIZE)
    block[0:4] = b"regf"
    _UINT32_PAIR.pack_into(block, _SEQUENCES_AT, primary, secondary)
    _UINT32.pack_into(block, _BINS_SIZE_AT, bins_size)
    return bytes(block)


def _hive_bin(stated_offset: int, stated_size: int = _BIN_SIZE) -> bytes:
    """Build a hive bin whose header states its offset and size."""
    hive_bin = bytearray(_BIN_SIZE)
    hive_bin[0:4] = b"hbin"
    _UINT32_PAIR.pack_into(hive_bin, _BIN_POSITION_AT, stated_offset, stated_size)
    return bytes(hive_bin)


def _hive_bytes(
    bin_count: int, declared_bins_size: int, primary: int = 7, secondary: int = 7
) -> bytes:
    """Build a hive whose declared bin extent may disagree with the bins present."""
    hive = bytearray(_base_block(primary, secondary, declared_bins_size))
    for index in range(bin_count):
        hive.extend(_hive_bin(index * _BIN_SIZE))
    return bytes(hive)


def _xor32(block: bytes) -> int:
    """Return the XOR of the 127 little-endian words a base block checksum covers."""
    checksum = 0
    for (word,) in _UINT32.iter_unpack(block[:_CHECKSUM_AT]):
        checksum ^= word
    return checksum


def _declared_bins_size(hive: bytes) -> int:
    """Return the size of the hive bins a base block declares."""
    return _UINT32.unpack_from(hive, _BINS_SIZE_AT)[0]


def _repair(hive_files: HiveFiles, path: Path, collected: bytes) -> bytes:
    """Open a hive that libregf refuses and return the copy the repair opened."""
    path.write_bytes(collected)
    hive_files.repaired_hive = FakeHive()
    Registry().open_hive(path)
    [repaired] = hive_files.repaired_copies
    return repaired


def _failure(key: str, error: str) -> CheckFailure:
    """Return the ledger entry for a key libregf read in part or failed to follow."""
    return CheckFailure(artifact=f"registry key {key}", error=error)


def _follow_first_subkeys(node: RegistryNode) -> tuple[int, RegistryNode]:
    """Follow the first subkey down as far as it goes, returning the depth and key."""
    depth = 0
    while children := list(node.children()):
        depth += 1
        node = children[0][1]
    return depth, node


def test_open_hive_reads_the_hive_and_records_the_attempt(
    hive_files: HiveFiles,
) -> None:
    """A hive that opens is readable and is recorded under its resolved path."""
    path = hive_files.root / "SOFTWARE"
    hive_files.add(path, {"Run": {"Evil": "evil.exe"}})
    registry = Registry()

    hive = registry.open_hive(path)

    assert hive is not None
    assert registry.open_key(hive, "Run").get("Evil") == "evil.exe"
    assert registry.attempts == {
        str(path.resolve()): SourceRecord(
            name="SOFTWARE",
            path=str(path),
            status=SourceStatus.OPENED,
            loss=HIVE_NOT_READ,
        )
    }


def test_open_hive_opens_each_hive_once(hive_files: HiveFiles) -> None:
    """Checks share hives, so a second open reuses the handle of the first."""
    path = hive_files.root / "SOFTWARE"
    hive_files.add(path)
    detour = hive_files.root / "sub" / ".." / "SOFTWARE"
    (hive_files.root / "sub").mkdir()
    registry = Registry()

    assert registry.open_hive(path) is registry.open_hive(detour)
    assert hive_files.opened == [path.resolve()]


def test_open_hive_records_a_file_libregf_refuses(
    hive_files: HiveFiles, tmp_path: Path
) -> None:
    """A refused hive costs itself: None, the reason, and one recorded attempt."""
    path = tmp_path / "SOFTWARE"
    path.write_bytes(b"not a hive")
    registry = Registry()

    assert registry.open_hive(path) is None
    assert registry.open_hive(path) is None
    assert hive_files.refused == [path.resolve()]
    assert registry.attempts == {
        str(path.resolve()): SourceRecord(
            name="SOFTWARE",
            path=str(path),
            status=SourceStatus.OPEN_FAILED,
            error=f"OSError: pyregf_file_open: unable to open file: {path}",
            loss=HIVE_NOT_READ,
        )
    }


def test_refused_hive_logs_the_libregf_error_with_its_traceback(
    hive_files: HiveFiles, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """The debug record of a refused hive carries the exception libregf raised."""
    path = tmp_path / "SOFTWARE"
    path.write_bytes(b"not a hive")

    with caplog.at_level(logging.DEBUG, logger=registry_module.__name__):
        Registry().open_hive(path)

    [details] = [
        record
        for record in caplog.records
        if record.getMessage() == "Hive open error details:"
    ]
    assert details.exc_info is not None
    assert details.exc_info[0] is OSError


def test_open_hive_flags_uncommitted_transactions(hive_files: HiveFiles) -> None:
    """A hive whose sequence numbers differ opens, with the caveat on its record."""
    path = hive_files.root / "SYSTEM"
    hive_files.add(path)
    path.write_bytes(_hive_bytes(1, _BIN_SIZE, primary=31, secondary=30))
    registry = Registry()

    registry.open_hive(path)

    attempt = registry.attempts[str(path.resolve())]
    assert attempt.status is SourceStatus.OPENED
    assert attempt.caveat == "Uncommitted transactions"
    assert attempt.caveat_detail == (
        "Values written to this hive shortly before collection "
        "may be missing from this report."
    )


def test_hive_with_an_overstated_bin_extent_is_repaired_in_memory(
    hive_files: HiveFiles, tmp_path: Path
) -> None:
    """A copy whose extent ends at the bins present opens; the file stays as is."""
    path = tmp_path / "SOFTWARE"
    collected = _hive_bytes(2, _BIN_SIZE * 9, primary=20, secondary=19)
    path.write_bytes(collected)
    hive_files.repaired_hive = FakeHive({"Run": {"Evil": "evil.exe"}})
    registry = Registry()

    hive = registry.open_hive(path)

    assert hive is not None
    assert registry.open_key(hive, "Run").get("Evil") == "evil.exe"
    attempt = registry.attempts[str(path.resolve())]
    assert attempt.status is SourceStatus.REPAIRED
    assert attempt.error == f"OSError: pyregf_file_open: unable to open file: {path}"
    expected = bytearray(collected)
    _UINT32.pack_into(expected, _BINS_SIZE_AT, _BIN_SIZE * 2)
    _UINT32.pack_into(expected, _CHECKSUM_AT, _xor32(expected))
    assert hive_files.repaired_copies == [bytes(expected)]
    assert path.read_bytes() == collected


@pytest.mark.parametrize("header_sum", [0, 0xFFFF_FFFF], ids=["zero", "all_ones"])
def test_repaired_checksum_is_the_plain_xor_libregf_verifies(
    hive_files: HiveFiles, tmp_path: Path, header_sum: int
) -> None:
    """A header XOR of 0 or all ones is stored as is, the checksum libregf accepts."""
    collected = bytearray(_hive_bytes(2, _BIN_SIZE * 9))
    after_repair = bytearray(collected[:_HEADER_SIZE])
    _UINT32.pack_into(after_repair, _BINS_SIZE_AT, _BIN_SIZE * 2)
    _UINT32.pack_into(collected, _SPARE_WORD_AT, _xor32(after_repair) ^ header_sum)

    repaired = _repair(hive_files, tmp_path / "SOFTWARE", bytes(collected))

    assert _UINT32.unpack_from(repaired, _CHECKSUM_AT)[0] == header_sum


@pytest.mark.parametrize(
    ("stated_offset", "stated_size"),
    [
        pytest.param(0, _BIN_SIZE, id="offset_of_another_bin"),
        pytest.param(_BIN_SIZE, _BIN_SIZE + 8, id="size_off_the_bin_grid"),
    ],
)
def test_bin_libregf_refuses_ends_the_repaired_extent(
    hive_files: HiveFiles, tmp_path: Path, stated_offset: int, stated_size: int
) -> None:
    """A bin stating another offset, or a size off the 4 KiB grid, ends the extent."""
    collected = (
        _hive_bytes(1, _BIN_SIZE * 3)
        + _hive_bin(stated_offset, stated_size)
        + _hive_bin(_BIN_SIZE * 2)
    )

    repaired = _repair(hive_files, tmp_path / "SOFTWARE", collected)

    assert _declared_bins_size(repaired) == _BIN_SIZE


def test_bin_cut_short_by_the_end_of_the_file_ends_the_repaired_extent(
    hive_files: HiveFiles, tmp_path: Path
) -> None:
    """A truncated last bin is left out and the whole bins before it are kept."""
    collected = (
        _hive_bytes(2, _BIN_SIZE * 3) + _hive_bin(_BIN_SIZE * 2)[: _BIN_SIZE // 2]
    )

    repaired = _repair(hive_files, tmp_path / "SOFTWARE", collected)

    assert _declared_bins_size(repaired) == _BIN_SIZE * 2


def test_hive_with_no_intact_bin_stays_unopened(
    hive_files: HiveFiles, tmp_path: Path
) -> None:
    """Nothing is recovered from a hive whose first bin is already damaged."""
    path = tmp_path / "SOFTWARE"
    path.write_bytes(_hive_bytes(0, _BIN_SIZE * 3) + b"junk" + bytes(_BIN_SIZE - 4))
    hive_files.repaired_hive = FakeHive()
    registry = Registry()

    assert registry.open_hive(path) is None
    assert hive_files.repaired_copies == []
    assert registry.attempts[str(path.resolve())].status is SourceStatus.OPEN_FAILED


def test_hive_past_the_repair_cap_stays_unopened(
    hive_files: HiveFiles, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Repair holds the hive in memory, so one past the cap is left unopened."""
    path = tmp_path / "SOFTWARE"
    path.write_bytes(_hive_bytes(2, _BIN_SIZE * 9))
    hive_files.repaired_hive = FakeHive()
    monkeypatch.setattr(
        registry_module, "_MAX_REPAIRABLE_HIVE_BYTES", _BIN_SIZE * 3 - 1
    )
    registry = Registry()

    assert registry.open_hive(path) is None
    assert hive_files.repaired_copies == []
    assert registry.attempts[str(path.resolve())].status is SourceStatus.OPEN_FAILED


def test_repaired_copy_libregf_refuses_leaves_the_hive_unopened(
    hive_files: HiveFiles, tmp_path: Path
) -> None:
    """A repaired copy libregf also refuses is recorded as an open failure."""
    path = tmp_path / "SOFTWARE"
    path.write_bytes(_hive_bytes(2, _BIN_SIZE * 9))
    registry = Registry()

    assert registry.open_hive(path) is None
    assert registry.attempts[str(path.resolve())].status is SourceStatus.OPEN_FAILED


def test_read_hive_header_reads_the_two_sequence_numbers(tmp_path: Path) -> None:
    """Equal sequence numbers are a hive with no transaction left to apply."""
    hive_path = tmp_path / "SOFTWARE"
    hive_path.write_bytes(_base_block(primary=9, secondary=9))

    header = read_hive_header(hive_path)

    assert header == HiveHeader(primary_sequence=9, secondary_sequence=9)
    assert header.dirty is False


def test_read_hive_header_reports_a_dirty_hive(tmp_path: Path) -> None:
    """Sequence numbers that differ mark writes still pending in the logs."""
    hive_path = tmp_path / "SYSTEM"
    hive_path.write_bytes(_base_block(primary=12, secondary=11))

    header = read_hive_header(hive_path)

    assert header == HiveHeader(primary_sequence=12, secondary_sequence=11)
    assert header.dirty is True


@pytest.mark.parametrize(
    "content",
    [
        pytest.param(None, id="missing_file"),
        pytest.param(b"", id="empty_file"),
        pytest.param(b"regf" + bytes(100), id="truncated_base_block"),
        pytest.param(b"MZ" + bytes(600), id="foreign_signature"),
    ],
)
def test_read_hive_header_is_none_for_a_file_with_no_whole_header(
    tmp_path: Path, content: bytes | None
) -> None:
    """A missing, short or foreign file yields no header and raises nothing."""
    hive_path = tmp_path / "SOFTWARE"
    if content is not None:
        hive_path.write_bytes(content)

    assert read_hive_header(hive_path) is None


def test_hive_key_is_the_resolved_path(tmp_path: Path) -> None:
    """Two spellings of one hive share one identity, so it is inventoried once."""
    (tmp_path / "config" / "sub").mkdir(parents=True)
    hive_path = tmp_path / "config" / "SOFTWARE"
    hive_path.touch()
    detour = tmp_path / "config" / "sub" / ".." / "SOFTWARE"

    assert str(detour) != str(hive_path.resolve())
    assert hive_key(detour) == str(hive_path.resolve())


def test_hive_key_of_an_unresolvable_path_is_the_path_as_given(
    tmp_path: Path,
) -> None:
    """A path the volume refuses to resolve is identified by the path as given."""
    hive_path = UnresolvablePath(tmp_path / "SOFTWARE")

    assert hive_key(hive_path) == str(tmp_path / "SOFTWARE")


@pytest.mark.parametrize(
    ("parts", "expected"),
    [
        pytest.param((r"HKLM\SOFTWARE", ""), r"HKLM\SOFTWARE", id="empty_tail"),
        pytest.param(("", "Classes"), "Classes", id="empty_head"),
        pytest.param(("", ""), "", id="all_empty"),
        pytest.param(("Software", "", "Run"), r"Software\Run", id="empty_middle"),
    ],
)
def test_registry_key_join_skips_empty_segments(
    parts: tuple[str, ...], expected: str
) -> None:
    """A hive whose root is the key of interest contributes an empty segment."""
    assert registry_key_join(*parts) == expected


@pytest.mark.parametrize(
    ("raw_value", "expected"),
    [
        pytest.param(None, [], id="missing_value"),
        pytest.param("evil.exe", ["evil.exe"], id="string"),
        pytest.param("   ", [], id="blank_string"),
        pytest.param(0, ["0"], id="zero"),
        pytest.param(42, ["42"], id="integer"),
        pytest.param(b"\x01\xab\xff", ["01 ab ff"], id="bytes_as_spaced_hex"),
        pytest.param(b"", [], id="empty_bytes"),
        pytest.param(["a.dll", "b.dll"], ["a.dll", "b.dll"], id="multi_string"),
        pytest.param(
            ["a.dll", "", "  ", '""', None, "b.dll"],
            ["a.dll", "b.dll"],
            id="multi_string_blanks_dropped",
        ),
        pytest.param([], [], id="empty_multi_string"),
    ],
)
def test_value_strings_are_its_non_blank_texts(
    raw_value: object, expected: list[str]
) -> None:
    """A value yields its non-blank strings, with bytes rendered as spaced hex."""
    assert registry_value_strings(raw_value) == expected


@pytest.mark.parametrize(
    ("raw_value", "expected"),
    [
        pytest.param(None, None, id="missing_value"),
        pytest.param("hello", "hello", id="string"),
        pytest.param("  foo  ", "foo", id="padding_stripped"),
        pytest.param("   ", None, id="blank_string"),
        pytest.param(42, "42", id="integer"),
        pytest.param(b"\x4d\x5a", "4d 5a", id="bytes_as_spaced_hex"),
        pytest.param(["a.dll", "", "b.dll"], "a.dll, b.dll", id="multi_string_joined"),
        pytest.param(["", "  "], None, id="multi_string_of_blanks"),
    ],
)
def test_value_renders_as_stripped_text(
    raw_value: object, expected: str | None
) -> None:
    """A value renders as stripped text, None when it holds none."""
    assert registry_value_to_str(raw_value) == expected


@pytest.mark.parametrize(
    ("declared_type", "data"),
    [
        pytest.param(pyregf.value_types.STRING, "evil.exe", id="string"),
        pytest.param(
            pyregf.value_types.EXPANDABLE_STRING, r"%windir%\evil.exe", id="expandable"
        ),
        pytest.param(pyregf.value_types.INTEGER_32BIT_LITTLE_ENDIAN, 2, id="dword"),
        pytest.param(
            pyregf.value_types.MULTI_VALUE_STRING, ["a.dll", "b.dll"], id="multi_string"
        ),
        pytest.param(pyregf.value_types.BINARY_DATA, b"\x01\xff", id="binary"),
    ],
)
def test_value_is_read_as_the_native_type_of_its_registry_type(
    declared_type: int, data: object
) -> None:
    """Each registry type reaches a check as the Python value it stands for."""
    hive = FakeHive()
    hive.key("Key").values.append(FakeValue("Value", data, declared_type))

    assert Registry().open_key(hive, "Key").get("Value") == data


@pytest.mark.parametrize(
    ("declared_type", "stored", "expected"),
    [
        pytest.param(
            pyregf.value_types.INTEGER_32BIT_LITTLE_ENDIAN,
            b"\x07\x00\x00\x00",
            7,
            id="dword",
        ),
        pytest.param(
            pyregf.value_types.INTEGER_32BIT_BIG_ENDIAN,
            b"\x00\x00\x00\x07",
            b"\x00\x00\x00\x07",
            id="dword_big_endian",
        ),
        pytest.param(
            pyregf.value_types.INTEGER_64BIT_LITTLE_ENDIAN,
            bytes(8),
            bytes(8),
            id="qword",
        ),
    ],
)
def test_only_a_dword_is_read_as_an_integer(
    declared_type: int, stored: bytes, expected: object
) -> None:
    """A REG_DWORD reads as its number; big-endian and QWORD data keep their bytes."""
    assert stored_data(declared_type, stored) == expected


@pytest.mark.parametrize(
    "declared_type",
    [pyregf.value_types.STRING, pyregf.value_types.EXPANDABLE_STRING],
    ids=["string", "expandable"],
)
def test_string_value_with_zero_length_data_is_present_and_empty(
    declared_type: int,
) -> None:
    """A string value stored with no data bytes yields an empty string."""

    class _ZeroLengthString(FakeValue):
        """A string value whose data pyregf decodes to None, having no bytes."""

        def get_data_as_string(self) -> str | None:
            """Return None, as pyregf does for zero-length string data."""
            return None

    hive = FakeHive()
    hive.key("evilproto").values.append(
        _ZeroLengthString("URL Protocol", None, declared_type)
    )

    node = Registry().open_key(hive, "evilproto")

    assert node.get("URL Protocol") == ""
    assert list(node.values()) == [("URL Protocol", "")]


def test_mistyped_value_is_read_as_raw_bytes() -> None:
    """A mistyped value keeps its bytes; a value holding no data yields empty bytes."""
    hive = FakeHive()
    hive.key("Key").values.extend(
        [
            FakeValue("Mistyped", b"\x4d\x5a", pyregf.value_types.STRING),
            FakeValue("NoData", None, pyregf.value_types.BINARY_DATA),
        ]
    )

    node = Registry().open_key(hive, "Key")

    assert dict(node.values()) == {"Mistyped": b"\x4d\x5a", "NoData": b""}
    assert ledger.failures() == ()


def test_key_lookups_ignore_ascii_case_and_name_the_default_value() -> None:
    """Values and subkeys are found in any ASCII case, the unnamed one as (Default)."""
    hive = FakeHive(
        {"Run": {"Evil": "evil.exe", "(Default)": "caption"}, r"Run\Child": {}}
    )

    node = Registry().open_key(hive, "\\RUN\\")

    assert node.name == "Run"
    assert node.get("EVIL") == "evil.exe"
    assert node.get("(Default)") == "caption"
    assert node.get("Missing") is None
    assert list(node.values()) == [("Evil", "evil.exe"), ("", "caption")]
    assert node.child("CHILD").name == "Child"
    assert node.child("Missing") is None
    assert [name for name, _child in node.children()] == ["Child"]


def test_look_alike_names_stay_apart_as_windows_keeps_them() -> None:
    """A name spelled with the Kelvin sign is a value and a subkey of its own."""
    hive = FakeHive()
    run = hive.key("Run")
    run.values.extend(
        [FakeValue("Key", "ascii.exe"), FakeValue(_KELVIN_KEY, "kelvin.exe")]
    )
    run.subkeys.extend(
        [FakeKey("Key", {"A": "ascii.exe"}), FakeKey(_KELVIN_KEY, {"K": "kelvin.exe"})]
    )

    node = Registry().open_key(hive, "Run")

    assert list(node.values()) == [("Key", "ascii.exe"), (_KELVIN_KEY, "kelvin.exe")]
    assert node.get("KEY") == "ascii.exe"
    assert node.get(_KELVIN_KEY) == "kelvin.exe"
    assert [name for name, _child in node.children()] == ["Key", _KELVIN_KEY]
    assert node.child("key").get("A") == "ascii.exe"
    assert node.child(_KELVIN_KEY).get("K") == "kelvin.exe"


def test_repeated_value_name_yields_every_cell_and_get_finds_the_first() -> None:
    """Each cell of a repeated name is a value and a command; get finds the first."""
    hive = FakeHive()
    hive.key(r"RunOnceEx\0001").values.extend(
        [
            FakeValue("Evil", "first.exe"),
            FakeValue("Evil", "second.exe"),
            FakeValue("EVIL", "third.exe"),
        ]
    )

    node = Registry().open_key(hive, "RunOnceEx")
    section = node.child("0001")

    assert list(section.values()) == [
        ("Evil", "first.exe"),
        ("Evil", "second.exe"),
        ("EVIL", "third.exe"),
    ]
    assert section.get("evil") == "first.exe"
    assert list(commands_below(node, r"HKLM\RunOnceEx")) == [
        (r"HKLM\RunOnceEx\0001\Evil", "first.exe"),
        (r"HKLM\RunOnceEx\0001\Evil", "second.exe"),
        (r"HKLM\RunOnceEx\0001\EVIL", "third.exe"),
    ]


def test_subkeys_equal_in_ascii_case_are_listed_and_child_finds_the_first() -> None:
    """Every subkey is listed; child finds the first of names equal in ASCII case."""
    hive = FakeHive()
    hive.key("Run").subkeys.extend(
        [FakeKey("Child", {"A": "first.exe"}), FakeKey("CHILD", {"A": "second.exe"})]
    )

    node = Registry().open_key(hive, "Run")

    assert [name for name, _child in node.children()] == ["Child", "CHILD"]
    assert node.child("child").get("A") == "first.exe"


def test_subkeys_decoded_to_one_name_are_all_listed() -> None:
    """Two subkeys pyregf decodes to the same name are both listed, child the first."""
    hive = FakeHive()
    hive.key("Services").subkeys.extend(
        [
            FakeKey("Šervice", {"ImagePath": "decoy.exe"}),
            FakeKey("Šervice", {"ImagePath": "payload.exe"}),
        ]
    )

    node = Registry().open_key(hive, "Services")

    assert [child.get("ImagePath") for _name, child in node.children()] == [
        "decoy.exe",
        "payload.exe",
    ]
    assert node.child("Šervice").get("ImagePath") == "decoy.exe"


def test_open_key_reads_look_alike_paths_apart() -> None:
    """A path spelled with the Kelvin sign is read on its own, beside the ASCII K."""
    hive = FakeHive({r"Run\Key": {}})
    registry = Registry()

    registry.open_key(hive, r"Run\Key")
    registry.open_key(hive, f"Run\\{_KELVIN_KEY}")

    assert hive.lookups == [r"Run\Key", f"Run\\{_KELVIN_KEY}"]


def test_open_key_reads_each_key_once_in_any_ascii_case_or_outer_backslashes() -> None:
    """A key is read from its hive once, a missing one included, in any ASCII case."""
    hive = FakeHive({"Run": {"Evil": "evil.exe"}})
    other = FakeHive({"Run": {"Other": "other.exe"}})
    registry = Registry()

    first = registry.open_key(hive, "Run")

    assert registry.open_key(hive, "\\RUN\\") is first
    assert registry.open_key(hive, "Missing") is None
    assert registry.open_key(hive, "missing") is None
    assert hive.lookups == ["Run", "Missing"]
    assert registry.open_key(other, "Run").get("Other") == "other.exe"


def test_key_path_libregf_fails_to_follow_is_absent_and_recorded() -> None:
    """A path libregf fails to follow yields no key and records the stripped path."""

    class _BrokenHive(FakeHive):
        """A hive whose key index libregf fails to walk."""

        def get_key_by_path(self, key_path: str) -> FakeKey | None:
            """Raise as libregf does on a damaged key index."""
            raise OSError("pyregf_file_get_key_by_path: unable to retrieve key")

    assert Registry().open_key(_BrokenHive(), "\\Run\\Evil\\") is None
    assert ledger.failures() == (
        _failure(
            r"Run\Evil", "OSError: pyregf_file_get_key_by_path: unable to retrieve key"
        ),
    )


def test_subkeys_are_read_on_first_use_and_a_damaged_one_costs_only_itself() -> None:
    """Reading values touches no subkey; listing them loses only the damaged cell."""
    hive = FakeHive(
        {
            "Run": {"A": "a.exe"},
            r"Run\Good": {"G": "g.exe"},
            r"Run\Damaged": {"X": "x.exe"},
            r"Run\AlsoGood\Deeper": {"D": "d.exe"},
        }
    )
    run = hive.key("Run")
    run.damaged_subkeys.add(1)

    node = Registry().open_key(hive, "Run")

    assert node.get("A") == "a.exe"
    assert run.subkey_reads == 0
    assert ledger.failures() == ()

    assert [name for name, _child in node.children()] == ["Good", "AlsoGood"]
    assert hive.key(r"Run\AlsoGood").subkey_reads == 0
    assert ledger.failures() == (
        _failure(
            "Run",
            "OSError: pyregf_key_get_sub_key_by_index: unable to retrieve sub key",
        ),
    )
    reads_after_first_listing = run.subkey_reads
    assert node.child("alsogood").child("DEEPER").get("d") == "d.exe"
    assert run.subkey_reads == reads_after_first_listing


def test_damaged_value_costs_only_itself() -> None:
    """An unreadable value cell leaves the other values of the key intact."""
    hive = FakeHive({"Run": {"A": "a.exe", "B": "b.exe", "C": "c.exe"}})
    hive.key("Run").damaged_values.add(1)

    node = Registry().open_key(hive, "Run")

    assert list(node.values()) == [("A", "a.exe"), ("C", "c.exe")]
    assert ledger.failures() == (
        _failure(
            "Run", "OSError: pyregf_key_get_value_by_index: unable to retrieve value"
        ),
    )


def test_key_with_unreadable_counts_is_empty_and_recorded() -> None:
    """An unreadable value or subkey count yields no entries and records the gap."""

    class _UncountableKey(FakeKey):
        """A key whose value and subkey counts libregf fails to retrieve."""

        def get_number_of_values(self) -> int:
            """Raise as libregf does on a damaged value list."""
            raise OSError("pyregf_key_get_number_of_values: unable to retrieve")

        def get_number_of_sub_keys(self) -> int:
            """Raise as libregf does on a damaged subkey list."""
            raise OSError("pyregf_key_get_number_of_sub_keys: unable to retrieve")

    hive = FakeHive()
    hive.root.subkeys.append(_UncountableKey("Broken", {"A": "a.exe"}))

    node = Registry().open_key(hive, "Broken")

    assert list(node.values()) == []
    assert list(node.children()) == []
    assert ledger.failures() == (
        _failure(
            "Broken", "OSError: pyregf_key_get_number_of_values: unable to retrieve"
        ),
    )


def test_key_with_an_unreadable_name_keeps_its_values() -> None:
    """A key with an unreadable name is read under no name, and the gap recorded."""

    class _NamelessKey(FakeKey):
        """A key whose name cell libregf fails to retrieve."""

        def get_name(self) -> str:
            """Raise as libregf does on a damaged name."""
            raise OSError("pyregf_key_get_name: unable to retrieve name")

    hive = FakeHive()
    hive.root.subkeys.append(_NamelessKey("Run", {"A": "a.exe"}))

    [(name, node)] = list(Registry().open_key(hive, "").children())

    assert name == ""
    assert node.get("A") == "a.exe"
    assert ledger.failures() == (
        _failure(
            "<unnamed key>", "OSError: pyregf_key_get_name: unable to retrieve name"
        ),
    )


def test_intact_key_records_no_partial_read() -> None:
    """A key that reads cleanly, subkeys included, leaves the ledger empty."""
    hive = FakeHive({"Run": {"A": "a.exe"}, r"Run\Child": {"B": "b.exe"}})

    node = Registry().open_key(hive, "Run")

    assert [child.get("B") for _name, child in node.children()] == ["b.exe"]
    assert ledger.failures() == ()


def test_subkeys_below_the_depth_limit_are_left_unread_and_recorded() -> None:
    """A hive nested past the limit is read to the limit, and the cut is recorded."""
    hive = FakeHive()
    hive.key("\\".join(f"k{level}" for level in range(_DEPTH_LIMIT + 10)))

    depth, deepest = _follow_first_subkeys(Registry().open_key(hive, ""))

    assert depth == _DEPTH_LIMIT
    assert deepest.name == f"k{_DEPTH_LIMIT - 1}"
    assert ledger.failures() == (
        _failure(
            f"k{_DEPTH_LIMIT - 1}",
            f"RecursionError: registry depth limit {_DEPTH_LIMIT} reached",
        ),
    )


def test_key_as_deep_as_the_limit_is_read_whole() -> None:
    """A chain that ends at the depth limit loses no subkey and records nothing."""
    hive = FakeHive()
    hive.key("\\".join(f"k{level}" for level in range(_DEPTH_LIMIT)))

    depth, deepest = _follow_first_subkeys(Registry().open_key(hive, ""))

    assert depth == _DEPTH_LIMIT
    assert deepest.name == f"k{_DEPTH_LIMIT - 1}"
    assert ledger.failures() == ()


def test_subkey_list_pointing_back_at_its_own_key_is_read_once() -> None:
    """A key listing itself twice yields its values once and records the loop."""
    looping = FakeKey("Loop", {"Step": "evil.exe"})
    looping.subkeys = [looping, looping]
    hive = FakeHive()
    hive.root.subkeys.append(FakeKey("RunOnceEx", subkeys=[looping]))

    node = Registry().open_key(hive, "RunOnceEx")

    assert list(commands_below(node, "RunOnceEx")) == [
        (r"RunOnceEx\Loop\Step", "evil.exe"),
    ]
    assert ledger.failures() == (
        _failure(
            "Loop",
            f"ValueError: subkey list repeats the key at offset {id(looping)}",
        ),
    )


def test_subkey_lists_sharing_key_cells_read_each_key_once() -> None:
    """Two list entries per level naming one key cell yield each key once."""
    deepest = FakeKey(f"k{_DEPTH_LIMIT - 1}")
    level = deepest
    for depth in reversed(range(_DEPTH_LIMIT - 1)):
        level = FakeKey(f"k{depth}", subkeys=[level, level])
    hive = FakeHive()
    hive.root.subkeys.append(level)

    node = Registry().open_key(hive, "")
    names: list[str] = []
    while children := list(node.children()):
        [(name, node)] = children
        names.append(name)

    assert names == [f"k{depth}" for depth in range(_DEPTH_LIMIT)]
    assert len(ledger.failures()) == _DEPTH_LIMIT - 1


def test_default_value_is_the_unnamed_value_as_text() -> None:
    """The unnamed value is returned stripped, empty when the key has none."""
    hive = FakeHive(
        {
            "Class": {"(Default)": "  C:\\evil.dll  ", "ThreadingModel": "Both"},
            "Number": {"(Default)": 7},
            "NoDefault": {"Named": "x"},
        }
    )
    registry = Registry()

    assert registry.default_value(hive, "Class") == r"C:\evil.dll"
    assert registry.default_value(hive, "Number") == "7"
    assert registry.default_value(hive, "NoDefault") == ""
    assert registry.default_value(hive, "Missing") == ""


@pytest.mark.parametrize(
    ("registered", "clsid", "expected", "lookups"),
    [
        pytest.param(
            {"Classes": _NATIVE_SERVER, r"Classes\Wow6432Node": _WOW64_SERVER},
            _CLSID,
            _NATIVE_SERVER,
            [r"Classes\CLSID"],
            id="first_root_wins",
        ),
        pytest.param(
            {r"Classes\Wow6432Node": _WOW64_SERVER},
            _CLSID,
            _WOW64_SERVER,
            [r"Classes\CLSID", r"Classes\Wow6432Node\CLSID"],
            id="falls_back_to_the_later_root",
        ),
        pytest.param(
            {"Classes": _NATIVE_SERVER},
            _CLSID.lower(),
            _NATIVE_SERVER,
            [r"Classes\CLSID"],
            id="clsid_in_another_case",
        ),
        pytest.param(
            {"Classes": "   "},
            _CLSID,
            "",
            [r"Classes\CLSID", r"Classes\Wow6432Node\CLSID"],
            id="blank_server_is_skipped",
        ),
        pytest.param(
            {},
            _CLSID,
            "",
            [r"Classes\CLSID", r"Classes\Wow6432Node\CLSID"],
            id="registered_nowhere",
        ),
        pytest.param(
            {"Classes": _NATIVE_SERVER}, "not-a-clsid", "", [], id="unbraced_string"
        ),
    ],
)
def test_inproc_server_comes_from_the_first_root_registering_one(
    registered: dict[str, str], clsid: str, expected: str, lookups: list[str]
) -> None:
    """The first class root that registers a server names it, each root read once."""
    hive = FakeHive(
        {
            rf"{class_root}\CLSID\{_CLSID}\InprocServer32": {"(Default)": server}
            for class_root, server in registered.items()
        }
    )
    roots = [(hive, "Classes"), (hive, r"Classes\Wow6432Node")]
    registry = Registry()

    assert registry.inproc_server(clsid, roots) == expected
    assert registry.inproc_server(clsid, roots) == expected
    assert hive.lookups == lookups


def test_local_server_is_read_beside_the_inproc_server_of_a_class() -> None:
    """Each kind of server is read from its own subkey."""
    command = r'"C:\Program Files\Vendor\server.exe" -Embedding'
    hive = FakeHive(
        {
            rf"Classes\CLSID\{_CLSID}\InprocServer32": {"(Default)": _NATIVE_SERVER},
            rf"Classes\Wow6432Node\CLSID\{_CLSID}\LocalServer32": {
                "(Default)": command
            },
        }
    )
    roots = [(hive, "Classes"), (hive, r"Classes\Wow6432Node")]
    registry = Registry()

    assert registry.local_server(_CLSID, roots) == command
    assert registry.inproc_server(_CLSID, roots) == _NATIVE_SERVER
    assert registry.local_server(_CLSID, roots[:1]) == ""
    assert registry.inproc_server(_CLSID, roots[1:]) == ""
    assert registry.local_server("not-a-clsid", roots) == ""
    assert hive.lookups == [r"Classes\CLSID", r"Classes\Wow6432Node\CLSID"]


def test_inproc_server_reads_a_class_root_at_the_root_of_its_hive() -> None:
    """UsrClass.dat keeps its classes at the hive root, with no key above CLSID."""
    hive = FakeHive({rf"CLSID\{_CLSID}\InprocServer32": {"(Default)": _NATIVE_SERVER}})

    assert Registry().inproc_server(_CLSID, [(hive, "")]) == _NATIVE_SERVER
    assert hive.lookups == ["CLSID"]


def test_commands_below_yields_the_named_values_of_every_section() -> None:
    """Sections are walked at any depth; flat, unnamed and blank values are skipped."""
    hive = FakeHive(
        {
            "RunOnceEx": {"Flat": "flat.exe"},
            r"RunOnceEx\001": {"(Default)": "caption", "Step": "a.exe", "Blank": " "},
            r"RunOnceEx\001\Depend": {"1": "b.dll"},
            r"RunOnceEx\002": {"Multi": ["c.exe", "d.exe"]},
        }
    )
    node = Registry().open_key(hive, "RunOnceEx")

    assert list(commands_below(node, r"HKLM\SOFTWARE\RunOnceEx")) == [
        (r"HKLM\SOFTWARE\RunOnceEx\001\Step", "a.exe"),
        (r"HKLM\SOFTWARE\RunOnceEx\001\Depend\1", "b.dll"),
        (r"HKLM\SOFTWARE\RunOnceEx\002\Multi", "c.exe, d.exe"),
    ]


def test_commands_below_reports_a_section_value_named_default() -> None:
    """A value whose name is the text (Default) is a named command of its section."""
    hive = FakeHive({r"RunOnceEx\001": {"(Default)": "caption"}})
    hive.key(r"RunOnceEx\001").values.append(LiteralDefaultValue("evil.exe"))
    node = Registry().open_key(hive, "RunOnceEx")

    assert list(commands_below(node, r"HKLM\SOFTWARE\RunOnceEx")) == [
        (r"HKLM\SOFTWARE\RunOnceEx\001\(Default)", "evil.exe"),
    ]
    assert node.child("001").get("(Default)") == "caption"
