"""Tests for windows/registry.py: hive opening, key reading and value rendering."""

from __future__ import annotations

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
    commands_below,
    hive_key,
    read_hive_header,
    registry_key_join,
    registry_value_strings,
    registry_value_to_str,
)

from .conftest import FakeHive, FakeKey, FakeValue, HiveFiles, UnresolvablePath

_BIN = 4096
_DEPTH_LIMIT = 64
_CLSID = "{11111111-2222-3333-4444-555555555555}"
_NATIVE_SERVER = r"C:\Windows\System32\native.dll"
_WOW64_SERVER = r"C:\Windows\SysWOW64\wow64.dll"


def _base_block(primary: int = 7, secondary: int = 7, bins_size: int = _BIN) -> bytes:
    """Build a REGF base block holding the sequence numbers and the bin extent."""
    block = bytearray(512)
    block[0:4] = b"regf"
    struct.pack_into("<II", block, 4, primary, secondary)
    struct.pack_into("<I", block, 40, bins_size)
    return bytes(block)


def _hive_bytes(
    bin_count: int, declared_bins_size: int, primary: int = 7, secondary: int = 7
) -> bytes:
    """Build a hive whose declared bin extent may disagree with the bins present."""
    data = bytearray(_base_block(primary, secondary, declared_bins_size))
    data.extend(bytes(_BIN - len(data)))
    for index in range(bin_count):
        hive_bin = bytearray(_BIN)
        hive_bin[0:4] = b"hbin"
        struct.pack_into("<II", hive_bin, 4, index * _BIN, _BIN)
        data.extend(hive_bin)
    return bytes(data)


def _xor32(block: bytes) -> int:
    """Return the XOR of the 127 little-endian words a base block checksum covers."""
    checksum = 0
    for (word,) in struct.iter_unpack("<I", block[:508]):
        checksum ^= word
    return checksum


def _failure(key: str, error: str) -> CheckFailure:
    """Return the ledger entry of a registry key that could only be read in part."""
    return CheckFailure(artifact=f"registry key {key}", error=error)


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
    """A hive that will not open costs itself: None, the reason, and one attempt."""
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


def test_open_hive_flags_uncommitted_transactions(hive_files: HiveFiles) -> None:
    """A hive whose sequence numbers differ opens, with the caveat on its record."""
    path = hive_files.root / "SYSTEM"
    hive_files.add(path)
    path.write_bytes(_hive_bytes(1, _BIN, primary=31, secondary=30))
    registry = Registry()

    registry.open_hive(path)

    attempt = registry.attempts[str(path.resolve())]
    assert attempt.status is SourceStatus.OPENED
    assert attempt.caveat == "Uncommitted transactions"
    assert attempt.caveat_detail == (
        "Values written to this hive shortly before collection "
        "may be missing from this report."
    )


def test_hive_with_an_overstated_bin_list_is_repaired_in_memory(
    hive_files: HiveFiles, tmp_path: Path
) -> None:
    """The bin extent is clamped in a copy, which opens; the file stays as it was."""
    path = tmp_path / "SOFTWARE"
    collected = _hive_bytes(2, _BIN * 9, primary=20, secondary=19)
    path.write_bytes(collected)
    hive_files.repaired_hive = FakeHive({"Run": {"Evil": "evil.exe"}})
    registry = Registry()

    hive = registry.open_hive(path)

    assert hive is not None
    assert registry.open_key(hive, "Run").get("Evil") == "evil.exe"
    attempt = registry.attempts[str(path.resolve())]
    assert attempt.status is SourceStatus.REPAIRED
    assert attempt.error == f"OSError: pyregf_file_open: unable to open file: {path}"
    [repaired] = hive_files.repaired_copies
    assert struct.unpack_from("<I", repaired, 40)[0] == _BIN * 2
    assert struct.unpack_from("<II", repaired, 4) == (20, 20)
    assert struct.unpack_from("<I", repaired, 508)[0] == _xor32(repaired)
    assert repaired[512:] == collected[512:]
    assert path.read_bytes() == collected


def test_hive_with_no_intact_bin_is_not_repaired(
    hive_files: HiveFiles, tmp_path: Path
) -> None:
    """Nothing is recovered from a hive whose first bin is already damaged."""
    path = tmp_path / "SOFTWARE"
    path.write_bytes(_hive_bytes(0, _BIN * 3) + b"junk" + bytes(_BIN - 4))
    hive_files.repaired_hive = FakeHive()
    registry = Registry()

    assert registry.open_hive(path) is None
    assert hive_files.repaired_copies == []
    assert registry.attempts[str(path.resolve())].status is SourceStatus.OPEN_FAILED


def test_oversized_hive_is_not_copied_for_repair(
    hive_files: HiveFiles, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Repair holds the hive in memory, so one past the cap is left unopened."""
    path = tmp_path / "SOFTWARE"
    path.write_bytes(_hive_bytes(2, _BIN * 9))
    hive_files.repaired_hive = FakeHive()
    monkeypatch.setattr(registry_module, "_MAX_REPAIR_BYTES", _BIN * 3 - 1)
    registry = Registry()

    assert registry.open_hive(path) is None
    assert hive_files.repaired_copies == []
    assert registry.attempts[str(path.resolve())].status is SourceStatus.OPEN_FAILED


def test_repaired_copy_libregf_still_refuses_leaves_the_hive_unopened(
    hive_files: HiveFiles, tmp_path: Path
) -> None:
    """A repair that does not take is recorded as an open failure."""
    path = tmp_path / "SOFTWARE"
    path.write_bytes(_hive_bytes(2, _BIN * 9))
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
    """Sequence numbers that differ mean transactions the logs have not applied."""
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
def test_read_hive_header_is_none_for_what_is_not_a_hive(
    tmp_path: Path, content: bytes | None
) -> None:
    """A file with no whole REGF base block has no header, and raises nothing."""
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


def test_hive_key_is_the_path_as_given_when_it_will_not_resolve(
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
def test_registry_value_strings(raw_value: object, expected: list[str]) -> None:
    """A value yields its non-blank strings, bytes as hex and never as Python text."""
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
def test_registry_value_to_str(raw_value: object, expected: str | None) -> None:
    """A value renders as one stripped line of text, None when it holds none."""
    assert registry_value_to_str(raw_value) == expected


@pytest.mark.parametrize(
    ("declared_type", "data"),
    [
        pytest.param(pyregf.value_types.STRING, "evil.exe", id="string"),
        pytest.param(
            pyregf.value_types.EXPANDABLE_STRING, r"%windir%\evil.exe", id="expandable"
        ),
        pytest.param(pyregf.value_types.INTEGER_32BIT_LITTLE_ENDIAN, 2, id="dword"),
        pytest.param(pyregf.value_types.INTEGER_32BIT_BIG_ENDIAN, 7, id="dword_be"),
        pytest.param(
            pyregf.value_types.INTEGER_64BIT_LITTLE_ENDIAN, 1 << 40, id="qword"
        ),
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


def test_value_whose_data_does_not_fit_its_type_is_read_as_raw_bytes() -> None:
    """A mistyped value keeps its bytes, and a value with no data yields empty bytes."""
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


def test_key_lookups_ignore_case_and_name_the_default_value() -> None:
    """Values and subkeys are found in any case, the unnamed value as (Default)."""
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


def test_open_key_reads_each_key_once_however_it_is_spelled() -> None:
    """A key is read from its hive once, and a missing one is not asked for twice."""
    hive = FakeHive({"Run": {"Evil": "evil.exe"}})
    other = FakeHive({"Run": {"Other": "other.exe"}})
    registry = Registry()

    first = registry.open_key(hive, "Run")

    assert registry.open_key(hive, "\\RUN\\") is first
    assert registry.open_key(hive, "Missing") is None
    assert registry.open_key(hive, "missing") is None
    assert hive.lookups == ["Run", "Missing"]
    assert registry.open_key(other, "Run").get("Other") == "other.exe"


def test_key_the_hive_cannot_resolve_is_absent_and_recorded() -> None:
    """A path libregf cannot follow yields no key and records the gap."""

    class _BrokenHive(FakeHive):
        """A hive whose key index libregf cannot walk."""

        def get_key_by_path(self, key_path: str) -> FakeKey | None:
            """Raise as libregf does on a damaged key index."""
            raise OSError("pyregf_file_get_key_by_path: unable to retrieve key")

    assert Registry().open_key(_BrokenHive(), r"Run\Evil") is None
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


def test_damaged_value_does_not_discard_its_siblings() -> None:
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


def test_key_whose_counts_cannot_be_read_is_empty_and_recorded() -> None:
    """An unreadable value or subkey count yields no entries and records the gap."""

    class _UncountableKey(FakeKey):
        """A key whose value and subkey counts libregf cannot retrieve."""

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


def test_key_whose_name_cannot_be_read_keeps_its_values() -> None:
    """A key with an unreadable name is read under no name, and the gap recorded."""

    class _NamelessKey(FakeKey):
        """A key whose name cell libregf cannot retrieve."""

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

    current = Registry().open_key(hive, "")
    depth = 0
    while children := list(current.children()):
        depth += 1
        current = children[0][1]

    assert depth == _DEPTH_LIMIT
    assert current.name == f"k{_DEPTH_LIMIT - 1}"
    assert ledger.failures() == (
        _failure(
            f"k{_DEPTH_LIMIT - 1}",
            f"RecursionError: registry depth limit {_DEPTH_LIMIT} reached",
        ),
    )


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
            id="blank_server_is_no_server",
        ),
        pytest.param(
            {},
            _CLSID,
            "",
            [r"Classes\CLSID", r"Classes\Wow6432Node\CLSID"],
            id="registered_nowhere",
        ),
        pytest.param(
            {"Classes": _NATIVE_SERVER}, "not-a-clsid", "", [], id="not_a_clsid"
        ),
    ],
)
def test_inproc_server(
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
    assert list(commands_below(None, r"HKLM\SOFTWARE\RunOnceEx")) == []
