"""Offline registry hives read through pyregf into keys held in memory."""

from __future__ import annotations

import functools
import io
import logging
import struct
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

import pyregf

from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.filesystem import io_path, read_bounded
from pyrsistencesniper.core.models import SourceRecord, SourceStatus
from pyrsistencesniper.windows.paths import ascii_lower

logger = logging.getLogger(__name__)

HIVE_NOT_READ = (
    "Hive was not read. Checks reading it produced nothing, "
    "so their findings are missing."
)

MACHINE_CLASS_ROOTS: tuple[str, ...] = ("Classes", "Classes\\Wow6432Node")
_DEFAULT_VALUE = "(Default)"

_MAX_SUBKEY_DEPTH = 64
_MAX_REPAIRABLE_HIVE_BYTES = 1 << 30

_UINT32 = struct.Struct("<I")
_HEADER_SIZE = 512
_SEQUENCE_NUMBERS = struct.Struct("<II")
_SEQUENCE_NUMBERS_OFFSET = 4
_BINS_SIZE_OFFSET = 40
_CHECKSUM_OFFSET = 508
_BASE_BLOCK_SIZE = 4096
_HIVE_BIN_HEADER_SIZE = 32
_HIVE_BIN_POSITION = struct.Struct("<II")
_HIVE_BIN_POSITION_OFFSET = 4
_HIVE_BIN_ALIGNMENT = 4096


class ValueProtocol(Protocol):
    """The calls made on a registry value, as pyregf.value answers them."""

    def get_name(self) -> str | None:
        """Return the value name, None for the unnamed value."""

    def get_type(self) -> int:
        """Return the registry type the value declares."""

    def get_data(self) -> bytes | None:
        """Return the raw data, None for a value that holds none."""

    def get_data_as_string(self) -> str | None:
        """Return the data decoded as a string, None for empty data."""

    def get_data_as_integer(self) -> int:
        """Return the data decoded as an integer."""

    def get_data_as_multi_string(self) -> Iterable[str]:
        """Return the data decoded as a sequence of strings."""


class KeyProtocol(Protocol):
    """The calls made on a registry key, as pyregf.key answers them."""

    def get_name(self) -> str:
        """Return the key name."""

    def get_offset(self) -> int:
        """Return the offset of the key's cell in the hive."""

    def get_number_of_sub_keys(self) -> int:
        """Return how many subkeys the key lists."""

    def get_sub_key(self, index: int) -> KeyProtocol:
        """Return the subkey at an index of the key's list."""

    def get_number_of_values(self) -> int:
        """Return how many values the key lists."""

    def get_value(self, index: int) -> ValueProtocol:
        """Return the value at an index of the key's list."""


class HiveProtocol(Protocol):
    """The calls made on a hive file, as pyregf.file answers them."""

    def get_key_by_path(self, path: str) -> KeyProtocol | None:
        """Return the key at a backslash-separated path, None when there is none."""


@dataclass(frozen=True, slots=True)
class HiveHeader:
    """The two sequence numbers of a REGF base block."""

    primary_sequence: int
    secondary_sequence: int

    @property
    def dirty(self) -> bool:
        """Report whether the sequence numbers differ, marking a write still pending."""
        return self.primary_sequence != self.secondary_sequence


def hive_key(path: Path) -> str:
    """Return the resolved path that identifies a hive file, else the path as given."""
    try:
        return str(path.resolve())
    except OSError:
        logger.debug("Failed to resolve hive path %s", path, exc_info=True)
        return str(path)


def read_hive_header(path: Path) -> HiveHeader | None:
    """Read a hive's sequence numbers, None for a file with no whole REGF header."""
    try:
        with io_path(path).open("rb") as hive_file:
            header = hive_file.read(_HEADER_SIZE)
    except OSError:
        logger.debug("Failed to read the header of hive %s", path, exc_info=True)
        return None
    if len(header) < _HEADER_SIZE or not header.startswith(b"regf"):
        return None
    primary, secondary = _SEQUENCE_NUMBERS.unpack_from(header, _SEQUENCE_NUMBERS_OFFSET)
    return HiveHeader(primary_sequence=primary, secondary_sequence=secondary)


def _header_checksum(hive_copy: bytearray) -> int:
    """Return the XOR-32 of the REGF header words, the checksum libregf verifies."""
    checksum = 0
    for (word,) in _UINT32.iter_unpack(hive_copy[:_CHECKSUM_OFFSET]):
        checksum ^= word
    return checksum


def _hive_bin_size(hive_copy: bytearray, offset: int) -> int:
    """Return the size of the whole hive bin libregf accepts at an offset, else 0."""
    if offset + _HIVE_BIN_HEADER_SIZE > len(hive_copy):
        return 0
    if not hive_copy.startswith(b"hbin", offset):
        return 0
    stored_offset, size = _HIVE_BIN_POSITION.unpack_from(
        hive_copy, offset + _HIVE_BIN_POSITION_OFFSET
    )
    if stored_offset != offset - _BASE_BLOCK_SIZE or size % _HIVE_BIN_ALIGNMENT:
        return 0
    return size if offset + size <= len(hive_copy) else 0


def _fit_bins_size(hive_copy: bytearray) -> bool:
    """Declare the run of whole hive bins as the hive's extent, if there is one."""
    bins_end = _BASE_BLOCK_SIZE
    while size := _hive_bin_size(hive_copy, bins_end):
        bins_end += size
    if bins_end == _BASE_BLOCK_SIZE:
        return False
    _UINT32.pack_into(hive_copy, _BINS_SIZE_OFFSET, bins_end - _BASE_BLOCK_SIZE)
    _UINT32.pack_into(hive_copy, _CHECKSUM_OFFSET, _header_checksum(hive_copy))
    return True


def registry_key_join(*parts: str) -> str:
    """Join registry key path segments with backslashes, leaving out empty ones."""
    return "\\".join(part for part in parts if part)


def registry_value_strings(raw_value: object) -> list[str]:
    """Return the non-blank strings a value holds, one per element, bytes as hex."""
    if raw_value is None:
        return []
    if isinstance(raw_value, list):
        elements = [str(element) for element in raw_value if element is not None]
        return [element for element in elements if element.strip().strip('"')]
    text = raw_value.hex(" ") if isinstance(raw_value, bytes) else str(raw_value)
    return [text] if text.strip() else []


def registry_value_to_str(raw_value: object) -> str | None:
    """Render a value as stripped text, its elements comma-joined, None if blank."""
    text = ", ".join(registry_value_strings(raw_value)).strip()
    return text or None


def _typed_data(value: ValueProtocol) -> object:
    """Return string, DWORD and multi-string data as str, int and list, else bytes."""
    value_type = value.get_type()
    value_types = pyregf.value_types
    try:
        if value_type in (value_types.STRING, value_types.EXPANDABLE_STRING):
            return value.get_data_as_string() or ""
        if value_type == value_types.INTEGER_32BIT_LITTLE_ENDIAN:
            return value.get_data_as_integer()
        if value_type == value_types.MULTI_VALUE_STRING:
            return list(value.get_data_as_multi_string())
    except Exception:
        logger.debug(
            "Failed to decode a registry value of type %s; its raw bytes are kept",
            value_type,
            exc_info=True,
        )
    data = value.get_data()
    return b"" if data is None else data


class RegistryNode:
    """A registry key in memory, its values read and its subkeys read on first use."""

    __slots__ = (
        "_children",
        "_listed_children",
        "_listed_values",
        "_read_listed_children",
        "_values",
        "name",
    )

    def __init__(
        self,
        name: str,
        values: dict[str, tuple[str, object]],
        children: dict[str, RegistryNode] | None = None,
        read_children: Callable[[], dict[str, RegistryNode]] | None = None,
    ) -> None:
        self.name = name
        self._values = values
        self._listed_values = tuple(values.values())
        self._children = children
        self._listed_children = None if children is None else tuple(children.values())
        self._read_listed_children: Callable[[], Iterable[RegistryNode]] | None = (
            None if read_children is None else lambda: read_children().values()
        )

    @classmethod
    def _from_listed_entries(
        cls,
        name: str,
        listed_values: list[tuple[str, object]],
        read_listed_children: Callable[[], list[RegistryNode]],
    ) -> RegistryNode:
        """Build a node from values and a subkey reader in list order."""
        first_by_name: dict[str, tuple[str, object]] = {}
        for entry in listed_values:
            first_by_name.setdefault(ascii_lower(entry[0]), entry)
        node = cls(name, first_by_name)
        node._listed_values = tuple(listed_values)
        node._read_listed_children = read_listed_children
        return node

    def _subkeys(self) -> tuple[RegistryNode, ...]:
        """Return the subkeys in list order, listed by the reader on first use."""
        if self._listed_children is None:
            reader = self._read_listed_children
            self._listed_children = () if reader is None else tuple(reader())
            self._read_listed_children = None
        return self._listed_children

    def _subkeys_by_name(self) -> dict[str, RegistryNode]:
        """Return the first listed subkey of each A-Z folded name."""
        if self._children is None:
            first_by_name: dict[str, RegistryNode] = {}
            for subkey in self._subkeys():
                first_by_name.setdefault(ascii_lower(subkey.name), subkey)
            self._children = first_by_name
        return self._children

    def get(self, value_name: str) -> object | None:
        """Return the first value of an A-Z folded name, (Default) the unnamed value."""
        folded = ascii_lower(value_name)
        entry = self._values.get(
            "" if folded == ascii_lower(_DEFAULT_VALUE) else folded
        )
        return None if entry is None else entry[1]

    def child(self, name: str) -> RegistryNode | None:
        """Return the first listed subkey of an A-Z folded name, or None."""
        return self._subkeys_by_name().get(ascii_lower(name))

    def children(self) -> Iterator[tuple[str, RegistryNode]]:
        """Yield the name and node of every subkey, in list order."""
        for node in self._subkeys():
            yield node.name, node

    def values(self) -> Iterator[tuple[str, object]]:
        """Yield the name and data of every value of the key, in list order."""
        yield from self._listed_values


def commands_below(
    node: RegistryNode, canonical_path: str
) -> Iterator[tuple[str, str]]:
    """Yield the path and text of every named value in the subkeys below a key."""
    for child_name, child in node.children():
        child_path = f"{canonical_path}\\{child_name}"
        for value_name, raw_value in child.values():
            if not value_name:
                continue
            command = registry_value_to_str(raw_value)
            if command is not None:
                yield f"{child_path}\\{value_name}", command
        yield from commands_below(child, child_path)


def _record_partial_read(key_label: str, error: Exception) -> None:
    """Record a key that libregf read only in part or failed to follow."""
    ledger.record_partial_read(f"registry key {key_label or '<unnamed key>'}", error)


def _count(counter: Callable[[], int], key_name: str) -> int:
    """Return a key's subkey or value count, 0 when libregf fails to read it."""
    try:
        return counter()
    except Exception as error:
        _record_partial_read(key_name, error)
        return 0


def _value_at(key: KeyProtocol, index: int, key_name: str) -> tuple[str, object] | None:
    """Read the name and data of one value, None when libregf fails to read its cell."""
    try:
        value = key.get_value(index)
        return value.get_name() or "", _typed_data(value)
    except Exception as error:
        _record_partial_read(key_name, error)
        return None


def _subkey_at(
    key: KeyProtocol, index: int, key_name: str, read_cells: set[int], depth: int
) -> RegistryNode | None:
    """Read one subkey and its values, None for a damaged cell or one already read."""
    try:
        subkey = key.get_sub_key(index)
        cell = subkey.get_offset()
    except Exception as error:
        _record_partial_read(key_name, error)
        return None
    if cell in read_cells:
        _record_partial_read(
            key_name, ValueError(f"subkey list repeats the key at offset {cell}")
        )
        return None
    read_cells.add(cell)
    return _materialize(subkey, read_cells, depth)


def _read_subkeys(
    key: KeyProtocol, key_name: str, read_cells: set[int], depth: int
) -> list[RegistryNode]:
    """Read a key's subkeys in list order, recording those past the depth limit."""
    count = _count(key.get_number_of_sub_keys, key_name)
    if depth >= _MAX_SUBKEY_DEPTH:
        if count:
            _record_partial_read(
                key_name,
                RecursionError(f"registry depth limit {_MAX_SUBKEY_DEPTH} reached"),
            )
        return []
    subkeys = (
        _subkey_at(key, index, key_name, read_cells, depth + 1)
        for index in range(count)
    )
    return [subkey for subkey in subkeys if subkey is not None]


def _materialize(key: KeyProtocol, read_cells: set[int], depth: int) -> RegistryNode:
    """Read a key and its values, a cell libregf fails to read costing only itself."""
    try:
        name = key.get_name()
    except Exception as error:
        _record_partial_read("", error)
        name = ""
    count = _count(key.get_number_of_values, name)
    entries = (_value_at(key, index, name) for index in range(count))
    return RegistryNode._from_listed_entries(
        name,
        [entry for entry in entries if entry is not None],
        functools.partial(_read_subkeys, key, name, read_cells, depth),
    )


def _read_key(hive: HiveProtocol, key_path: str) -> RegistryNode | None:
    """Read the key tree at a path of a hive, each key cell of the tree once."""
    try:
        key = hive.get_key_by_path(key_path)
        if key is None:
            return None
        read_cells = {key.get_offset()}
    except Exception as error:
        _record_partial_read(key_path, error)
        return None
    return _materialize(key, read_cells, 0)


def _open(
    path: Path, header: HiveHeader | None
) -> tuple[HiveProtocol | None, SourceStatus, str]:
    """Open a hive file, falling back to a repaired copy when libregf refuses it."""
    try:
        hive = pyregf.file()
        hive.open(str(io_path(path)))
    except Exception as error:
        reason = ledger.describe_failure(error)
        logger.warning("Failed to open hive %s (%s)", path, reason)
        logger.debug("Hive open error details:", exc_info=True)
    else:
        return hive, SourceStatus.OPENED, ""
    repaired = None if header is None else _open_repaired(path)
    if repaired is None:
        return None, SourceStatus.OPEN_FAILED, reason
    logger.warning("Recovered hive %s from a copy with its base block corrected", path)
    return repaired, SourceStatus.REPAIRED, reason


def _open_repaired(path: Path) -> HiveProtocol | None:
    """Open an in-memory copy of a hive, its base block fitted to the bins present."""
    try:
        hive_copy = bytearray(read_bounded(path, _MAX_REPAIRABLE_HIVE_BYTES))
    except (OSError, ValueError):
        logger.debug("Failed to read hive %s for repair", path, exc_info=True)
        return None
    if not _fit_bins_size(hive_copy):
        return None
    try:
        hive = pyregf.file()
        hive.open_file_object(io.BytesIO(hive_copy))
    except Exception:
        logger.debug("Failed to open the repaired copy of hive %s", path, exc_info=True)
        return None
    repaired: HiveProtocol = hive
    return repaired


class Registry:
    """Open hive files and read their keys, each hive and each key path once."""

    def __init__(self) -> None:
        self._hives: dict[str, HiveProtocol | None] = {}
        self._keys: dict[tuple[HiveProtocol, str], RegistryNode | None] = {}
        self.attempts: dict[str, SourceRecord] = {}

    def open_hive(self, path: Path) -> HiveProtocol | None:
        """Open a hive file once, recording what became of it under its hive_key."""
        identity = hive_key(path)
        if identity in self._hives:
            return self._hives[identity]
        header = read_hive_header(path)
        hive, status, reason = _open(path, header)
        caveat = caveat_detail = ""
        if header is not None and header.dirty:
            caveat = "Uncommitted transactions"
            caveat_detail = (
                "Values written to this hive shortly before collection "
                "may be missing from this report."
            )
        self._hives[identity] = hive
        self.attempts[identity] = SourceRecord(
            name=path.name,
            path=str(path),
            status=status,
            error=reason,
            loss=HIVE_NOT_READ,
            caveat=caveat,
            caveat_detail=caveat_detail,
        )
        return hive

    def open_key(self, hive: HiveProtocol, key_path: str) -> RegistryNode | None:
        """Return the key at a path of a hive, read once, or None when there is none."""
        path = key_path.strip("\\")
        cache_key = (hive, ascii_lower(path))
        if cache_key not in self._keys:
            self._keys[cache_key] = _read_key(hive, path)
        return self._keys[cache_key]

    def default_value(self, hive: HiveProtocol, key_path: str) -> str:
        """Return the unnamed value of a key as text, empty when it has none."""
        node = self.open_key(hive, key_path)
        if node is None:
            return ""
        return registry_value_to_str(node.get(_DEFAULT_VALUE)) or ""

    def inproc_server(
        self, clsid: str, class_roots: Iterable[tuple[HiveProtocol, str]]
    ) -> str:
        """Return the first InprocServer32 path a CLSID has in these class roots."""
        return self._class_server(clsid, class_roots, "InprocServer32")

    def local_server(
        self, clsid: str, class_roots: Iterable[tuple[HiveProtocol, str]]
    ) -> str:
        """Return the first LocalServer32 command a CLSID has in these class roots."""
        return self._class_server(clsid, class_roots, "LocalServer32")

    def _class_server(
        self,
        clsid: str,
        class_roots: Iterable[tuple[HiveProtocol, str]],
        server_key: str,
    ) -> str:
        """Return the first default value a CLSID's server subkey has in these roots."""
        if not clsid.startswith("{"):
            return ""
        for hive, class_root in class_roots:
            classes = self.open_key(hive, registry_key_join(class_root, "CLSID"))
            registration = classes.child(clsid) if classes else None
            server = registration.child(server_key) if registration else None
            path = registry_value_to_str(server.get(_DEFAULT_VALUE)) if server else None
            if path:
                return path
        return ""
