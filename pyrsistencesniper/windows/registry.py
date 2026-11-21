"""Offline registry hive access: pyregf-backed parsing and in-memory key trees."""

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

logger = logging.getLogger(__name__)

HIVE_NOT_READ = (
    "Hive was not read. Checks reading it produced nothing, "
    "so their findings are missing."
)
_UNCOMMITTED = "Uncommitted transactions"
_HIVE_DIRTY = (
    "Values written to this hive shortly before collection "
    "may be missing from this report."
)


class ValueProtocol(Protocol):
    """Structural type for registry value objects (pyregf.value)."""

    def get_name(self) -> str: ...
    def get_type(self) -> int: ...
    def get_data(self) -> bytes | None: ...
    def get_data_as_string(self) -> str: ...
    def get_data_as_integer(self) -> int: ...
    def get_data_as_multi_string(self) -> Iterable[str]: ...


class KeyProtocol(Protocol):
    """Structural type for registry key objects (pyregf.key)."""

    def get_name(self) -> str: ...
    def get_number_of_sub_keys(self) -> int: ...
    def get_sub_key(self, index: int) -> KeyProtocol: ...
    def get_number_of_values(self) -> int: ...
    def get_value(self, index: int) -> ValueProtocol: ...


class HiveProtocol(Protocol):
    """Structural type for registry hive file handles (pyregf.file)."""

    def get_key_by_path(self, path: str) -> KeyProtocol | None:
        """Resolve a registry key by its backslash-delimited path."""
        ...


_MAX_REGISTRY_DEPTH = 64

# Repair holds the whole hive in memory twice, so a file past this size is left
# as an open failure.
_MAX_REPAIR_BYTES = 1 << 30

_REGF_SIGNATURE = b"regf"
_HIVE_BIN_SIGNATURE = b"hbin"
_BASE_BLOCK_SIZE = 4096
_HEADER_SIZE = 512
_CHECKSUM_OFFSET = 508
_SEQUENCE_OFFSET = 4
_SECONDARY_SEQUENCE_OFFSET = 8
_BINS_SIZE_OFFSET = 40
_CHECKSUM_ALL_ONES = 0xFFFFFFFF

# The two views of the machine class registrations, native first.
MACHINE_CLASS_ROOTS: tuple[str, ...] = ("Classes", "Classes\\Wow6432Node")


@dataclass(frozen=True, slots=True)
class HiveHeader:
    """Transaction sequence numbers of a REGF base block."""

    primary_sequence: int
    secondary_sequence: int

    @property
    def dirty(self) -> bool:
        """Report whether the hive holds transactions its logs have not applied."""
        return self.primary_sequence != self.secondary_sequence


def _base_block_checksum(block: bytes) -> int:
    """Return the XOR-32 checksum a REGF base block stores at offset 0x1FC."""
    checksum = 0
    for offset in range(0, _CHECKSUM_OFFSET, 4):
        checksum ^= struct.unpack_from("<I", block, offset)[0]
    if checksum == 0:
        return 1
    if checksum == _CHECKSUM_ALL_ONES:
        return 0xFFFFFFFE
    return checksum


def hive_key(path: Path) -> str:
    """Return the identity under which a hive's open attempt is recorded."""
    # The registry records attempts under this key and WindowsContext looks
    # them up by it, so both must derive it identically. Recorded one way and
    # looked up another, a hive is reported as never read while its findings
    # appear in the same report.
    try:
        return str(path.resolve())
    except OSError:
        logger.debug("Cannot resolve hive path: %s", path, exc_info=True)
        return str(path)


def read_hive_header(path: Path) -> HiveHeader | None:
    """Parse a REGF base block, or return None when the signature is missing."""
    try:
        with io_path(path).open("rb") as hive_file:
            block = hive_file.read(_HEADER_SIZE)
    except OSError:
        logger.debug("Cannot read hive header: %s", path, exc_info=True)
        return None
    if len(block) < _HEADER_SIZE or not block.startswith(_REGF_SIGNATURE):
        return None
    primary, secondary = struct.unpack_from("<II", block, _SEQUENCE_OFFSET)
    return HiveHeader(primary_sequence=primary, secondary_sequence=secondary)


def _last_intact_bin_end(data: bytes | bytearray) -> int:
    """Return the offset just past the last hive bin that is wholly present."""
    offset = _BASE_BLOCK_SIZE
    size = len(data)
    while offset + 12 <= size:
        if data[offset : offset + 4] != _HIVE_BIN_SIGNATURE:
            break
        bin_size = struct.unpack_from("<I", data, offset + 8)[0]
        if bin_size == 0 or bin_size % _BASE_BLOCK_SIZE or offset + bin_size > size:
            break
        offset += bin_size
    return offset


def _clamp_bin_list(data: bytearray) -> bool:
    """Rewrite a base block so its declared bin extent matches the bins present."""
    # libregf rejects the whole file when its tail is damaged, so clamping the
    # extent to the last intact bin recovers everything before the damage.
    end = _last_intact_bin_end(data)
    if end <= _BASE_BLOCK_SIZE:
        return False
    struct.pack_into("<I", data, _BINS_SIZE_OFFSET, end - _BASE_BLOCK_SIZE)
    primary = struct.unpack_from("<I", data, _SEQUENCE_OFFSET)[0]
    struct.pack_into("<I", data, _SECONDARY_SEQUENCE_OFFSET, primary)
    struct.pack_into(
        "<I", data, _CHECKSUM_OFFSET, _base_block_checksum(bytes(data[:_HEADER_SIZE]))
    )
    return True


def registry_key_join(*parts: str) -> str:
    """Join registry key segments, skipping empty ones."""
    # A hive whose root is already the key of interest contributes an empty one.
    return "\\".join(part for part in parts if part)


# Every value shown in a report is rendered by these two functions, so a
# binary value or a multi-string never reaches the Value column as Python text.
def registry_value_strings(raw_value: object) -> list[str]:
    """Return the non-blank strings a registry value holds, one per element."""
    if raw_value is None:
        return []
    if isinstance(raw_value, list):
        elements = [str(element) for element in raw_value if element is not None]
        return [element for element in elements if element.strip().strip('"')]
    text = raw_value.hex(" ") if isinstance(raw_value, bytes) else str(raw_value)
    return [text] if text.strip() else []


def registry_value_to_str(raw_value: object) -> str | None:
    """Convert a registry value to one stripped string; return None if blank."""
    text = ", ".join(registry_value_strings(raw_value)).strip()
    return text or None


def _pyregf_extract_data(pyregf_value: ValueProtocol) -> object:
    """Convert a pyregf value to a native Python type (str, int, list, or bytes)."""
    value_type = pyregf_value.get_type()
    try:
        if value_type in (
            pyregf.value_types.STRING,
            pyregf.value_types.EXPANDABLE_STRING,
        ):
            return pyregf_value.get_data_as_string()
        if value_type in (
            pyregf.value_types.INTEGER_32BIT_LITTLE_ENDIAN,
            pyregf.value_types.INTEGER_64BIT_LITTLE_ENDIAN,
            pyregf.value_types.INTEGER_32BIT_BIG_ENDIAN,
        ):
            return pyregf_value.get_data_as_integer()
        if value_type == pyregf.value_types.MULTI_VALUE_STRING:
            return list(pyregf_value.get_data_as_multi_string())
    except Exception:
        logger.debug(
            "Registry value declares type %s but its data does not fit it; "
            "reading the raw bytes instead",
            value_type,
            exc_info=True,
        )
    data = pyregf_value.get_data()
    return data if data is not None else b""


class RegistryNode:
    """In-memory registry key with dict-based value and child lookups."""

    __slots__ = ("_children", "_read_children", "_values", "name")

    # A hive key can carry tens of thousands of descendants a check never looks
    # at, so subkeys are read on first use: a node built from a hive is handed a
    # reader in place of its children, and a node built by hand gets them whole.
    def __init__(
        self,
        name: str,
        values: dict[str, tuple[str, object]],
        children: dict[str, RegistryNode] | None = None,
        read_children: Callable[[], dict[str, RegistryNode]] | None = None,
    ) -> None:
        self.name = name
        self._values = values
        self._children = children
        self._read_children = read_children

    def _subkeys(self) -> dict[str, RegistryNode]:
        """Return the child nodes, reading them from the hive the first time."""
        if self._children is None:
            reader = self._read_children
            self._children = reader() if reader is not None else {}
            self._read_children = None
        return self._children

    def get(self, value_name: str) -> object | None:
        """Return a value by name (case-insensitive)."""
        key = value_name.lower()
        if key == "(default)":
            key = ""
        entry = self._values.get(key)
        return entry[1] if entry is not None else None

    def child(self, name: str) -> RegistryNode | None:
        """Return a child subkey by name (case-insensitive), or None."""
        return self._subkeys().get(name.lower())

    def children(self) -> Iterator[tuple[str, RegistryNode]]:
        """Yield (name, node) pairs for all child subkeys."""
        for node in self._subkeys().values():
            yield (node.name, node)

    def values(self) -> Iterator[tuple[str, object]]:
        """Yield (name, data) pairs for all values in this key."""
        yield from self._values.values()


def _is_unnamed_default(value_name: str) -> bool:
    """Report whether a value is the unnamed default, which holds only a caption."""
    return not value_name or value_name == "(Default)"


def commands_below(
    node: RegistryNode | None, canonical_path: str
) -> Iterator[tuple[str, str]]:
    """Yield the canonical path and command of every named value below a key."""
    if node is None:
        return
    for child_name, child_node in node.children():
        child_path = f"{canonical_path}\\{child_name}"
        for value_name, raw_value in child_node.values():
            if _is_unnamed_default(value_name):
                continue
            command = registry_value_to_str(raw_value)
            if command is None:
                continue
            yield f"{child_path}\\{value_name}", command
        yield from commands_below(child_node, child_path)


def _record_partial_read(key_name: object, exc: Exception) -> None:
    """Note that a key lost values or subkeys, so the gap is reportable."""
    name = str(key_name) if key_name else "<unnamed key>"
    ledger.record_partial_read(f"registry key {name}", exc)


def _count_or_zero(counter: Callable[[], int], name: str) -> int:
    """Return a pyregf child or value count, treating an unreadable count as empty."""
    try:
        return int(counter())
    except Exception as exc:
        _record_partial_read(name, exc)
        return 0


def _value_at(
    key: KeyProtocol, index: int, name: str
) -> tuple[str, tuple[str, object]] | None:
    """Read one value cell, reporting None when libregf cannot follow it."""
    try:
        registry_value = key.get_value(index)
        value_name: str = registry_value.get_name() or ""
        return value_name.lower(), (value_name, _pyregf_extract_data(registry_value))
    except Exception as exc:
        _record_partial_read(name, exc)
        return None


def _child_at(
    key: KeyProtocol, index: int, name: str, depth: int
) -> tuple[str, RegistryNode] | None:
    """Read one subkey and its dict key, or None when libregf cannot follow it."""
    try:
        child = _materialize(key.get_sub_key(index), depth + 1)
        return child.name.lower(), child
    except Exception as exc:
        _record_partial_read(name, exc)
        return None


def _read_subkeys(key: KeyProtocol, name: str, depth: int) -> dict[str, RegistryNode]:
    """Read the subkeys of one key, each with its own subkeys still unread."""
    children: dict[str, RegistryNode] = {}
    if depth < _MAX_REGISTRY_DEPTH:
        for child_index in range(_count_or_zero(key.get_number_of_sub_keys, name)):
            child_entry = _child_at(key, child_index, name, depth)
            if child_entry is not None:
                children[child_entry[0]] = child_entry[1]
    elif _count_or_zero(key.get_number_of_sub_keys, name):
        _record_partial_read(
            name, RecursionError(f"registry depth limit {_MAX_REGISTRY_DEPTH} reached")
        )
    return children


def _materialize(key: KeyProtocol, depth: int = 0) -> RegistryNode:
    """Convert a pyregf key into a RegistryNode whose subkeys are read on demand."""
    # A cell libregf cannot follow costs only its own value or subkey. Letting
    # it escape would unwind the whole check and report a damaged hive as clean.
    try:
        name: str = key.get_name() or ""
    except Exception as exc:
        _record_partial_read(None, exc)
        name = ""

    values: dict[str, tuple[str, object]] = {}
    for value_index in range(_count_or_zero(key.get_number_of_values, name)):
        value_entry = _value_at(key, value_index, name)
        if value_entry is not None:
            values[value_entry[0]] = value_entry[1]

    return RegistryNode(
        name, values, read_children=functools.partial(_read_subkeys, key, name, depth)
    )


class Registry:
    """Offline registry hive parser built on pyregf with caching."""

    def __init__(self) -> None:
        self._hive_cache: dict[str, HiveProtocol | None] = {}
        self._key_cache: dict[tuple[int, str], RegistryNode | None] = {}
        # What became of every hive that was asked for, keyed by hive_key()
        self.attempts: dict[str, SourceRecord] = {}

    def open_hive(self, path: Path) -> HiveProtocol | None:
        """Open a registry hive file, caching by resolved path."""
        key = hive_key(path)
        if key in self._hive_cache:
            return self._hive_cache[key]

        header = read_hive_header(path)
        hive, status, error = self._load(path, header)
        self._hive_cache[key] = hive
        dirty = header is not None and header.dirty
        self.attempts[key] = SourceRecord(
            name=path.name,
            path=str(path),
            status=status,
            error=error,
            loss=HIVE_NOT_READ,
            caveat=_UNCOMMITTED if dirty else "",
            caveat_detail=_HIVE_DIRTY if dirty else "",
        )
        return hive

    def _load(
        self, path: Path, header: HiveHeader | None
    ) -> tuple[HiveProtocol | None, SourceStatus, str]:
        """Open a hive, repairing an inconsistent bin list before giving up."""
        try:
            reg_file = pyregf.file()
            reg_file.open(str(io_path(path)))
        except Exception as exc:
            error = ledger.describe_failure(exc)
        else:
            return reg_file, SourceStatus.OPENED, ""

        logger.warning("Failed to open hive %s (%s)", path, error)
        logger.debug("Hive open error details:", exc_info=True)
        if header is None:
            return None, SourceStatus.OPEN_FAILED, error

        repaired = self._reopen_repaired(path)
        if repaired is None:
            return None, SourceStatus.OPEN_FAILED, error
        logger.warning("Recovered hive %s by clamping its hive bin list", path)
        return repaired, SourceStatus.REPAIRED, error

    @staticmethod
    def _reopen_repaired(path: Path) -> HiveProtocol | None:
        """Reopen a hive from a corrected copy held only in memory."""
        try:
            data = bytearray(read_bounded(path, _MAX_REPAIR_BYTES))
        except (OSError, ValueError):
            logger.debug("Cannot read hive for repair: %s", path, exc_info=True)
            return None
        if not _clamp_bin_list(data):
            return None
        try:
            reg_file = pyregf.file()
            reg_file.open_file_object(io.BytesIO(data))
        except Exception:
            logger.debug("Hive repair did not take for %s", path, exc_info=True)
            return None
        repaired: HiveProtocol = reg_file
        return repaired

    def open_key(self, hive: HiveProtocol, key_path: str) -> RegistryNode | None:
        """Return the key at a path with its values read, or None without one."""
        cache_key = (id(hive), key_path.strip("\\").lower())
        if cache_key not in self._key_cache:
            self._key_cache[cache_key] = self._read_key(hive, key_path)
        return self._key_cache[cache_key]

    def _read_key(self, hive: HiveProtocol, key_path: str) -> RegistryNode | None:
        """Read one key from a hive, recording a key libregf cannot follow."""
        pyregf_key = self._resolve_key(hive, key_path)
        if pyregf_key is None:
            return None
        try:
            return _materialize(pyregf_key)
        except Exception as exc:
            _record_partial_read(key_path, exc)
            return None

    def default_value(self, hive: HiveProtocol, key_path: str) -> str:
        """Return the unnamed value of a key as text, empty when it has none."""
        node = self.open_key(hive, key_path)
        return (registry_value_to_str(node.get("(Default)")) or "") if node else ""

    # libregf resolves a key by its full path in about 3 ms, and a scan asks
    # for hundreds of classes. The CLSID key is read once and each class is
    # then found among its subkeys, which costs nothing more.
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
            path = registry_value_to_str(server.get("(Default)")) if server else None
            if path:
                return path
        return ""

    @staticmethod
    def _resolve_key(hive: HiveProtocol, key_path: str) -> KeyProtocol | None:
        """Resolve a key path to a pyregf key, or None when it cannot be followed."""
        try:
            return hive.get_key_by_path(key_path.strip("\\"))
        except Exception as exc:
            logger.debug("Could not resolve key %s", key_path, exc_info=True)
            _record_partial_read(key_path, exc)
            return None
