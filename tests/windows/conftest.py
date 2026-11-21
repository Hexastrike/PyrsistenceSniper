"""Builders shared by the Windows layer tests: hives, event logs and links."""

from __future__ import annotations

import os
from collections.abc import Iterable, Mapping
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import IO

import pyregf
import pytest
from pyrsistencesniper.windows import evtx_index, registry

HiveKeys = Mapping[str, Mapping[str, object]]

_EVENT_NAMESPACE = "http://schemas.microsoft.com/win/2004/08/events/event"
_RECORD_TIME = datetime(2026, 7, 21, 12, 0, 0)


class FakeValue:
    """A registry value as pyregf hands it out: a name and typed data."""

    def __init__(
        self, name: str, data: object, declared_type: int | None = None
    ) -> None:
        """Hold the data, and a declared type when it must disagree with the data."""
        self._name = "" if name == "(Default)" else name
        self._data = data
        self._declared_type = declared_type

    def get_name(self) -> str:
        """Return the value name, empty for the unnamed default value."""
        return self._name

    def get_type(self) -> int:
        """Return the declared type, else the one a hive stores such data as."""
        if self._declared_type is not None:
            return self._declared_type
        if isinstance(self._data, str):
            return int(pyregf.value_types.STRING)
        if isinstance(self._data, int):
            return int(pyregf.value_types.INTEGER_32BIT_LITTLE_ENDIAN)
        if isinstance(self._data, list):
            return int(pyregf.value_types.MULTI_VALUE_STRING)
        return int(pyregf.value_types.BINARY_DATA)

    def get_data(self) -> bytes | None:
        """Return the raw bytes, None for a value that holds no data at all."""
        return self._data if isinstance(self._data, bytes) else None

    def get_data_as_string(self) -> str:
        """Return string data, raising as libregf does when the data is not text."""
        if not isinstance(self._data, str):
            raise OSError("pyregf_value_get_data_as_string: unable to retrieve data")
        return self._data

    def get_data_as_integer(self) -> int:
        """Return integer data, raising as libregf does when it is not a number."""
        if not isinstance(self._data, int):
            raise OSError("pyregf_value_get_data_as_integer: unable to retrieve data")
        return self._data

    def get_data_as_multi_string(self) -> list[str]:
        """Return multi-string data, raising as libregf does when it is not a list."""
        if not isinstance(self._data, list):
            raise OSError("pyregf_value_get_data_as_multi_string: unable to retrieve")
        return list(self._data)


class FakeKey:
    """A registry key as pyregf hands it out, with cells a test can damage."""

    def __init__(
        self,
        name: str = "",
        values: Mapping[str, object] | None = None,
        subkeys: Iterable[FakeKey] = (),
    ) -> None:
        """Hold the key's values and subkeys, none of them damaged."""
        self.name = name
        self.values = [
            FakeValue(value_name, data) for value_name, data in (values or {}).items()
        ]
        self.subkeys = list(subkeys)
        self.damaged_values: set[int] = set()
        self.damaged_subkeys: set[int] = set()
        self.subkey_reads = 0

    def get_name(self) -> str:
        """Return the key name."""
        return self.name

    def get_number_of_values(self) -> int:
        """Return how many values the key holds."""
        return len(self.values)

    def get_value(self, index: int) -> FakeValue:
        """Return one value, raising for a cell marked damaged."""
        if index in self.damaged_values:
            raise OSError("pyregf_key_get_value_by_index: unable to retrieve value")
        return self.values[index]

    def get_number_of_sub_keys(self) -> int:
        """Return how many subkeys the key holds, counting the read."""
        self.subkey_reads += 1
        return len(self.subkeys)

    def get_sub_key(self, index: int) -> FakeKey:
        """Return one subkey, raising for a cell marked damaged."""
        self.subkey_reads += 1
        if index in self.damaged_subkeys:
            raise OSError("pyregf_key_get_sub_key_by_index: unable to retrieve sub key")
        return self.subkeys[index]

    def subkey(self, name: str) -> FakeKey | None:
        """Return the subkey of a name, compared as the registry compares names."""
        for candidate in self.subkeys:
            if candidate.name.lower() == name.lower():
                return candidate
        return None


class FakeHive:
    """A hive as pyregf hands it out: keys found by their path from the root."""

    def __init__(self, keys: HiveKeys | None = None) -> None:
        """Build the keys of a hive from their paths and the values each holds."""
        self.root = FakeKey()
        self.lookups: list[str] = []
        for key_path, values in (keys or {}).items():
            self.key(key_path).values.extend(
                FakeValue(name, data) for name, data in values.items()
            )

    def key(self, key_path: str) -> FakeKey:
        """Return the key at a path, creating it and every key above it."""
        key = self.root
        for name in filter(None, key_path.split("\\")):
            child = key.subkey(name)
            if child is None:
                child = FakeKey(name)
                key.subkeys.append(child)
            key = child
        return key

    def get_key_by_path(self, key_path: str) -> FakeKey | None:
        """Return the key at a path, None when the hive holds no such key."""
        self.lookups.append(key_path)
        key: FakeKey | None = self.root
        for name in filter(None, key_path.split("\\")):
            key = key.subkey(name) if key is not None else None
        return key


class _PyregfFile:
    """Stands in for pyregf.file, opening only the hives a test created."""

    def __init__(self, files: HiveFiles) -> None:
        """Hold the image whose hives can be opened."""
        self._files = files
        self._hive = FakeHive()

    def open(self, path: str) -> None:
        """Open a created hive, raising as libregf does for any other file."""
        if not isinstance(path, str):
            raise TypeError("pyregf opens a hive by its path as text")
        resolved = Path(path.removeprefix("\\\\?\\")).resolve()
        hive = self._files.hives.get(resolved)
        if hive is None:
            self._files.refused.append(resolved)
            raise OSError(f"pyregf_file_open: unable to open file: {path}")
        self._files.opened.append(resolved)
        self._hive = hive

    def open_file_object(self, file_object: IO[bytes]) -> None:
        """Open a repaired copy from memory, when the test expects one to open."""
        if self._files.repaired_hive is None:
            raise OSError("pyregf_file_open_file_object: unable to open file")
        self._files.repaired_copies.append(file_object.read())
        self._hive = self._files.repaired_hive

    def get_key_by_path(self, key_path: str) -> FakeKey | None:
        """Return a key of the opened hive."""
        return self._hive.get_key_by_path(key_path)


class HiveFiles:
    """The hive files of one test image, each read through a stand-in for pyregf."""

    def __init__(self, root: Path) -> None:
        """Start an image at a root that holds no hive yet."""
        self.root = root
        self.hives: dict[Path, FakeHive] = {}
        self.opened: list[Path] = []
        self.refused: list[Path] = []
        # What a hive that opens only after repair holds, and the copies opened
        self.repaired_hive: FakeHive | None = None
        self.repaired_copies: list[bytes] = []

    def add(self, path: Path, keys: HiveKeys | None = None) -> FakeHive:
        """Create a hive file and serve these keys when the registry opens it."""
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"regf")
        hive = FakeHive(keys)
        self.hives[path.resolve()] = hive
        return hive

    def damaged(self, path: Path) -> Path:
        """Create a hive file that libregf refuses to open."""
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"regf")
        return path

    def machine(self, name: str, keys: HiveKeys | None = None) -> FakeHive:
        """Create a machine hive where Windows keeps it."""
        return self.add(self.machine_path(name), keys)

    def machine_path(self, name: str) -> Path:
        """Return where Windows keeps a machine hive of this name."""
        return self.root / "Windows" / "System32" / "config" / name

    def ntuser(self, username: str, keys: HiveKeys | None = None) -> FakeHive:
        """Create the NTUSER.DAT of a user profile."""
        return self.add(self.ntuser_path(username), keys)

    def ntuser_path(self, username: str) -> Path:
        """Return where a user's NTUSER.DAT lies."""
        return self.root / "Users" / username / "NTUSER.DAT"

    def usrclass(self, username: str, keys: HiveKeys | None = None) -> FakeHive:
        """Create the UsrClass.dat of a user profile."""
        return self.add(self.usrclass_path(username), keys)

    def usrclass_path(self, username: str) -> Path:
        """Return where a user's UsrClass.dat lies."""
        local = self.root / "Users" / username / "AppData" / "Local"
        return local / "Microsoft" / "Windows" / "UsrClass.dat"

    def open(self) -> _PyregfFile:
        """Return an unopened file object, as pyregf.file() does."""
        return _PyregfFile(self)


# The $MFT of an image is searched for beside its root, so the root lies two
# folders below tmp_path, where no other test can leave one to be found.
@pytest.fixture
def image_root(tmp_path: Path) -> Path:
    """Return an empty image root with nothing beside it."""
    root = tmp_path / "case" / "image"
    root.mkdir(parents=True)
    return root


@pytest.fixture
def hive_files(image_root: Path, monkeypatch: pytest.MonkeyPatch) -> HiveFiles:
    """Return the hives of the image at image_root, read by the real Registry."""
    # No hive writer exists, so libregf is the one layer replaced: discovery,
    # the Registry, the context and the engine all run as they do in a scan.
    files = HiveFiles(image_root)
    monkeypatch.setattr(
        registry,
        "pyregf",
        SimpleNamespace(file=files.open, value_types=pyregf.value_types),
    )
    return files


class UnresolvablePath(type(Path())):  # type: ignore[misc]
    """A path the volume refuses to resolve, as a corrupt directory entry is."""

    def resolve(self, strict: bool = False) -> Path:
        """Raise the error a mounted image gives for an entry it cannot read."""
        raise OSError(22, "The file or directory is corrupted and unreadable")


class FakeEventRecord:
    """An event record as python-evtx hands it out: XML, a time and a number."""

    def __init__(
        self,
        event_id: int,
        field: str,
        value: str,
        number: int,
        *,
        xml: str | None = None,
        when: datetime = _RECORD_TIME,
    ) -> None:
        """Hold one event with one data field, or the raw XML given in its place."""
        self._xml = xml or (
            f'<Event xmlns="{_EVENT_NAMESPACE}"><System>'
            f"<EventID>{event_id}</EventID></System>"
            f'<EventData><Data Name="{field}">{value}</Data></EventData></Event>'
        )
        self._number = number
        self._when = when

    def xml(self) -> str:
        """Return the record body."""
        return self._xml

    def timestamp(self) -> datetime:
        """Return the record time without a zone, as python-evtx does."""
        return self._when

    def record_num(self) -> int:
        """Return the record number."""
        return self._number


class _EvtxHeader:
    """The two counts of an event log header that mark a cleared log."""

    def __init__(self, chunks: int, next_record: int) -> None:
        """Hold the chunk count and the next record number."""
        self._chunks = chunks
        self._next_record = next_record

    def chunk_count(self) -> int:
        """Return how many chunks the log holds."""
        return self._chunks

    def next_record_number(self) -> int:
        """Return the number the next written record would get."""
        return self._next_record


class _EvtxReader:
    """Stands in for Evtx.Evtx, serving the records a test seeded for a log."""

    def __init__(self, header: _EvtxHeader, records: list[FakeEventRecord]) -> None:
        """Hold what one opened log answers."""
        self._header = header
        self._records = records

    def __enter__(self) -> _EvtxReader:
        """Open the log."""
        return self

    def __exit__(self, *args: object) -> None:
        """Close the log."""

    def get_file_header(self) -> _EvtxHeader:
        """Return the log header."""
        return self._header

    def records(self) -> list[FakeEventRecord]:
        """Return the records of the log."""
        return self._records


class EventLogs:
    """The event logs of one test image, read through a stand-in for python-evtx."""

    def __init__(self, root: Path) -> None:
        """Start an image at a root whose log directory holds no log yet."""
        self.directory = root / "Windows" / "System32" / "winevt" / "Logs"
        self.opened: list[Path] = []
        self._readers: dict[Path, _EvtxReader] = {}

    def seed(
        self,
        name: str,
        *records: FakeEventRecord,
        chunks: int = 5,
        next_record: int = 100,
    ) -> Path:
        """Create a log file and serve these records when the index reads it."""
        path = self.write(name)
        self._readers[path.resolve()] = _EvtxReader(
            _EvtxHeader(chunks, next_record), list(records)
        )
        return path

    def write(self, name: str, content: bytes = b"x") -> Path:
        """Create a log file no reader can parse, as a damaged log is."""
        self.directory.mkdir(parents=True, exist_ok=True)
        path = self.directory / name
        path.write_bytes(content)
        return path

    def reader(self, path: str) -> _EvtxReader:
        """Open a seeded log, raising as python-evtx does for any other file."""
        resolved = Path(path).resolve()
        self.opened.append(resolved)
        reader = self._readers.get(resolved)
        if reader is None:
            raise OSError(f"not an event log: {path}")
        return reader


@pytest.fixture
def event_logs(image_root: Path, monkeypatch: pytest.MonkeyPatch) -> EventLogs:
    """Return the event logs of the image at image_root, read without python-evtx."""
    logs = EventLogs(image_root)
    monkeypatch.setattr(evtx_index, "EvtxReader", SimpleNamespace(Evtx=logs.reader))
    return logs


# Windows grants symbolic links only to an elevated or developer-mode account,
# and a junction needs no privilege, so a junction stands in for the link there.
def link_directory(link: Path, target: Path) -> None:
    """Make a directory link, skipping the test on a host that can make none."""
    try:
        link.symlink_to(target, target_is_directory=True)
    except (OSError, NotImplementedError):
        if os.name != "nt":
            pytest.skip("this host cannot create a symbolic link")
    else:
        return
    import _winapi

    try:
        _winapi.CreateJunction(str(target), str(link))
    except OSError:
        pytest.skip("this host can create neither a symbolic link nor a junction")
