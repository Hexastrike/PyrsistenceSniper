"""WMI event consumers and their bindings, carved from the CIM repository."""

from __future__ import annotations

import hashlib
import itertools
import re
import struct
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple

from pyrsistencesniper.core.filesystem import io_path
from pyrsistencesniper.core.ledger import record_artifact_failure
from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckDefinition,
    FileWriteTime,
    Finding,
)
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator
    from typing import BinaryIO

_REPOSITORY_FILES: tuple[str, ...] = (
    r"Windows\System32\wbem\Repository\OBJECTS.DATA",
    r"Windows\System32\wbem\Repository\FS\OBJECTS.DATA",
)

_CONSUMER_CLASSES: tuple[str, ...] = (
    "ActiveScriptEventConsumer",
    "CommandLineEventConsumer",
    "LogFileEventConsumer",
    "NTEventLogEventConsumer",
    "SMTPEventConsumer",
)

_MAX_NAME_CHARS = 256
_NAME_KEY_PATTERN = rb'\.Name="((?:[^"\\\x00]|\\[^\x00]){1,%d}+)"' % _MAX_NAME_CHARS
_CONSUMER_REFERENCE = re.compile(
    f"({'|'.join(map(re.escape, _CONSUMER_CLASSES))})".encode("ascii")
    + _NAME_KEY_PATTERN
)
_FILTER_REFERENCE = re.compile(rb"__EventFilter" + _NAME_KEY_PATTERN)
_KEY_ESCAPE = re.compile(rb"\\(.)", re.DOTALL)

_TEXT_BYTES = frozenset(b"\t\n\r").union(range(0x20, 0x7F))
_TEXT_FLAG = b"\x01"
_OTHER_FLAG = b"\x00"
# bytes.find on these flags finds runs six times faster than a regex on crafted heaps.
_BYTE_FLAGS = b"".join(
    _TEXT_FLAG if byte in _TEXT_BYTES else _OTHER_FLAG for byte in range(0x100)
)
_MIN_VALUE_CHARS = 4
_VALUE_START = _TEXT_FLAG * _MIN_VALUE_CHARS

_HEAP_LENGTH = struct.Struct("<I")
_HEAP_LENGTH_FLAG = 0x8000_0000
_HEAP_SEARCH_BYTES = 1024
_FILTER_SEARCH_BYTES = 512
_MAX_HEAP_VALUES = 6

_WINDOW_BYTES = 4 * 1024 * 1024
_OVERLAP_BYTES = 64 * 1024
_MAX_HEAP_BYTES = _OVERLAP_BYTES - _HEAP_SEARCH_BYTES
_MAX_EXAMINED_RECORDS = 10_000

_MAX_SHOWN_CHARS = 300


class _Consumer(NamedTuple):
    """A consumer instance record: its class and the values its heap stores."""

    class_name: str
    values: tuple[str, ...]


class _Binding(NamedTuple):
    """A filter-to-consumer binding: the class and name of its consumer, its filter."""

    consumer_class: str
    consumer_name: str
    filter_name: str


def _class_name_hash(class_name: str) -> bytes:
    """Return the hashed class name that heads every instance record of a class."""
    digest = hashlib.sha256(class_name.upper().encode("utf-16-le")).hexdigest()
    return digest.upper().encode("utf-16-le")


_INSTANCE_HEADERS: tuple[tuple[str, re.Pattern[bytes]], ...] = tuple(
    (class_name, re.compile(re.escape(_class_name_hash(class_name))))
    for class_name in _CONSUMER_CLASSES
)


def _matches_before(
    pattern: re.Pattern[bytes], window: bytes, cutoff: int
) -> Iterator[re.Match[bytes]]:
    """Yield the matches of a pattern in a window that start before the cutoff."""
    for match in pattern.finditer(window):
        if match.start() >= cutoff:
            return
        yield match


def _declared_heap_end(
    window: bytes, heap_start: int, shortest_heap: int
) -> int | None:
    """Return the end a heap's flagged length declares, None if absent or too short."""
    field: int = _HEAP_LENGTH.unpack_from(window, heap_start - _HEAP_LENGTH.size)[0]
    length = field & ~_HEAP_LENGTH_FLAG
    if not field & _HEAP_LENGTH_FLAG or length < shortest_heap:
        return None
    return heap_start + length


def _text_runs(heap: bytes) -> Iterator[str]:
    """Yield each run of at least four text characters, in heap order."""
    flags = heap.translate(_BYTE_FLAGS)
    start = flags.find(_VALUE_START)
    while start != -1:
        end = flags.find(_OTHER_FLAG, start)
        if end == -1:
            end = len(heap)
        yield heap[start:end].decode("ascii")
        start = flags.find(_VALUE_START, end)


def _is_own_value(run: str) -> bool:
    """Report whether a carved run is a value; a system class name ends the heap."""
    return not run.startswith("__")


def _heap_values(window: bytes, header_start: int, class_name: str) -> tuple[str, ...]:
    """Return the first values of the instance heap that follows a class header."""
    class_string = b"\x00" + class_name.encode("ascii") + b"\x00"
    heap_start = window.find(
        class_string, header_start, header_start + _HEAP_SEARCH_BYTES
    )
    if heap_start == -1:
        return ()
    values_start = heap_start + len(class_string)
    furthest_end = heap_start + _MAX_HEAP_BYTES
    declared_end = _declared_heap_end(window, heap_start, len(class_string))
    runs: Iterator[str]
    if declared_end is None:
        carved_heap = window[values_start:furthest_end]
        runs = itertools.takewhile(_is_own_value, _text_runs(carved_heap))
    else:
        runs = _text_runs(window[values_start : min(declared_end, furthest_end)])
    return tuple(itertools.islice(runs, _MAX_HEAP_VALUES))


def _key_value(quoted: bytes) -> str:
    """Return a quoted key value of an object path with its backslash escapes undone."""
    return _KEY_ESCAPE.sub(rb"\1", quoted).decode("ascii", "replace")


def _bound_filter(window: bytes, consumer_end: int) -> str:
    """Return the filter a binding names after its consumer, empty without one."""
    match = _FILTER_REFERENCE.search(
        window, consumer_end, consumer_end + _FILTER_SEARCH_BYTES
    )
    return "" if match is None else _key_value(match.group(1))


def _window_records(window: bytes, cutoff: int) -> Iterator[_Consumer | _Binding]:
    """Yield each consumer instance and binding that starts before the cutoff."""
    for class_name, header in _INSTANCE_HEADERS:
        for match in _matches_before(header, window, cutoff):
            yield _Consumer(class_name, _heap_values(window, match.start(), class_name))
    for match in _matches_before(_CONSUMER_REFERENCE, window, cutoff):
        yield _Binding(
            match.group(1).decode("ascii"),
            _key_value(match.group(2)),
            _bound_filter(window, match.end()),
        )


def _overlapping_windows(handle: BinaryIO) -> Iterator[tuple[bytes, int]]:
    """Yield overlapping windows of a file, each with where the next one takes over."""
    window = handle.read(_WINDOW_BYTES)
    while block := handle.read(_WINDOW_BYTES):
        yield window, len(window) - _OVERLAP_BYTES
        window = window[-_OVERLAP_BYTES:] + block
    yield window, len(window)


def _repository_records(handle: BinaryIO) -> Iterator[_Consumer | _Binding]:
    """Yield the consumer instances and bindings of a repository, window by window."""
    for window, cutoff in _overlapping_windows(handle):
        yield from _window_records(window, cutoff)


def _consumers_by_value(
    consumers: list[_Consumer],
) -> dict[tuple[str, str], _Consumer]:
    """Map each class and value pair to the first consumer instance storing it."""
    by_value: dict[tuple[str, str], _Consumer] = {}
    for consumer in consumers:
        for value in consumer.values:
            by_value.setdefault((consumer.class_name, value), consumer)
    return by_value


def _payload(values: Iterable[str]) -> str:
    """Return the longest value, taken as the payload since a heap names no property."""
    return max(values, key=len, default="")


def _command(consumer_class: str, payload: str) -> str:
    """Return the command line a consumer starts, empty when it starts no program."""
    return payload if consumer_class == "CommandLineEventConsumer" else ""


def _shown(value: str) -> str:
    """Return a value as a report shows it, cut to the limit and marked when cut."""
    if len(value) <= _MAX_SHOWN_CHARS:
        return value
    return f"{value[:_MAX_SHOWN_CHARS]} ... ({len(value)} characters)"


def _binding_row(binding: _Binding, consumer: _Consumer | None) -> tuple[str, str]:
    """Return the description and command of a binding and the consumer it names."""
    values = () if consumer is None else consumer.values
    payload = _payload(value for value in values if value != binding.consumer_name)
    description = f'{binding.consumer_class} "{binding.consumer_name}"'
    if binding.filter_name:
        description += f' bound to filter "{binding.filter_name}"'
    if payload:
        description += f": {_shown(payload)}"
    return description, _command(binding.consumer_class, payload)


def _instance_row(consumer: _Consumer) -> tuple[str, str]:
    """Return the description and command of a consumer instance no binding shows."""
    listed = " | ".join(map(_shown, consumer.values))
    description = f"{consumer.class_name} instance: {listed}"
    return description, _command(consumer.class_name, _payload(consumer.values))


@register_plugin
class WmiEventSubscription(WindowsPlugin):
    """Reports the WMI event consumers and bindings recorded in the CIM repository."""

    definition = CheckDefinition(
        id="wmi_event_subscription",
        technique="WMI Event Subscription",
        mitre_id="T1546.003",
        description=(
            "A WMI event consumer recorded in the CIM repository. When bound to an "
            "event filter, it acts each time the filter's event occurs, across "
            "reboots: a CommandLineEventConsumer starts a program, an "
            "ActiveScriptEventConsumer runs a script."
        ),
    )

    def run(self) -> list[Finding]:
        """Report the consumers and bindings of each CIM repository the image holds."""
        findings: list[Finding] = []
        for repository in _REPOSITORY_FILES:
            host_path = self.filesystem.resolve_file(repository)
            if host_path is None:
                continue
            consumers, bindings = self._read_records(host_path, repository)
            findings.extend(self._findings(consumers, bindings, repository))
        return findings

    def _read_records(
        self, host_path: Path, repository: str
    ) -> tuple[list[_Consumer], list[_Binding]]:
        """Read the distinct consumer instances and bindings of a repository file."""
        consumers: list[_Consumer] = []
        bindings: list[_Binding] = []
        repository_file = io_path(host_path)
        try:
            with repository_file.open("rb") as handle:
                records = _repository_records(handle)
                for record in itertools.islice(records, _MAX_EXAMINED_RECORDS):
                    if isinstance(record, _Binding):
                        bindings.append(record)
                    elif record.values:
                        consumers.append(record)
                if next(records, None) is not None:
                    size = repository_file.stat().st_size
                    record_artifact_failure(
                        self.definition.id,
                        repository,
                        f"stopped after examining {_MAX_EXAMINED_RECORDS} consumer "
                        f"and binding records of the {size} byte repository",
                    )
        except OSError as error:
            record_artifact_failure(self.definition.id, repository, error)
        return list(dict.fromkeys(consumers)), list(dict.fromkeys(bindings))

    def _findings(
        self, consumers: list[_Consumer], bindings: list[_Binding], repository: str
    ) -> list[Finding]:
        """Report each binding and its consumer, then each consumer no binding shows."""
        by_value = _consumers_by_value(consumers)
        bound_consumers = {
            binding: by_value.get((binding.consumer_class, binding.consumer_name))
            for binding in bindings
        }
        rows = [
            _binding_row(binding, consumer)
            for binding, consumer in bound_consumers.items()
        ]
        shown_by_binding = set(bound_consumers.values())
        rows.extend(
            _instance_row(consumer)
            for consumer in consumers
            if consumer not in shown_by_binding
        )
        return [
            self.make_finding(
                path=repository,
                value=description,
                access=AccessLevel.SYSTEM,
                command=command,
                time_evidence=(FileWriteTime(path=repository, weak=True),),
            )
            for description, command in rows
        ]
