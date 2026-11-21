"""WMI event consumers and their bindings, carved from the CIM repository."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple

from pyrsistencesniper.core.filesystem import io_path, safe_is_file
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
    from collections.abc import Iterator
    from typing import BinaryIO

_CIM_PATHS: tuple[str, ...] = (
    r"Windows\System32\wbem\Repository\OBJECTS.DATA",
    r"Windows\System32\wbem\Repository\FS\OBJECTS.DATA",
)

# Detection anchors on these instance records. A property name such as
# CommandLineTemplate belongs to the class schema Windows ships and is present
# on every machine, in every installed language.
_CONSUMER_CLASSES: tuple[str, ...] = (
    "ActiveScriptEventConsumer",
    "CommandLineEventConsumer",
    "LogFileEventConsumer",
    "NTEventLogEventConsumer",
    "SMTPEventConsumer",
)
# The one consumer class whose payload is a command line Windows starts.
_COMMAND_LINE_CLASS = "CommandLineEventConsumer"

_BINDING_RE = re.compile(
    rb"((?:ActiveScript|CommandLine|LogFile|NTEventLog|SMTP)EventConsumer)"
    rb'\.Name="([^"\x00]{1,256})"'
)

_FILTER_RE = re.compile(rb'__EventFilter\.Name="([^"\x00]{1,256})"')

# A stored value is a run of at least four printable characters. Runs are found
# on a copy of the heap mapped to one flag per byte, with bytes.find: a regular
# expression walks a heap crafted from shorter runs about ten times slower, and
# ten thousand such heaps are what a hostile repository would supply.
_MIN_VALUE_BYTES = 4
_PRINTABLE_ASCII = range(0x20, 0x7F)
_PRINTABLE = bytes(byte in _PRINTABLE_ASCII for byte in range(256))
_VALUE_START = b"\x01" * _MIN_VALUE_BYTES

_HEADER_SEARCH = 1024
_BINDING_WINDOW = 512
_MAX_HEAP_STRINGS = 6
_MAX_PAYLOAD = 300

# The repository is read in overlapping windows, so a multi-gigabyte one costs
# time but not memory. The overlap only has to exceed the longest span a record
# scan reads past a match, which is the header search plus the longest heap.
_WINDOW_BYTES = 4 * 1024 * 1024
_OVERLAP_BYTES = 64 * 1024

# Counts every record header and binding examined, kept or not. A count of the
# kept ones alone would let a repository of records that yield nothing make the
# scan read a heap for each of them without ever reaching the limit.
_MAX_EXAMINED_RECORDS = 10_000

# An instance heap opens with a little-endian length whose high bit is set, so
# the record itself states where its values end. A record stating no length
# (carved, or with its class name not heading the heap) is read to the longest
# heap the overlap can carry across a read boundary, which is that overlap less
# the header search. A value is kept whole up to that bound, and a report shows
# its first _MAX_PAYLOAD characters and says so when it was cut.
_HEAP_LENGTH_FLAG = 0x8000_0000
_HEAP_LENGTH_MASK = 0x7FFF_FFFF
_HEAP_LENGTH_BYTES = 4
_MAX_HEAP_BYTES = _OVERLAP_BYTES - _HEADER_SEARCH


class _Instance(NamedTuple):
    """One consumer instance record: its class and the values its heap stores."""

    class_name: str
    values: tuple[str, ...]


class _Binding(NamedTuple):
    """One filter-to-consumer binding: the consumer it names, and its filter."""

    class_name: str
    instance: str
    filter_name: str


def _class_name_hash(class_name: str) -> bytes:
    """Return the hashed class name that heads every instance record of a class."""
    digest = hashlib.sha256(class_name.upper().encode("utf-16-le")).hexdigest()
    return digest.upper().encode("utf-16-le")


_HEADER_RES: tuple[tuple[re.Pattern[bytes], str], ...] = tuple(
    (re.compile(re.escape(_class_name_hash(class_name))), class_name)
    for class_name in _CONSUMER_CLASSES
)


def _heap_end(data: bytes, heap_start: int, smallest_credible: int) -> int:
    """Return where the heap ends: the length the record declares, else the bound."""
    bound = min(heap_start + _MAX_HEAP_BYTES, len(data))
    field = data[max(heap_start - _HEAP_LENGTH_BYTES, 0) : heap_start]
    declared = int.from_bytes(field, "little")
    if not declared & _HEAP_LENGTH_FLAG:
        return bound
    length = declared & _HEAP_LENGTH_MASK
    if length < smallest_credible:
        return bound
    return min(heap_start + length, bound)


def _printable_runs(heap: bytes) -> Iterator[str]:
    """Yield each run of at least four printable characters, in heap order."""
    printable = heap.translate(_PRINTABLE)
    start = printable.find(_VALUE_START)
    while start != -1:
        end = printable.find(b"\x00", start)
        if end == -1:
            end = len(heap)
        yield heap[start:end].decode("ascii")
        start = printable.find(_VALUE_START, end)


def _heap_values(data: bytes, start: int, class_name: str) -> tuple[str, ...]:
    """Return the values stored in the instance heap that follows a class header."""
    marker = b"\x00" + class_name.encode("ascii") + b"\x00"
    index = data.find(marker, start, start + _HEADER_SEARCH)
    if index == -1:
        return ()
    heap = data[index + len(marker) : _heap_end(data, index, len(marker))]
    values: list[str] = []
    for text in _printable_runs(heap):
        if text.startswith("__"):
            break
        values.append(text)
        if len(values) == _MAX_HEAP_STRINGS:
            break
    return tuple(values)


def _nearest_filter(data: bytes, offset: int) -> str:
    """Return the filter named closest after a consumer reference in a binding."""
    match = _FILTER_RE.search(data, offset, offset + _BINDING_WINDOW)
    return match.group(1).decode("ascii", "replace") if match else ""


# Lazy on purpose: the reader stops asking once its budget is spent, and no
# heap behind a later header is read for a record nobody will look at.
def _window_records(window: bytes, cutoff: int) -> Iterator[_Instance | _Binding]:
    """Yield each instance record and binding that starts before the cutoff."""
    for header_re, class_name in _HEADER_RES:
        for match in header_re.finditer(window):
            if match.start() >= cutoff:
                break
            yield _Instance(class_name, _heap_values(window, match.start(), class_name))
    for match in _BINDING_RE.finditer(window):
        if match.start() >= cutoff:
            break
        yield _Binding(
            match.group(1).decode("ascii"),
            match.group(2).decode("ascii", "replace"),
            _nearest_filter(window, match.end()),
        )


def _iter_windows(handle: BinaryIO) -> Iterator[tuple[bytes, int]]:
    """Yield each overlapping window with the offset past which matches are deferred."""
    window = handle.read(_WINDOW_BYTES)
    while window:
        block = handle.read(_WINDOW_BYTES)
        if not block:
            yield window, len(window)
            return
        yield window, max(len(window) - _OVERLAP_BYTES, 0)
        window = window[-_OVERLAP_BYTES:] + block


def _repository_records(handle: BinaryIO) -> Iterator[_Instance | _Binding]:
    """Yield the records of a whole repository, read one window at a time."""
    for window, cutoff in _iter_windows(handle):
        yield from _window_records(window, cutoff)


def _heap_index(instances: list[_Instance]) -> dict[tuple[str, str], _Instance]:
    """Map each (class, value) pair to the first instance record holding it."""
    # Built once per repository. Scanning every heap per binding instead is
    # quadratic, and a crafted repository supplies both sides of that product.
    index: dict[tuple[str, str], _Instance] = {}
    for instance in instances:
        for value in instance.values:
            index.setdefault((instance.class_name, value), instance)
    return index


# Heap order differs per class and no property names survive in a record, so
# the longest value beside the instance's name is taken to be its payload.
def _payload(values: tuple[str, ...], instance_name: str = "") -> str:
    """Return the longest value an instance stores, its own name left out."""
    return max(
        (value for value in values if value != instance_name), key=len, default=""
    )


def _shown(value: str) -> str:
    """Return a value as a report shows it, cut to the limit and marked when cut."""
    if len(value) <= _MAX_PAYLOAD:
        return value
    return f"{value[:_MAX_PAYLOAD]} ... ({len(value)} characters)"


def _describe_bound(binding: _Binding, payload: str) -> str:
    """Render a consumer instance named by a binding, with its filter and payload."""
    description = f'{binding.class_name} "{binding.instance}"'
    if binding.filter_name:
        description += f' bound to filter "{binding.filter_name}"'
    if payload:
        description += f": {_shown(payload)}"
    return description


def _describe_unbound(instance: _Instance) -> str:
    """Render an instance record that no surviving binding refers to."""
    return f"{instance.class_name} instance: {' | '.join(map(_shown, instance.values))}"


def _command(class_name: str, payload: str) -> str:
    """Return the command line a consumer starts, empty when it starts no program."""
    return payload if class_name == _COMMAND_LINE_CLASS else ""


@register_plugin
class WmiEventSubscription(WindowsPlugin):
    """Reports each WMI event consumer recorded in the CIM repository."""

    definition = CheckDefinition(
        id="wmi_event_subscription",
        technique="WMI Event Subscription",
        mitre_id="T1546.003",
        description=(
            "WMI permanent event subscriptions (CommandLineEventConsumer, "
            "ActiveScriptEventConsumer) execute commands or scripts in "
            "response to system events. These persist in the CIM repository "
            "and survive reboots."
        ),
    )

    def run(self) -> list[Finding]:
        """Report consumer instances recorded in the CIM repository."""
        findings: list[Finding] = []
        for repository in _CIM_PATHS:
            host_path = self.filesystem.resolve(repository)
            if host_path is None or not safe_is_file(host_path):
                continue
            instances, bindings = self._read_records(host_path, repository)
            findings.extend(self._consumer_findings(instances, bindings, repository))
        return findings

    def _read_records(
        self, host_path: Path, repository: str
    ) -> tuple[list[_Instance], list[_Binding]]:
        """Stream the repository so its size costs the scan time but not memory."""
        instances: list[_Instance] = []
        bindings: dict[tuple[str, str], _Binding] = {}
        examined = 0
        try:
            repository_bytes = io_path(host_path).stat().st_size
            with io_path(host_path).open("rb") as handle:
                for record in _repository_records(handle):
                    if examined == _MAX_EXAMINED_RECORDS:
                        record_artifact_failure(
                            self.definition.id,
                            repository,
                            f"stopped after examining {examined} consumer records; "
                            f"the rest of the {repository_bytes} byte repository "
                            "was not examined",
                        )
                        break
                    examined += 1
                    # An uncompacted repository keeps stale copies of a binding,
                    # and the first copy read stands for them all.
                    if isinstance(record, _Binding):
                        bindings.setdefault(
                            (record.class_name, record.instance), record
                        )
                    elif record.values:
                        instances.append(record)
        except (OSError, MemoryError) as error:
            record_artifact_failure(self.definition.id, repository, error)
        return instances, list(bindings.values())

    def _consumer_findings(
        self, instances: list[_Instance], bindings: list[_Binding], repository: str
    ) -> list[Finding]:
        """Report each bound consumer, then each instance no binding names."""
        index = _heap_index(instances)
        consumers: list[tuple[str, str]] = []
        for binding in bindings:
            named = index.get((binding.class_name, binding.instance))
            payload = "" if named is None else _payload(named.values, binding.instance)
            consumers.append(
                (
                    _describe_bound(binding, payload),
                    _command(binding.class_name, payload),
                )
            )
        bound_names = {binding.instance for binding in bindings}
        consumers.extend(
            (
                _describe_unbound(instance),
                _command(instance.class_name, _payload(instance.values)),
            )
            for instance in instances
            if bound_names.isdisjoint(instance.values)
        )
        # The repository is one file for every consumer, so its write time dates
        # the last change to any of them and is only weak evidence for one.
        return [
            self.make_finding(
                path=repository,
                value=description,
                access=AccessLevel.SYSTEM,
                command=command,
                time_evidence=(FileWriteTime(path=repository, weak=True),),
            )
            for description, command in consumers
        ]
