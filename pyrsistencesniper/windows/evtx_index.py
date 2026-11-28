"""Event log channels read on first use and searched by event id and data field."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import Evtx.Evtx as EvtxReader
from defusedxml import ElementTree

from pyrsistencesniper.core.filesystem import io_path, safe_is_file
from pyrsistencesniper.windows.filesystem import WindowsImage

logger = logging.getLogger(__name__)

_LOGS_DIRECTORY = "Windows\\System32\\winevt\\Logs"
_MAX_LOG_BYTES = 256 * 1024 * 1024
_MAX_RECORDS_PER_CHUNK = 10_000

_EVENT_NAMESPACE = "{http://schemas.microsoft.com/win/2004/08/events/event}"
_EVENT_ID_DIGITS = re.compile(r"[0-9]{1,5}")


@dataclass(frozen=True, slots=True)
class EventRecord:
    """One event record: when it was logged, its event id and number, its named data."""

    when: datetime
    event_id: int
    record_number: int
    event_data: dict[str, str]


class EvtxIndex:
    """Reads each requested channel once per id set and finds its records by field."""

    def __init__(self, filesystem: WindowsImage) -> None:
        self._filesystem = filesystem
        self._records: dict[tuple[str, frozenset[int]], list[EventRecord] | None] = {}
        self._field_indexes: dict[
            tuple[str, frozenset[int], str], dict[str, list[EventRecord]]
        ] = {}

    def channel_available(self, channel: str, event_ids: tuple[int, ...]) -> bool:
        """Report whether the channel's log was found and read, whatever it holds."""
        return self._load(channel, frozenset(event_ids)) is not None

    def matches(
        self,
        channel: str,
        event_ids: tuple[int, ...],
        match_field: str,
        match_value: str,
    ) -> list[EventRecord]:
        """Return the records of these ids whose data field matches the value."""
        wanted = _match_key(match_value)
        if not wanted:
            return []
        field_index = self._field_index(channel, frozenset(event_ids), match_field)
        return list(field_index.get(wanted, ()))

    def _field_index(
        self, channel: str, event_ids: frozenset[int], match_field: str
    ) -> dict[str, list[EventRecord]]:
        """Return the channel's records grouped by one field's match key, built once."""
        key = (channel, event_ids, match_field)
        if key not in self._field_indexes:
            field_index: dict[str, list[EventRecord]] = {}
            for record in self._load(channel, event_ids) or []:
                field_value = _match_key(record.event_data.get(match_field, ""))
                field_index.setdefault(field_value, []).append(record)
            self._field_indexes[key] = field_index
        return self._field_indexes[key]

    def _load(
        self, channel: str, event_ids: frozenset[int]
    ) -> list[EventRecord] | None:
        """Return the records of these ids, read once, None for an unusable log."""
        key = (channel, event_ids)
        if key not in self._records:
            path = self._locate(channel)
            self._records[key] = None if path is None else _read_log(path, event_ids)
        return self._records[key]

    def _locate(self, channel: str) -> Path | None:
        """Find the log under the name Windows gives it or a collector's encoding."""
        log_name = channel.replace("/", "%4") + ".evtx"
        for name in (log_name, log_name.replace("%", "%25")):
            candidate = self._filesystem.resolve(f"{_LOGS_DIRECTORY}\\{name}")
            if candidate is not None and safe_is_file(candidate):
                return candidate
        logger.debug("Event log absent: %s", channel)
        return None


def _match_key(text: str) -> str:
    """Fold text as matching compares it: casefolded, leading backslashes dropped."""
    return text.casefold().lstrip("\\")


def _read_log(path: Path, event_ids: frozenset[int]) -> list[EventRecord] | None:
    """Read the records of these ids, None for a log too big, cleared or unreadable."""
    host_path = io_path(path)
    records: list[EventRecord] = []
    unreadable = 0
    try:
        if host_path.stat().st_size > _MAX_LOG_BYTES:
            logger.warning("Skipping oversized event log %s", path.name)
            return None
        with EvtxReader.Evtx(str(host_path)) as log:
            header = log.get_file_header()
            if (
                header.chunk_count() <= 1
                and header.next_record_number() > _MAX_RECORDS_PER_CHUNK
            ):
                logger.warning("Event log %s appears cleared", path.name)
                return None
            for record in log.records():
                event_record = _event_record(record)
                if event_record is None:
                    unreadable += 1
                elif event_record.event_id in event_ids:
                    records.append(event_record)
    except Exception:
        logger.warning("Failed to read event log %s", path.name)
        logger.debug("Event log read error details:", exc_info=True)
        return None
    if unreadable:
        logger.warning(
            "Skipped %d unreadable record(s) in %s; timestamps drawn from "
            "this channel are incomplete",
            unreadable,
            path.name,
        )
    return records


def _event_record(record: EvtxReader.Record) -> EventRecord | None:
    """Read a record's time, event id, number and named data, None when unreadable."""
    try:
        root = ElementTree.fromstring(record.xml())
    except Exception:
        return None
    event_id = (
        root.findtext(f"{_EVENT_NAMESPACE}System/{_EVENT_NAMESPACE}EventID") or ""
    ).strip()
    if not _EVENT_ID_DIGITS.fullmatch(event_id):
        return None
    return EventRecord(
        when=record.timestamp().replace(tzinfo=UTC),
        event_id=int(event_id),
        record_number=record.record_num(),
        event_data={
            name: node.text or ""
            for node in root.iter(f"{_EVENT_NAMESPACE}Data")
            if (name := node.get("Name"))
        },
    )
