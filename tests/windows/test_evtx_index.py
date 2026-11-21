"""Tests for the event log index: channel lookup, record matching and refusals."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from pyrsistencesniper.windows import evtx_index as evtx_module
from pyrsistencesniper.windows.evtx_index import EventRecord, EvtxIndex
from pyrsistencesniper.windows.filesystem import WindowsImage

from .conftest import EventLogs, FakeEventRecord, link_directory

_NS = "http://schemas.microsoft.com/win/2004/08/events/event"
_WHEN = datetime(2026, 7, 21, 12, 0, 0, tzinfo=UTC)
_TASK_CHANNEL = "Microsoft-Windows-TaskScheduler/Operational"


def _service(event_id: int, name: str, number: int) -> FakeEventRecord:
    """Build a Service Control Manager record naming one service."""
    return FakeEventRecord(event_id, "ServiceName", name, number)


def _service_hit(event_id: int, name: str, number: int) -> EventRecord:
    """Return the indexed form of a record built by _service."""
    return EventRecord(_WHEN, event_id, number, {"ServiceName": name})


def test_matches_returns_the_record_with_its_time_id_number_and_data(
    image_root: Path, event_logs: EventLogs
) -> None:
    """A record is returned whole: UTC time, event id, number and named fields."""
    xml = (
        f'<Event xmlns="{_NS}"><System><EventID>7045</EventID></System><EventData>'
        '<Data Name="ServiceName">EvilSvc</Data><Data Name="ImagePath"></Data>'
        "<Data>unnamed</Data></EventData></Event>"
    )
    event_logs.seed("System.evtx", FakeEventRecord(0, "", "", 3, xml=xml))
    index = EvtxIndex(WindowsImage(image_root))

    assert index.matches("System", (7045,), "ServiceName", "evilsvc") == [
        EventRecord(
            when=_WHEN,
            event_id=7045,
            record_number=3,
            data={"ServiceName": "EvilSvc", "ImagePath": ""},
        )
    ]


@pytest.mark.parametrize(
    ("logged", "wanted"),
    [
        pytest.param("\\Evil", "Evil", id="logged_with_a_leading_backslash"),
        pytest.param("Evil", "\\Evil", id="asked_with_a_leading_backslash"),
        pytest.param("EVIL", "evil", id="another_case"),
    ],
)
def test_matching_ignores_case_and_leading_backslashes(
    image_root: Path, event_logs: EventLogs, logged: str, wanted: str
) -> None:
    """Task names are logged rooted and asked for bare, and both must meet."""
    event_logs.seed("Security.evtx", FakeEventRecord(4698, "TaskName", logged, 1))
    index = EvtxIndex(WindowsImage(image_root))

    assert index.matches("Security", (4698,), "TaskName", wanted) == [
        EventRecord(_WHEN, 4698, 1, {"TaskName": logged})
    ]


def test_matching_needs_the_event_id_the_field_and_the_value(
    image_root: Path, event_logs: EventLogs
) -> None:
    """A record of another id, another field or another value does not match."""
    event_logs.seed(
        "System.evtx",
        _service(7040, "EvilSvc", 1),
        FakeEventRecord(7045, "ImagePath", "EvilSvc", 2),
        _service(7045, "OtherSvc", 3),
        _service(7045, "EvilSvc", 4),
    )
    index = EvtxIndex(WindowsImage(image_root))

    assert index.matches("System", (7045,), "ServiceName", "EvilSvc") == [
        _service_hit(7045, "EvilSvc", 4)
    ]


@pytest.mark.parametrize(
    ("event_ids", "match_value"),
    [
        pytest.param((), "EvilSvc", id="no_event_id"),
        pytest.param((7045,), "", id="no_match_value"),
    ],
)
def test_descriptor_naming_no_id_or_no_value_matches_nothing(
    image_root: Path,
    event_logs: EventLogs,
    event_ids: tuple[int, ...],
    match_value: str,
) -> None:
    """An empty id set or an empty value selects no record."""
    event_logs.seed(
        "System.evtx",
        _service(7045, "EvilSvc", 1),
        FakeEventRecord(7045, "ImagePath", "evil.exe", 2),
    )
    index = EvtxIndex(WindowsImage(image_root))

    assert index.matches("System", event_ids, "ServiceName", match_value) == []


@pytest.mark.parametrize(
    "file_name",
    [
        pytest.param("Microsoft-Windows-TaskScheduler%4Operational.evtx", id="escaped"),
        pytest.param(
            "Microsoft-Windows-TaskScheduler%254Operational.evtx", id="escaped_twice"
        ),
    ],
)
def test_channel_is_found_under_either_escaping_of_its_name(
    image_root: Path, event_logs: EventLogs, file_name: str
) -> None:
    """A collection that escapes the percent sign again still yields its log."""
    event_logs.seed(file_name, FakeEventRecord(106, "TaskName", "\\Evil", 1))
    index = EvtxIndex(WindowsImage(image_root))

    assert index.channel_available(_TASK_CHANNEL, (106,)) is True
    assert index.matches(_TASK_CHANNEL, (106,), "TaskName", "Evil") == [
        EventRecord(_WHEN, 106, 1, {"TaskName": "\\Evil"})
    ]


@pytest.mark.parametrize(
    ("chunks", "next_record", "readable"),
    [
        pytest.param(1, 11_000_000, False, id="one_chunk_far_into_the_numbering"),
        pytest.param(0, 10_001, False, id="no_chunk_just_past_the_floor"),
        pytest.param(1, 10_000, True, id="one_chunk_at_the_floor"),
        pytest.param(2, 11_000_000, True, id="two_chunks"),
    ],
)
def test_cleared_log_is_refused(
    image_root: Path,
    event_logs: EventLogs,
    chunks: int,
    next_record: int,
    readable: bool,
) -> None:
    """A log emptied after its records were numbered is treated as unavailable."""
    event_logs.seed(
        "Security.evtx",
        FakeEventRecord(4698, "TaskName", "\\Evil", 1),
        chunks=chunks,
        next_record=next_record,
    )
    index = EvtxIndex(WindowsImage(image_root))
    hits = index.matches("Security", (4698,), "TaskName", "\\Evil")

    assert index.channel_available("Security", (4698,)) is readable
    assert hits == ([EventRecord(_WHEN, 4698, 1, {"TaskName": "\\Evil"})] * readable)


def test_absent_log_is_not_available_and_nothing_is_opened(
    image_root: Path, event_logs: EventLogs
) -> None:
    """A channel the image never held is reported missing, so it can be asked for."""
    event_logs.directory.mkdir(parents=True)
    index = EvtxIndex(WindowsImage(image_root))

    assert index.matches("System", (7045,), "ServiceName", "EvilSvc") == []
    assert index.channel_available("System", (7045,)) is False
    assert event_logs.opened == []


def test_log_that_will_not_parse_is_not_available(
    image_root: Path, event_logs: EventLogs
) -> None:
    """A damaged log costs its own channel and raises nothing into the scan."""
    event_logs.write("System.evtx", b"not an event log")
    index = EvtxIndex(WindowsImage(image_root))

    assert index.matches("System", (7045,), "ServiceName", "EvilSvc") == []
    assert index.channel_available("System", (7045,)) is False


def test_oversized_log_is_refused_unopened(
    image_root: Path, event_logs: EventLogs, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A log past the size bound is never handed to the parser."""
    log = event_logs.seed("System.evtx", _service(7045, "EvilSvc", 1))
    log.write_bytes(bytes(33))
    monkeypatch.setattr(evtx_module, "_MAX_LOG_BYTES", 32)
    index = EvtxIndex(WindowsImage(image_root))

    assert index.matches("System", (7045,), "ServiceName", "EvilSvc") == []
    assert index.channel_available("System", (7045,)) is False
    assert event_logs.opened == []


def test_log_at_the_size_bound_is_read(
    image_root: Path, event_logs: EventLogs, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The bound refuses only what exceeds it."""
    log = event_logs.seed("System.evtx", _service(7045, "EvilSvc", 1))
    log.write_bytes(bytes(32))
    monkeypatch.setattr(evtx_module, "_MAX_LOG_BYTES", 32)
    index = EvtxIndex(WindowsImage(image_root))

    assert index.matches("System", (7045,), "ServiceName", "EvilSvc") == [
        _service_hit(7045, "EvilSvc", 1)
    ]


def test_log_behind_a_link_that_leaves_the_image_is_not_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The log folder is resolved through the image, so a link out of it is refused."""
    root = tmp_path / "image"
    (root / "Windows" / "System32").mkdir(parents=True)
    outside = EventLogs(tmp_path / "outside")
    outside.seed("System.evtx", _service(7045, "EvilSvc", 1))
    monkeypatch.setattr(evtx_module, "EvtxReader", SimpleNamespace(Evtx=outside.reader))
    link_directory(root / "Windows" / "System32" / "winevt", outside.directory.parent)
    index = EvtxIndex(WindowsImage(root))

    assert index.matches("System", (7045,), "ServiceName", "EvilSvc") == []
    assert index.channel_available("System", (7045,)) is False
    assert outside.opened == []


def test_unreadable_record_costs_only_itself(
    image_root: Path, event_logs: EventLogs
) -> None:
    """A record with malformed XML or without a numeric event id is passed over."""
    no_id = f'<Event xmlns="{_NS}"><System></System></Event>'
    bad_id = f'<Event xmlns="{_NS}"><System><EventID>x</EventID></System></Event>'
    event_logs.seed(
        "System.evtx",
        FakeEventRecord(0, "", "", 1, xml="<Event"),
        FakeEventRecord(0, "", "", 2, xml=no_id),
        FakeEventRecord(0, "", "", 3, xml=bad_id),
        _service(7045, "EvilSvc", 4),
    )
    index = EvtxIndex(WindowsImage(image_root))

    assert index.channel_available("System", (7045,)) is True
    assert index.matches("System", (7045,), "ServiceName", "EvilSvc") == [
        _service_hit(7045, "EvilSvc", 4)
    ]


def test_channel_is_parsed_once_per_set_of_event_ids(
    image_root: Path, event_logs: EventLogs
) -> None:
    """A repeated query costs no read; another id set reads the log again."""
    log = event_logs.seed(
        "System.evtx", _service(7045, "EvilSvc", 1), _service(7040, "EvilSvc", 2)
    )
    index = EvtxIndex(WindowsImage(image_root))

    index.matches("System", (7045, 7040), "ServiceName", "EvilSvc")
    index.matches("System", (7040, 7045, 7045), "ServiceName", "OtherSvc")
    index.channel_available("System", (7045, 7040))
    assert event_logs.opened == [log.resolve()]

    assert index.matches("System", (7040,), "ServiceName", "EvilSvc") == [
        _service_hit(7040, "EvilSvc", 2)
    ]
    assert event_logs.opened == [log.resolve(), log.resolve()]


def test_channel_holding_none_of_the_wanted_ids_is_still_available(
    image_root: Path, event_logs: EventLogs
) -> None:
    """A collected log holding none of the wanted ids stays available."""
    event_logs.seed("System.evtx", _service(7040, "EvilSvc", 1))
    index = EvtxIndex(WindowsImage(image_root))

    assert index.matches("System", (7045,), "ServiceName", "EvilSvc") == []
    assert index.channel_available("System", (7045,)) is True
