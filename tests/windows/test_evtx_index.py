"""Tests for the event log index: channel lookup, record matching and refusals."""

from __future__ import annotations

import logging
import os
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
from pyrsistencesniper.windows import evtx_index as evtx_module
from pyrsistencesniper.windows.evtx_index import EventRecord, EvtxIndex
from pyrsistencesniper.windows.filesystem import WindowsImage

from ..conftest import link_directory
from .conftest import EventLogs, FakeEventRecord

_EVENT_NAMESPACE = "http://schemas.microsoft.com/win/2004/08/events/event"
_RECORD_TIME = datetime(2026, 7, 21, 12, 0, 0, tzinfo=UTC)
_LOGGED_READ_FAILURE = [
    (evtx_module.__name__, logging.WARNING, "Failed to read event log System.evtx"),
    (evtx_module.__name__, logging.DEBUG, "Event log read error details:"),
]


class _DeniedLogPath:
    """Stands in for a log path whose size the volume denies to the reader."""

    def stat(self) -> os.stat_result:
        """Raise the access error a volume gives for a file the reader is denied."""
        raise PermissionError(13, "Access is denied")


def _service(event_id: int, name: str, number: int) -> FakeEventRecord:
    """Build a Service Control Manager record naming one service."""
    return FakeEventRecord(event_id, "ServiceName", name, number)


def _indexed_service(event_id: int, name: str, number: int) -> EventRecord:
    """Return the indexed form of a record built by _service."""
    return EventRecord(_RECORD_TIME, event_id, number, {"ServiceName": name})


def _service_with_event_id(event_id_text: str, number: int) -> FakeEventRecord:
    """Build a record naming EvilSvc whose EventID element holds this text."""
    xml = (
        f'<Event xmlns="{_EVENT_NAMESPACE}"><System><EventID>{event_id_text}</EventID>'
        '</System><EventData><Data Name="ServiceName">EvilSvc</Data></EventData>'
        "</Event>"
    )
    return FakeEventRecord(0, "", "", number, xml=xml)


def test_matching_record_is_returned_with_its_time_id_number_and_data(
    image_root: Path, event_logs: EventLogs
) -> None:
    """A record is returned whole: UTC time, event id, number and named fields."""
    xml = (
        f'<Event xmlns="{_EVENT_NAMESPACE}"><System><EventID>7045</EventID></System>'
        '<EventData><Data Name="ServiceName">EvilSvc</Data><Data Name="ImagePath">'
        "</Data><Data>unnamed</Data></EventData></Event>"
    )
    event_logs.seed("System.evtx", FakeEventRecord(0, "", "", 3, xml=xml))
    index = EvtxIndex(WindowsImage(image_root))

    assert index.matches("System", (7045,), "ServiceName", "evilsvc") == [
        EventRecord(
            when=_RECORD_TIME,
            event_id=7045,
            record_number=3,
            event_data={"ServiceName": "EvilSvc", "ImagePath": ""},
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
    """A leading backslash on either side and the letter case are ignored."""
    event_logs.seed("Security.evtx", FakeEventRecord(4698, "TaskName", logged, 1))
    index = EvtxIndex(WindowsImage(image_root))

    assert index.matches("Security", (4698,), "TaskName", wanted) == [
        EventRecord(_RECORD_TIME, 4698, 1, {"TaskName": logged})
    ]


def test_matching_needs_the_event_id_the_field_and_the_value(
    image_root: Path, event_logs: EventLogs
) -> None:
    """Only the record carrying the wanted id, field and value matches."""
    event_logs.seed(
        "System.evtx",
        _service(7040, "EvilSvc", 1),
        FakeEventRecord(7045, "ImagePath", "EvilSvc", 2),
        _service(7045, "OtherSvc", 3),
        _service(7045, "EvilSvc", 4),
    )
    index = EvtxIndex(WindowsImage(image_root))

    assert index.matches("System", (7045,), "ServiceName", "EvilSvc") == [
        _indexed_service(7045, "EvilSvc", 4)
    ]


@pytest.mark.parametrize(
    ("event_ids", "match_value"),
    [
        pytest.param((), "EvilSvc", id="no_event_id"),
        pytest.param((7045,), "", id="no_match_value"),
    ],
)
def test_query_without_an_event_id_or_a_value_matches_nothing(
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


def test_one_read_answers_queries_on_each_field_by_its_own_values(
    image_root: Path, event_logs: EventLogs
) -> None:
    """Queries on two fields read the log once, and each matches its own field."""
    log = event_logs.seed(
        "System.evtx",
        FakeEventRecord(7045, "ImagePath", r"C:\evil.exe", 1),
        _service(7045, "EvilSvc", 2),
    )
    index = EvtxIndex(WindowsImage(image_root))

    by_name = index.matches("System", (7045,), "ServiceName", "EvilSvc")
    by_image = index.matches("System", (7045,), "ImagePath", r"c:\EVIL.exe")
    by_name_as_image = index.matches("System", (7045,), "ImagePath", "EvilSvc")

    assert by_name == [_indexed_service(7045, "EvilSvc", 2)]
    assert by_image == [
        EventRecord(_RECORD_TIME, 7045, 1, {"ImagePath": r"C:\evil.exe"})
    ]
    assert by_name_as_image == []
    assert event_logs.opened == [log.resolve()]


def test_queries_on_one_field_fold_each_record_once(
    image_root: Path, event_logs: EventLogs, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Queries on one field fold each record once and each queried value once."""
    services = [f"Svc{number}" for number in range(50)]
    event_logs.seed(
        "System.evtx",
        *(_service(7045, name, number) for number, name in enumerate(services, 1)),
    )
    folded: list[str] = []
    fold = evtx_module._match_key

    def counted_fold(text: str) -> str:
        """Note one fold, then fold the text as the index does."""
        folded.append(text)
        return fold(text)

    monkeypatch.setattr(evtx_module, "_match_key", counted_fold)
    index = EvtxIndex(WindowsImage(image_root))
    queried = services[:20]

    for name in queried:
        index.matches("System", (7045,), "ServiceName", name)

    assert sorted(folded) == sorted([*services, *queried])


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
    channel = "Microsoft-Windows-TaskScheduler/Operational"

    assert index.channel_available(channel, (106,)) is True
    assert index.matches(channel, (106,), "TaskName", "Evil") == [
        EventRecord(_RECORD_TIME, 106, 1, {"TaskName": "\\Evil"})
    ]


@pytest.mark.parametrize(
    ("chunks", "next_record", "readable"),
    [
        pytest.param(1, 11_000_000, False, id="one_chunk_far_into_the_numbering"),
        pytest.param(0, 10_001, False, id="no_chunk_past_the_bound"),
        pytest.param(1, 10_000, True, id="one_chunk_at_the_bound"),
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
    expected = [EventRecord(_RECORD_TIME, 4698, 1, {"TaskName": "\\Evil"})]

    assert index.channel_available("Security", (4698,)) is readable
    assert index.matches("Security", (4698,), "TaskName", "\\Evil") == (
        expected if readable else []
    )


def test_absent_log_is_unavailable_and_opens_nothing(
    image_root: Path, event_logs: EventLogs, caplog: pytest.LogCaptureFixture
) -> None:
    """An absent log is unavailable, opens no file and is named in a debug line."""
    event_logs.directory.mkdir(parents=True)
    index = EvtxIndex(WindowsImage(image_root))

    with caplog.at_level(logging.DEBUG, logger=evtx_module.__name__):
        matched = index.matches("System", (7045,), "ServiceName", "EvilSvc")

    assert matched == []
    assert index.channel_available("System", (7045,)) is False
    assert event_logs.opened == []
    assert caplog.record_tuples == [
        (evtx_module.__name__, logging.DEBUG, "Event log absent: System")
    ]


def test_damaged_log_is_unavailable(
    image_root: Path, event_logs: EventLogs, caplog: pytest.LogCaptureFixture
) -> None:
    """A damaged log costs its own channel, named in a warning, and raises nothing."""
    event_logs.write("System.evtx", b"damaged")
    index = EvtxIndex(WindowsImage(image_root))

    with caplog.at_level(logging.DEBUG, logger=evtx_module.__name__):
        matched = index.matches("System", (7045,), "ServiceName", "EvilSvc")

    assert matched == []
    assert index.channel_available("System", (7045,)) is False
    assert caplog.record_tuples == _LOGGED_READ_FAILURE


def test_log_whose_size_the_volume_denies_is_unavailable(
    image_root: Path,
    event_logs: EventLogs,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A log whose size the volume denies is unavailable and named in a warning."""
    event_logs.seed("System.evtx", _service(7045, "EvilSvc", 1))
    monkeypatch.setattr(evtx_module, "io_path", lambda path: _DeniedLogPath())
    index = EvtxIndex(WindowsImage(image_root))

    with caplog.at_level(logging.DEBUG, logger=evtx_module.__name__):
        available = index.channel_available("System", (7045,))

    assert available is False
    assert event_logs.opened == []
    assert caplog.record_tuples == _LOGGED_READ_FAILURE


def test_oversized_log_is_refused_unopened(
    image_root: Path, event_logs: EventLogs, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A log past the size bound is refused before the parser opens it."""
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
        _indexed_service(7045, "EvilSvc", 1)
    ]


def test_log_behind_a_link_out_of_the_image_is_refused(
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
    event_logs.seed(
        "System.evtx",
        FakeEventRecord(0, "", "", 1, xml="<Event"),
        FakeEventRecord(
            0, "", "", 2, xml=f'<Event xmlns="{_EVENT_NAMESPACE}"><System/></Event>'
        ),
        _service_with_event_id("x", 3),
        _service(7045, "EvilSvc", 4),
    )
    index = EvtxIndex(WindowsImage(image_root))

    assert index.channel_available("System", (7045,)) is True
    assert index.matches("System", (7045,), "ServiceName", "EvilSvc") == [
        _indexed_service(7045, "EvilSvc", 4)
    ]


@pytest.mark.parametrize(
    ("event_id_text", "event_id"),
    [
        pytest.param("²", 2, id="digit_that_int_refuses"),
        pytest.param("٧٠٤٥", 7045, id="arabic_indic_digits_of_7045"),
        pytest.param("704500", 704500, id="more_digits_than_an_event_id_holds"),
        pytest.param("0000013", 13, id="zero_padded_to_seven_digits"),
    ],
)
def test_event_id_outside_five_ascii_digits_costs_only_its_record(
    image_root: Path,
    event_logs: EventLogs,
    caplog: pytest.LogCaptureFixture,
    event_id_text: str,
    event_id: int,
) -> None:
    """An event id of other digits, or of too many, costs only its own record."""
    event_logs.seed(
        "System.evtx",
        _service_with_event_id(event_id_text, 1),
        _service(7045, "EvilSvc", 2),
    )
    index = EvtxIndex(WindowsImage(image_root))

    with caplog.at_level(logging.DEBUG, logger=evtx_module.__name__):
        matched = index.matches("System", (event_id, 7045), "ServiceName", "EvilSvc")

    assert matched == [_indexed_service(7045, "EvilSvc", 2)]
    assert index.channel_available("System", (event_id, 7045)) is True
    assert caplog.record_tuples == [
        (
            evtx_module.__name__,
            logging.WARNING,
            "Skipped 1 unreadable record(s) in System.evtx; timestamps drawn from "
            "this channel are incomplete",
        )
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
        _indexed_service(7040, "EvilSvc", 2)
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
