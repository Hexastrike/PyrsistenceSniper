"""Tests for posix/bodyfile.py: line dialects, recorded links, directory listings."""

from __future__ import annotations

import logging
from pathlib import Path

import pytest
from pyrsistencesniper.posix import bodyfile as bodyfile_module

from .conftest import body_line, make_bodyfile


def _passwd_line(size: str, modified: str) -> str:
    """Return a bodyfile line of /etc/passwd with the size and mtime fields given."""
    return f"0|/etc/passwd|7|-rw-r--r--|0|0|{size}|1|{modified}|1|1"


def test_uac_line_yields_size_times_and_type(tmp_path: Path) -> None:
    """A line as UAC writes it parses into every field the scanner reads."""
    bodyfile = make_bodyfile(
        tmp_path,
        [
            "0|/usr/bin/bash|438|-rwxr-xr-x|0|0|1265648|"
            "1794771726|1778185982|1794458495|1794458495"
        ],
    )

    entry = bodyfile.lookup("/usr/bin/bash")

    assert entry is not None
    assert entry.is_regular_file
    assert entry.size == 1265648
    assert (entry.modified, entry.changed, entry.born) == (
        1778185982,
        1794458495,
        1794458495,
    )


def test_symlink_line_separates_name_from_target(tmp_path: Path) -> None:
    """The arrow form of a link is split into the link's name and where it points."""
    bodyfile = make_bodyfile(
        tmp_path, [body_line("/bin", "lrwxrwxrwx", target="usr/bin")]
    )

    entry = bodyfile.lookup("/bin")

    assert entry is not None
    assert entry.is_symlink
    assert entry.link_target == "usr/bin"
    assert bodyfile.lookup("/bin -> usr/bin") is None


def test_fls_typed_link_and_directory_keep_their_types(tmp_path: Path) -> None:
    """A link and a folder fls types twice, as in l/lrwxrwxrwx, keep their type."""
    bodyfile = make_bodyfile(
        tmp_path,
        [
            body_line("/etc/mtab", "l/lrwxrwxrwx", target="../proc/self/mounts"),
            body_line("/home", "d/drwxr-xr-x"),
        ],
    )

    link = bodyfile.lookup("/etc/mtab")

    assert link is not None
    assert link.is_symlink
    assert bodyfile.lists_directory("/home")


def test_fls_regular_file_typed_r_is_a_regular_file(tmp_path: Path) -> None:
    """fls types a regular file r, as in r/rrw-r--r--, where find writes a dash."""
    bodyfile = make_bodyfile(tmp_path, [body_line("/etc/passwd", "r/rrw-r--r--")])

    entry = bodyfile.lookup("/etc/passwd")

    assert entry is not None
    assert entry.is_regular_file
    assert not bodyfile.lists_directory("/etc/passwd")


@pytest.mark.parametrize(
    "line",
    [
        body_line("/srv/gone (deleted)", "r/rrw-r--r--"),
        body_line("/srv/gone (deleted-realloc)", "r/rrw-r--r--"),
        body_line("/srv/gone", "l/lrwxrwxrwx", target="/srv/old (deleted)"),
    ],
    ids=["deleted", "deleted_realloc", "deleted_link"],
)
def test_entries_fls_marks_deleted_are_left_out(tmp_path: Path, line: str) -> None:
    """An entry fls found in an unallocated directory slot is left out of the index."""
    bodyfile = make_bodyfile(tmp_path, [line])

    assert len(bodyfile) == 0


def test_name_find_wrote_ending_in_deleted_is_a_live_file(tmp_path: Path) -> None:
    """Deletion markers are fls's alone, so find's name with that ending is kept."""
    bodyfile = make_bodyfile(tmp_path, [body_line("/etc/cron.d/job (deleted)")])

    assert bodyfile.children("/etc/cron.d") == ["job (deleted)"]


def test_a_name_holding_the_separator_keeps_its_fields(tmp_path: Path) -> None:
    """A file name holding a pipe keeps the fixed fields that follow it in place."""
    bodyfile = make_bodyfile(tmp_path, [body_line("/srv/a|b", modified=1_700_000_000)])

    entry = bodyfile.lookup("/srv/a|b")

    assert entry is not None
    assert (entry.size, entry.modified) == (10, 1_700_000_000)


def test_malformed_lines_are_skipped(tmp_path: Path) -> None:
    """A header, a truncated line or one without a digest or name costs that line."""
    bodyfile = make_bodyfile(
        tmp_path,
        [
            "# comment",
            "0|/short|1|-rw",
            "nodigest|7|-rw-r--r--|0|0|10|1|1|1|1",
            "0||7|-rw-r--r--|0|0|10|1|1|1|1",
            body_line("/etc/passwd"),
        ],
    )

    assert len(bodyfile) == 1


@pytest.mark.parametrize(
    ("field", "seconds"),
    [
        ("1700000000", 1_700_000_000),
        ("1700000000.9999999990", 1_700_000_000),
        ("-86400.5000000000", -86_400),
    ],
    ids=["whole_seconds", "fraction_near_the_next_second", "before_1970"],
)
def test_time_field_counts_its_whole_seconds(
    tmp_path: Path, field: str, seconds: int
) -> None:
    """A time with a fraction, as find writes it for %T@, counts its whole seconds."""
    bodyfile = make_bodyfile(tmp_path, [_passwd_line("10", field)])

    entry = bodyfile.lookup("/etc/passwd")

    assert entry is not None
    assert entry.modified == seconds


@pytest.mark.parametrize(
    "field",
    ["inf", "1e999", "9" * 21, "١٢٣", "1_000", "12.3x", ""],
    ids=[
        "infinity",
        "exponent",
        "past_twenty_digits",
        "arabic_indic_digits",
        "underscores",
        "malformed_fraction",
        "empty",
    ],
)
def test_number_field_other_than_an_ascii_decimal_counts_as_zero(
    tmp_path: Path, field: str
) -> None:
    """A size or time other than a bounded ASCII decimal is 0, the line kept."""
    bodyfile = make_bodyfile(tmp_path, [_passwd_line(field, field)])

    entry = bodyfile.lookup("/etc/passwd")

    assert entry is not None
    assert (entry.size, entry.modified) == (0, 0)


def test_dot_entries_fls_writes_are_left_out(tmp_path: Path) -> None:
    """fls -a writes . and .. inside each directory, and both are left out."""
    bodyfile = make_bodyfile(
        tmp_path,
        [
            body_line("/home", "d/drwxr-xr-x"),
            body_line("/home/.", "d/drwxr-xr-x"),
            body_line("/home/..", "d/drwxr-xr-x"),
            body_line("/home/alice", "d/drwxr-xr-x"),
        ],
    )

    assert (bodyfile.children("/"), bodyfile.children("/home")) == (["home"], ["alice"])
    assert len(bodyfile) == 2


def test_root_line_find_writes_first_is_listed_in_no_directory(tmp_path: Path) -> None:
    """The / line find writes first records a directory and appears in no listing."""
    bodyfile = make_bodyfile(
        tmp_path, [body_line("/", "drwxr-xr-x"), body_line("/etc", "drwxr-xr-x")]
    )

    assert bodyfile.lists_directory("/")
    assert bodyfile.children("/") == ["etc"]


def test_first_entry_recorded_for_a_path_is_kept(tmp_path: Path) -> None:
    """A path a bodyfile lists twice keeps the entry of its first line."""
    bodyfile = make_bodyfile(
        tmp_path,
        [
            body_line("/etc/passwd", modified=1_700_000_000),
            body_line("/etc/passwd", modified=1_800_000_000),
        ],
    )

    entry = bodyfile.lookup("/etc/passwd")

    assert entry is not None
    assert entry.modified == 1_700_000_000


@pytest.mark.parametrize(
    ("paths", "warnings"),
    [(["/a", "/b", "/a"], 0), (["/a", "/b", "/a", "/c"], 1)],
    ids=["at_the_limit", "past_the_limit"],
)
def test_entry_limit_warns_only_for_a_path_past_it(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    paths: list[str],
    warnings: int,
) -> None:
    """Paths load up to the limit, and the first path past it warns and is dropped."""
    monkeypatch.setattr(bodyfile_module, "_MAX_BODYFILE_ENTRIES", 2)

    with caplog.at_level(logging.WARNING, logger=bodyfile_module.__name__):
        bodyfile = make_bodyfile(tmp_path, [body_line(path) for path in paths])

    assert bodyfile.children("/") == ["a", "b"]
    assert len(caplog.records) == warnings


@pytest.mark.parametrize("spelling", ["/lib", "/lib/", "//lib", "lib"])
def test_link_target_takes_every_spelling_lookup_takes(
    tmp_path: Path, spelling: str
) -> None:
    """link_target finds a link under each spelling of its path that lookup accepts."""
    bodyfile = make_bodyfile(
        tmp_path, [body_line("/lib", "lrwxrwxrwx", target="usr/lib")]
    )

    assert bodyfile.lookup(spelling) is not None
    assert bodyfile.link_target(spelling) == "usr/lib"


def test_resolve_follows_recorded_links_through_every_component(tmp_path: Path) -> None:
    """A path that crossed a recorded link resolves to where the file is listed."""
    bodyfile = make_bodyfile(
        tmp_path,
        [
            body_line("/lib", "lrwxrwxrwx", target="usr/lib"),
            body_line("/usr/bin/sh", "lrwxrwxrwx", target="dash"),
            body_line("/etc/alternatives/editor", "lrwxrwxrwx", target="/usr/bin/nano"),
        ],
    )

    assert bodyfile.resolve("/lib/systemd/systemd") == "/usr/lib/systemd/systemd"
    assert bodyfile.resolve("/usr/bin/sh") == "/usr/bin/dash"
    assert bodyfile.resolve("/etc/alternatives/editor") == "/usr/bin/nano"


def test_resolve_survives_a_link_loop(tmp_path: Path) -> None:
    """Two links pointing at each other end the walk at one of them, the rest kept."""
    bodyfile = make_bodyfile(
        tmp_path,
        [
            body_line("/a", "lrwxrwxrwx", target="/b"),
            body_line("/b", "lrwxrwxrwx", target="/a"),
        ],
    )

    assert bodyfile.resolve("/a/x") in {"/a/x", "/b/x"}


@pytest.mark.parametrize(
    ("mode", "expected"),
    [
        ("-rwxr-xr-x", True),
        ("r/rrw-r--r-x", True),
        ("-rw-r--r--", False),
        ("-rwSr-Sr-T", False),
        ("lrwxrwxrwx", False),
        ("d/drwxr-xr-x", False),
        ("", True),
    ],
)
def test_may_be_executable_file_follows_type_and_execute_bits(
    mode: str, expected: bool
) -> None:
    """A regular file with an x bit or an unread mode passes; S or no x fails."""
    assert bodyfile_module.BodyEntry(mode=mode).may_be_executable_file is expected
