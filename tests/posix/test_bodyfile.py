"""Tests for posix/bodyfile.py: line dialects, recorded links, directory listings."""

from __future__ import annotations

from pathlib import Path

from .conftest import body_line, make_bodyfile


def test_uac_line_yields_size_times_and_type(tmp_path: Path) -> None:
    """A line as UAC writes it parses into every field the scanner reads."""
    bodyfile = make_bodyfile(
        tmp_path,
        [
            "0|/usr/bin/bash|438|-rwxr-xr-x|0|0|1265648|1794771726|1778185982|1794458495|1794458495"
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


def test_fls_mode_prefix_is_understood(tmp_path: Path) -> None:
    """fls writes the type twice, as in l/lrwxrwxrwx, and still means a link."""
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


def test_deleted_fls_entries_are_not_part_of_the_filesystem(tmp_path: Path) -> None:
    """An entry recovered from unallocated space is left out of the bodyfile index."""
    bodyfile = make_bodyfile(tmp_path, [body_line("/srv/gone (deleted)")])

    assert bodyfile.lookup("/srv/gone") is None
    assert len(bodyfile) == 0


def test_a_name_holding_the_separator_keeps_its_fields(tmp_path: Path) -> None:
    """A file name holding a pipe keeps the fixed fields that follow it in place."""
    bodyfile = make_bodyfile(tmp_path, [body_line("/srv/a|b", modified=1_700_000_000)])

    entry = bodyfile.lookup("/srv/a|b")

    assert entry is not None
    assert (entry.size, entry.modified) == (10, 1_700_000_000)


def test_malformed_lines_are_skipped(tmp_path: Path) -> None:
    """A header or a truncated line costs only that line."""
    bodyfile = make_bodyfile(
        tmp_path, ["# comment", "0|/short|1|-rw", body_line("/etc/passwd")]
    )

    assert len(bodyfile) == 1


def test_resolve_follows_recorded_links_through_every_component(tmp_path: Path) -> None:
    """A path that crossed a link on the host resolves to where the file is listed."""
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
    """Two links pointing at each other end the walk."""
    bodyfile = make_bodyfile(
        tmp_path,
        [
            body_line("/a", "lrwxrwxrwx", target="/b"),
            body_line("/b", "lrwxrwxrwx", target="/a"),
        ],
    )

    assert bodyfile.resolve("/a/x").endswith("/x")
