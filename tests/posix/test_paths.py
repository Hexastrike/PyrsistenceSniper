"""Tests for posix/paths.py: path components and links followed on the path text."""

from __future__ import annotations

from collections.abc import Callable

import pytest
from pyrsistencesniper.posix.paths import (
    MAX_SYMLINKS,
    PATH_MAX,
    byte_length,
    follow_links,
    join_path,
    raw_bytes,
    split_path,
)

_LONGEST_TARGET = "/" + "a" * (PATH_MAX - 2)


def _links(targets: dict[str, str], asked: list[str]) -> Callable[[str], str]:
    """Return a lookup answering from a link table that records each path asked."""

    def link_target(path: str) -> str:
        """Return the target of the link at a path, or empty for any other path."""
        asked.append(path)
        return targets.get(path, "")

    return link_target


def test_split_drops_empty_and_current_directory_components() -> None:
    """Doubled slashes, a trailing slash and . add no component."""
    assert split_path("//etc/./ssh//sshd_config/") == ["etc", "ssh", "sshd_config"]
    assert split_path("/") == []


def test_join_makes_an_absolute_path() -> None:
    """Components are joined below the image root."""
    assert join_path(["etc", "ssh"]) == "/etc/ssh"
    assert join_path([]) == "/"


@pytest.mark.parametrize(
    ("targets", "image_path", "real"),
    [
        pytest.param({"/bin": "usr/bin"}, "/bin/sh", "/usr/bin/sh", id="relative"),
        pytest.param(
            {"/etc/alternatives/editor": "/usr/bin/nano"},
            "/etc/alternatives/editor",
            "/usr/bin/nano",
            id="absolute",
        ),
        pytest.param(
            {"/opt/x": "../../../etc"}, "/opt/x/passwd", "/etc/passwd", id="up"
        ),
        pytest.param({}, "/../../etc/hostname", "/etc/hostname", id="above_the_root"),
        pytest.param({"/usr/lib/x": "."}, "/usr/lib/x/y", "/usr/lib/y", id="dot"),
    ],
)
def test_links_are_followed_inside_the_image(
    targets: dict[str, str], image_path: str, real: str
) -> None:
    """A relative target starts at the link's folder, an absolute one at the root."""
    assert follow_links(image_path, _links(targets, [])) == real


def test_link_loop_stops_after_forty_links() -> None:
    """Past forty links the next one is kept as the name it is."""
    asked: list[str] = []

    real = follow_links("/a/x", _links({"/a": "a"}, asked))

    assert real == "/a/x"
    assert len(asked) == MAX_SYMLINKS


def test_target_below_path_max_bytes_is_followed() -> None:
    """A link target shorter than PATH_MAX bytes is followed."""
    assert follow_links("/x", _links({"/x": _LONGEST_TARGET}, [])) == _LONGEST_TARGET


@pytest.mark.parametrize(
    "target",
    [
        pytest.param(_LONGEST_TARGET + "a", id="ascii"),
        pytest.param("/" + "\u00e9" * (PATH_MAX // 2), id="two_byte_letters"),
    ],
)
def test_target_of_path_max_bytes_or_more_is_left_unfollowed(target: str) -> None:
    """The kernel stores no link target of PATH_MAX bytes or more."""
    assert follow_links("/x", _links({"/x": target}, [])) == "/x"


@pytest.mark.parametrize(
    "image_path",
    [
        pytest.param("/a//" + "b" * (PATH_MAX - 4), id="ascii"),
        pytest.param("/" + "\u00e9" * (PATH_MAX // 2), id="two_byte_letters"),
        pytest.param("/" + "\ud800" * (PATH_MAX // 3), id="lone_surrogates"),
    ],
)
def test_path_of_path_max_bytes_or_more_is_returned_as_given(image_path: str) -> None:
    """A path of PATH_MAX bytes or more is returned as given, with no lookup."""
    asked: list[str] = []

    assert follow_links(image_path, _links({}, asked)) == image_path
    assert asked == []


@pytest.mark.parametrize(
    "image_path",
    [
        pytest.param("/a//" + "b" * (PATH_MAX - 5), id="ascii"),
        pytest.param("/" + "\udcff" * (PATH_MAX - 2), id="raw_bytes"),
    ],
)
def test_path_below_path_max_bytes_is_looked_up(image_path: str) -> None:
    """A path shorter than PATH_MAX bytes, a raw byte counted once, is looked up."""
    asked: list[str] = []

    follow_links(image_path, _links({}, asked))

    assert asked


def test_link_in_a_folder_whose_path_passes_path_max_is_followed() -> None:
    """Linux follows a link in a folder whose path is longer than PATH_MAX bytes."""
    half = "/".join(["d" * 200] * 12)
    links = {"/x": half, f"/{half}/y": half, f"/{half}/{half}/final": "/etc/hostname"}

    assert follow_links("/x/y/final", _links(links, [])) == "/etc/hostname"


@pytest.mark.parametrize(
    ("text", "stored", "length"),
    [
        pytest.param("/opt/a", b"/opt/a", 6, id="ascii"),
        pytest.param("/opt/é", b"/opt/\xc3\xa9", 7, id="letter_of_two_bytes"),
        pytest.param("/opt/\udcff", b"/opt/\xff", 6, id="raw_byte"),
        pytest.param("/opt/\ud800", b"/opt/\xed\xa0\x80", 8, id="lone_surrogate"),
    ],
)
def test_path_counts_the_bytes_its_host_stores(
    text: str, stored: bytes, length: int
) -> None:
    """A raw byte is one byte of a path, and a lone surrogate is three."""
    assert raw_bytes(text) == stored
    assert byte_length(text) == length
