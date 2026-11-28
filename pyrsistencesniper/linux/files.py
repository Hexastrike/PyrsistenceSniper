"""Paths of a Linux image: kernel walks and glob patterns."""

from __future__ import annotations

import enum
import fnmatch
import functools
import re
from collections.abc import Callable
from typing import NamedTuple

from pyrsistencesniper.posix.filesystem import PosixImage
from pyrsistencesniper.posix.paths import (
    MAX_SYMLINKS,
    NAME_MAX,
    PATH_MAX,
    byte_length,
    join_path,
    raw_bytes,
    split_path,
)

_SAME_FOLDER_NAMES = frozenset({"", "."})
MAX_LOOKUP_PARTS = 32
_SQUARED_NAMES_PER_LOOK = 32
_COMPARED_BYTES_PER_LOOK = 128

# An escaped slash still ends the part.
_GLOB_PART = re.compile(r"(?:\\[^/]|[^/\\]|\\\Z)+")
_PATTERN_BYTE = re.compile(rb"\\?(?s:.)")
_BACKSLASH_ESCAPE = re.compile(r"\\(?s:(.))")
C_LOCALE_CLASSES: dict[bytes, bytes] = {
    b"alnum": rb"0-9A-Za-z",
    b"alpha": rb"A-Za-z",
    b"blank": rb" \t",
    b"cntrl": rb"\x00-\x1f\x7f",
    b"digit": rb"0-9",
    b"graph": rb"!-~",
    b"lower": rb"a-z",
    b"print": rb" -~",
    b"punct": rb"!-/:-@\[-`{-~",
    b"space": rb"\t-\r ",
    b"upper": rb"A-Z",
    b"xdigit": rb"0-9A-Fa-f",
}
_ANY_BYTE = b"."
_NO_MATCH = rb"(?!)"


class Place(NamedTuple):
    """Where a path of the image leads, and how many links the way there crossed."""

    # The path in the tree with its links followed, the one to read
    resolved: str
    # The path of the file on its host, the same whichever way reached it
    real: str
    links: int = 0


_ROOT = Place("/", "/")


class _Wildcard(NamedTuple):
    """A wildcard part of a pattern: its test of a name, and what a test compares."""

    matches: Callable[[str], bool]
    compares_per_name_byte: int = 0
    starts_with_period: bool = False


class _Step(NamedTuple):
    """A name of a folder: a link with its target, or an entry with its host path."""

    link_target: str
    host_path: str


class Listings:
    """What walks of one image learned about its folders, and the looks left to them."""

    def __init__(self, looks: int | None = None) -> None:
        self._names_by_folder: dict[str, dict[str, None]] = {}
        self._held_as_directory: dict[str, bool] = {}
        self._steps: dict[str, _Step] = {}
        self._parsed_parts: dict[tuple[bool, str], str | _Wildcard] = {}
        self._asked_paths: set[str] = set()
        self._looks_left = looks

    @property
    def spent(self) -> bool:
        """Report whether the walks took more looks than they were given."""
        return self._looks_left is not None and self._looks_left < 0

    def look(self, count: int) -> bool:
        """Spend looks, each about the work of testing a name, and report if allowed."""
        if self._looks_left is not None:
            self._looks_left -= count
        return not self.spent

    def ask(self, path: str) -> bool:
        """Charge the first question about a path and report if the looks allow it."""
        if path in self._asked_paths:
            return True
        depth = path.count("/")
        if not self.look(depth * depth // _SQUARED_NAMES_PER_LOOK):
            return False
        self._asked_paths.add(path)
        return True

    def names(self, filesystem: PosixImage, folder: str) -> dict[str, None]:
        """Return the names in a resolved folder, listed once, none past the looks."""
        names = self._names_by_folder.get(folder)
        if names is not None:
            return names
        if not self.ask(folder):
            return {}
        names = dict.fromkeys(filesystem.list_names(folder))
        self._names_by_folder[folder] = names
        return names

    def lists_without(self, folder: str, name: str) -> bool:
        """Report whether a folder listed so far lacks a name."""
        names = self._names_by_folder.get(folder)
        return names is not None and name not in names

    def is_directory(self, filesystem: PosixImage, path: str) -> bool:
        """Report whether a path is a directory of the tree, False past the looks."""
        held = self._held_as_directory.get(path)
        if held is not None:
            return held
        if not self.ask(path):
            return False
        held = filesystem.is_dir(path) is True
        self._held_as_directory[path] = held
        return held

    def step(
        self, filesystem: PosixImage, folder: str, real: str, name: str
    ) -> _Step | None:
        """Return what a name of a folder is, or None once the looks run out."""
        path = _child_path(folder, name)
        known = self._steps.get(path)
        if known is not None:
            return known
        target = filesystem.link_target(path)
        host = "" if target else _child_path(real, name)
        if host and _host_had_link(filesystem, host):
            if not self.ask(path):
                return None
            host = filesystem.real_path(path)
        known = _Step(target, host)
        self._steps[path] = known
        return known

    def part(self, text: str, *, glob: bool) -> str | _Wildcard:
        """Return a pattern part as the name it spells or its test, parsed once."""
        key = (glob, text)
        parsed = self._parsed_parts.get(key)
        if parsed is not None:
            return parsed
        parsed = _glob_part(text) if glob else _plain_part(text)
        self._parsed_parts[key] = parsed
        return parsed


def _child_path(folder: str, name: str) -> str:
    """Return the path of a name in a folder, the root folder included."""
    return f"{folder.rstrip('/')}/{name}"


def _host_had_link(filesystem: PosixImage, host_path: str) -> bool:
    """Report whether the bodyfile records a link at a path of the host."""
    bodyfile = filesystem.bodyfile
    return bodyfile is not None and bool(bodyfile.link_target(host_path))


def _spelled_and_marks(part: str) -> tuple[bytes, bytes]:
    """Return the bytes a part spells, and its marks with every escaped byte zeroed."""
    pieces = _PATTERN_BYTE.findall(raw_bytes(part))
    spelled = bytes(piece[-1] for piece in pieces)
    marks = bytes(piece[0] if len(piece) == 1 else 0 for piece in pieces)
    return spelled, marks


def _class_at(marks: bytes, index: int) -> tuple[bytes, int] | None:
    """Return the name and end of a class such as [:digit:] opening at an index."""
    if not marks.startswith(b"[:", index):
        return None
    start = end = index + len(b"[:")
    while not marks.startswith(b":]", end):
        # glibc fnmatch reads a name holding a byte outside a..y as plain set members.
        if not b"a" <= marks[end : end + 1] < b"z":
            return None
        end += 1
    return marks[start:end], end + len(b":]")


def _set_member(spelled: bytes, marks: bytes, index: int) -> tuple[bytes, int]:
    """Return the expression of a set's byte or range at an index, and where it ends."""
    low = high = spelled[index : index + 1]
    index += 1
    after_hyphen = marks[index + 1 : index + 2]
    if marks.startswith(b"-", index) and after_hyphen not in (b"", b"]"):
        high = spelled[index + 1 : index + 2]
        index += 2
    if low > high:
        return b"", index
    return b"%s-%s" % (re.escape(low), re.escape(high)), index


def _glob_set(
    spelled: bytes, marks: bytes, start: int, last_close: int
) -> tuple[bytes, int] | None:
    """Return the expression and end of a set that opens before an index, or None."""
    negated = marks.startswith(b"!", start)
    index = start + negated
    if last_close <= index:
        return None
    members: list[bytes] = []
    while True:
        named = _class_at(marks, index)
        if named is None:
            member, index = _set_member(spelled, marks, index)
        else:
            name, index = named
            member = C_LOCALE_CLASSES.get(name, _NO_MATCH)
        if member:
            members.append(member)
        if index >= len(marks) or marks.startswith(b"]", index):
            break
    end = index + 1
    # A class of an unknown name makes glob() match nothing.
    if _NO_MATCH in members:
        return _NO_MATCH, end
    if not members:
        return (_ANY_BYTE if negated else _NO_MATCH), end
    return b"[%s%s]" % (b"^" * negated, b"".join(members)), end


def _star_runs(spelled: bytes, marks: bytes) -> list[list[bytes]] | None:
    """Split a part at its stars into one-byte expressions, None for a plain name."""
    runs: list[list[bytes]] = [[]]
    wild = False
    last_close = marks.rfind(b"]")
    index = 0
    while index < len(marks):
        mark = marks[index : index + 1]
        index += 1
        if mark == b"*":
            runs.append([])
            wild = True
            continue
        if mark == b"[" and (found := _glob_set(spelled, marks, index, last_close)):
            expression, index = found
        elif mark == b"?":
            expression = _ANY_BYTE
        else:
            runs[-1].append(re.escape(spelled[index - 1 : index]))
            continue
        runs[-1].append(expression)
        wild = True
    return runs if wild else None


def star_joined(runs: list[bytes]) -> bytes:
    """Join runs parted by stars, each star but the last taking its shortest run."""
    head, *later = runs
    if not later:
        return head
    *middle, tail = later
    shortest = b"".join(b"(?>.*?%s)" % run for run in middle if run)
    return head + shortest + b".*" + tail


def _glob_part(part: str) -> str | _Wildcard:
    """Return the name a glob(7) part spells, or the test of the names it matches."""
    spelled, marks = _spelled_and_marks(part)
    runs = _star_runs(spelled, marks)
    if runs is None:
        return _BACKSLASH_ESCAPE.sub(r"\1", part)
    fits = sum(map(len, runs)) <= NAME_MAX
    body = star_joined([b"".join(run) for run in runs]) if fits else _NO_MATCH
    expression = re.compile(rb"(?s:%s)\Z" % body)
    matches_hidden = spelled.startswith(b".")

    def matches(name: str) -> bool:
        """Report whether the part matches one name of a directory."""
        raw = raw_bytes(name)
        if raw.startswith(b".") and not matches_hidden:
            return False
        return expression.match(raw) is not None

    compared = sum(map(len, runs[1:])) if fits else 0
    return _Wildcard(matches, compared, matches_hidden)


def _plain_part(part: str) -> str | _Wildcard:
    """Return a part without * and ? as the name it is, or its fnmatch test of names."""
    if "*" not in part and "?" not in part:
        return part
    return _Wildcard(functools.partial(fnmatch.fnmatchcase, pat=part))


def _names_to_walk(path: str) -> list[str]:
    """Return the names of a path, an empty or . last name kept to ask for a folder."""
    names = split_path(path)
    ending = path.rpartition("/")[2]
    if ending in _SAME_FOLDER_NAMES:
        names.append(ending)
    return names


def _walked(
    filesystem: PosixImage,
    listings: Listings,
    place: Place,
    names: list[str],
    *,
    folder_listed: bool = False,
) -> Place | None:
    """Return where names lead from a place as the kernel walks them, or None."""
    pending = names[::-1]
    resolved, real, links = place
    known_directory = folder_listed
    while pending:
        name = pending.pop()
        if not known_directory and not listings.is_directory(filesystem, resolved):
            return None
        known_directory = False
        if name in _SAME_FOLDER_NAMES:
            continue
        if name == "..":
            above = resolved.rpartition("/")[0] or "/"
            real = above if real == resolved else filesystem.real_path(above)
            resolved = above
            continue
        if listings.lists_without(resolved, name):
            return None
        step = listings.step(filesystem, resolved, real, name)
        if step is None:
            return None
        if not step.link_target:
            resolved, real = _child_path(resolved, name), step.host_path
            continue
        links += 1
        if links > MAX_SYMLINKS:
            return None
        if step.link_target.startswith("/"):
            resolved = real = "/"
        pending.extend(_names_to_walk(step.link_target)[::-1])
    return Place(resolved, real, links)


def located(
    filesystem: PosixImage, path: str, *, listings: Listings | None = None
) -> Place | None:
    """Return where a path the tree holds leads, a folder alone if / or /. ends it."""
    if byte_length(path) >= PATH_MAX:
        return None
    known = Listings() if listings is None else listings
    place = _walked(filesystem, known, _ROOT, _names_to_walk(path))
    if place is None or not known.ask(place.resolved):
        return None
    held = known.is_directory(filesystem, place.resolved) or filesystem.is_file(
        place.resolved
    )
    return place if held else None


class Ending(enum.Enum):
    """How the lookup of a path ends."""

    REACHED = enum.auto()
    # A part to go on below is a file, another entry or absent.
    NO_FOLDER = enum.auto()
    # The tree leaves open what a part to go on below is.
    UNKNOWN = enum.auto()
    # More parts to walk than the lookup was given.
    CUT = enum.auto()


class Lookup(NamedTuple):
    """Where the lookup of a path ended, its links followed, and the parts it walked."""

    ending: Ending
    reached: list[str]
    walked: int


def look_up(filesystem: PosixImage, path: str, limit: int = MAX_LOOKUP_PARTS) -> Lookup:
    """Look an absolute path up part by part the way the kernel does, links followed."""
    pending = [iter(path.split("/"))]
    reached: list[str] = []
    walked = 0
    while pending:
        part = next(pending[-1], None)
        if part is None:
            pending.pop()
            continue
        if not part:
            continue
        if walked == limit:
            return Lookup(Ending.CUT, reached, walked)
        walked += 1
        if reached and (folder := filesystem.is_dir(join_path(reached))) is not True:
            ending = Ending.UNKNOWN if folder is None else Ending.NO_FOLDER
            return Lookup(ending, reached, walked)
        if part == "..":
            del reached[-1:]
        elif part != ".":
            target = filesystem.link_target(join_path([*reached, part]))
            if target:
                if target.startswith("/"):
                    reached = []
                pending.append(iter(target.split("/")))
            else:
                reached.append(part)
    return Lookup(Ending.REACHED, reached, walked)


def expand(
    filesystem: PosixImage,
    pattern: str,
    *,
    glob: bool = False,
    dot_entries: bool = False,
    listings: Listings | None = None,
) -> list[str]:
    """Return the paths a pattern names, . and .. among the names when asked for."""
    if byte_length(pattern) >= PATH_MAX:
        return []
    known = Listings() if listings is None else listings
    parts = _GLOB_PART.findall(pattern) if glob else split_path(pattern)
    reached = [("", _ROOT)]
    unwalked: list[str] = []
    wild = False
    for part in parts:
        parsed = known.part(part, glob=glob)
        if parsed == ".":
            continue
        if isinstance(parsed, str):
            unwalked.append(parsed)
            continue
        folders = _stepped(filesystem, reached, unwalked, known, look_per_step=wild)
        reached = _matched(filesystem, folders, parsed, known, dot_entries=dot_entries)
        unwalked, wild = [], True
        if not reached:
            return []
    if glob and wild:
        # glob() returns a path only where every folder on its way is a directory.
        reached = _stepped(filesystem, reached, unwalked, known, look_per_step=True)
        unwalked = []
    tail = "".join(f"/{name}" for name in unwalked)
    paths = [f"{path}{tail}" for path, _place in reached]
    # glob() returns its paths in the order of their bytes.
    return sorted(paths, key=raw_bytes) if glob else paths


def _stepped(
    filesystem: PosixImage,
    reached: list[tuple[str, Place]],
    names: list[str],
    listings: Listings,
    *,
    look_per_step: bool,
) -> list[tuple[str, Place]]:
    """Return where the paths reached lead through names, one path for each place."""
    for name in names:
        if look_per_step and not listings.look(len(reached)):
            return []
        stepped: dict[str, tuple[str, Place]] = {}
        for path, place in reached:
            spelled = f"{path}/{name}"
            if byte_length(spelled) >= PATH_MAX:
                continue
            child = _walked(filesystem, listings, place, [name])
            if child is not None:
                stepped.setdefault(child.real, (spelled, child))
        reached = list(stepped.values())
    return reached


def _matched(
    filesystem: PosixImage,
    folders: list[tuple[str, Place]],
    part: _Wildcard,
    listings: Listings,
    *,
    dot_entries: bool,
) -> list[tuple[str, Place]]:
    """Return the paths a wildcard part names in the folders, one for each place."""
    found: dict[str, tuple[str, Place]] = {}
    for folder, place in folders:
        names = listings.names(filesystem, place.resolved)
        if (
            dot_entries
            and part.starts_with_period
            and listings.is_directory(filesystem, place.resolved)
        ):
            names = dict.fromkeys((".", "..")) | names
        compared = part.compares_per_name_byte * sum(map(byte_length, names))
        if not listings.look(1 + len(names) + compared // _COMPARED_BYTES_PER_LOOK):
            return []
        for name in names:
            path = f"{folder}/{name}"
            if byte_length(path) >= PATH_MAX or not part.matches(name):
                continue
            child = _walked(filesystem, listings, place, [name], folder_listed=True)
            if child is not None:
                found.setdefault(child.real, (path, child))
    return list(found.values())
