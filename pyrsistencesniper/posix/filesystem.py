"""Reads a collected POSIX filesystem tree by the paths the image itself uses."""

from __future__ import annotations

import functools
import logging
import os
import stat
from pathlib import Path
from urllib.parse import quote, unquote

from pyrsistencesniper.core.filesystem import (
    io_path,
    is_link,
    on_windows,
    read_bounded,
    safe_iterdir,
    sha256_of,
)
from pyrsistencesniper.posix.bodyfile import BodyEntry, Bodyfile
from pyrsistencesniper.posix.paths import follow_links, join_path, split_path

logger = logging.getLogger(__name__)

# Every Linux and macOS system has a shell here. A tree without one holds no
# programs, so a program missing from it was left out by the collector.
_SHELL = "/bin/sh"

# Characters a collector that writes its tree into a zip escapes as %XX, because
# no Windows volume could store them in a name.
_ESCAPED = frozenset('?"*:|<>%/\\')
_EDGE = (".", " ")

# No POSIX system accepts a longer path, so a longer one names nothing.
_MAX_PATH_CHARS = 4096

_Stored = tuple[Path, os.stat_result]


def _escape(character: str) -> str:
    """Return the %XX form of one character."""
    return quote(character, safe="").upper() if character != "." else "%2E"


def encode_component(name: str) -> str:
    """Return the name a zip-safe collector stores one path component under."""
    encoded = "".join(
        _escape(character) if character in _ESCAPED else character for character in name
    )
    if encoded.startswith(_EDGE):
        encoded = _escape(encoded[0]) + encoded[1:]
    if encoded.endswith(_EDGE):
        encoded = encoded[:-1] + _escape(encoded[-1])
    return encoded


def decode_component(name: str) -> str:
    """Return the real name of a stored component, undoing zip-safe escaping."""
    # Only a name that is exactly what the escaping would have produced is
    # decoded, so a genuine file called "50%25off" on a native tree keeps its name.
    if "%" not in name:
        return name
    decoded = unquote(name, errors="surrogateescape")
    return decoded if encode_component(decoded) == name else name


def _reads_as_written(name: str) -> bool:
    """Report whether this host takes a name for the one component it spells."""
    # Windows reads a backslash, a slash or a colon inside a name as a path of
    # its own, and drops a trailing dot or space. Trying such a name raw would
    # let a name chosen by the image reach files outside the image, so on a
    # Windows host it is only ever looked for under its escaped spelling.
    if not on_windows():
        return True
    return _ESCAPED.isdisjoint(name) and not name.endswith(_EDGE)


def _child(directory: Path, name: str) -> _Stored | None:
    """Return the host entry holding one component and its status, or None."""
    encoded = encode_component(name)
    candidates = (name, encoded) if _reads_as_written(name) else (encoded,)
    for candidate in dict.fromkeys(candidates):
        entry = directory / candidate
        try:
            return entry, io_path(entry).lstat()
        except (OSError, ValueError):
            continue
    return None


class PosixImage:
    """Follows image paths through a collected tree without leaving it."""

    def __init__(self, root: Path, bodyfile: Bodyfile | None = None) -> None:
        self.image_root = root
        self.bodyfile = bodyfile
        self._entries: dict[str, _Stored | None] = {}
        self._resolved: dict[str, str] = {}

    @functools.cached_property
    def holds_programs(self) -> bool:
        """Report whether the tree holds the system's programs."""
        # Decided from the tree alone: a bodyfile lists the shell of every host,
        # whether or not a single program was collected.
        return self._regular_file(_SHELL) is not None

    @functools.cached_property
    def _root_entry(self) -> _Stored | None:
        """Return the image root as a host entry, or None when it is not there."""
        try:
            return self.image_root, io_path(self.image_root).stat()
        except (OSError, ValueError):
            return None

    # The host is never asked to look below a link. A link is followed on the
    # path text by resolve(), so every component reached here is a real
    # directory of the tree and nothing a link points at on the host is read.
    def _entry(self, real_path: str) -> _Stored | None:
        """Return the host entry of an image path that crosses no link, or None."""
        if real_path in self._entries:
            return self._entries[real_path]
        located = self._root_entry
        prefix = ""
        for part in split_path(real_path):
            prefix = f"{prefix}/{part}"
            if prefix not in self._entries:
                is_directory = (
                    located is not None
                    and stat.S_ISDIR(located[1].st_mode)
                    and not is_link(located[1])
                )
                self._entries[prefix] = (
                    _child(located[0], part) if located and is_directory else None
                )
            located = self._entries[prefix]
        self._entries[real_path] = located
        return located

    def _link_at(self, real_path: str) -> str:
        """Return where a symbolic link points, or empty when it is not one."""
        # What the tree holds wins over what the bodyfile recorded. A collector may
        # store /lib/systemd as a real directory although /lib was a link on the
        # host, and following the recorded link would walk past the files it kept.
        located = self._entry(real_path)
        if located is None:
            return self.bodyfile.link_target(real_path) if self.bodyfile else ""
        if not is_link(located[1]):
            return ""
        try:
            target = str(io_path(located[0]).readlink())
        except (OSError, ValueError):
            return ""
        # A link recreated on Windows spells its target the Windows way.
        return target.replace("\\", "/") if on_windows() else target

    def resolve(self, image_path: str) -> str:
        """Return the path an image path really names, with links followed."""
        if len(image_path) > _MAX_PATH_CHARS:
            return image_path
        if image_path not in self._resolved:
            self._resolved[image_path] = follow_links(image_path, self._link_at)
        return self._resolved[image_path]

    def _located(self, image_path: str) -> _Stored | None:
        """Return the host entry a path leads to once its links are followed."""
        if len(image_path) > _MAX_PATH_CHARS:
            return None
        return self._entry(self.resolve(image_path))

    def real_path(self, image_path: str) -> str:
        """Return the one path a file has on its host, whichever way it was reached."""
        real = self.resolve(image_path)
        return self.bodyfile.resolve(real) if self.bodyfile is not None else real

    def link_target(self, image_path: str) -> str:
        """Return the target of a path that is itself a link, or empty."""
        parts = split_path(image_path)
        if not parts:
            return ""
        parent = self.resolve(join_path(parts[:-1]))
        return self._link_at(f"{parent.rstrip('/')}/{parts[-1]}")

    def metadata(self, image_path: str) -> BodyEntry | None:
        """Return what the bodyfile recorded about a path, links followed."""
        if self.bodyfile is None:
            return None
        return self.bodyfile.lookup(self.real_path(image_path))

    def _type(self, image_path: str) -> str | None:
        """Return a path's type letter as ls prints it, empty when it is absent."""
        # None says the path is unknown. A triage collection leaves most of the
        # filesystem behind, so a path it lacks is only evidence of absence
        # where something listed the directory it would sit in, or where the
        # tree is the whole filesystem.
        located = self._located(image_path)
        if located is not None:
            return stat.filemode(located[1].st_mode)[0]
        recorded = self.metadata(image_path)
        if recorded is not None:
            return recorded.permissions[:1]
        if self.bodyfile is not None:
            parent = self.real_path(image_path).rpartition("/")[0] or "/"
            if self.bodyfile.lists_directory(parent):
                return ""
        return "" if self.holds_programs else None

    def is_file(self, image_path: str) -> bool | None:
        """Report whether a path is a regular file, None when that is unknown."""
        kind = self._type(image_path)
        return None if kind is None else kind == "-"

    def is_dir(self, image_path: str) -> bool | None:
        """Report whether a path is a directory, None when that is unknown."""
        kind = self._type(image_path)
        return None if kind is None else kind == "d"

    def _regular_file(self, image_path: str) -> Path | None:
        """Return the host entry of a path only when it is a regular file."""
        # An image can hold a FIFO or a device node under any name. Opening one
        # would block forever or read the analyst's own device, so nothing but
        # a regular file is ever opened.
        located = self._located(image_path)
        if located is None or not stat.S_ISREG(located[1].st_mode):
            return None
        return located[0]

    def size(self, image_path: str) -> int | None:
        """Return the size of a regular file in the tree, or None without one."""
        located = self._located(image_path)
        if located is None or not stat.S_ISREG(located[1].st_mode):
            return None
        return located[1].st_size

    def list_names(self, image_path: str) -> list[str]:
        """Return the names in a directory, sorted, from the tree and the bodyfile."""
        # A tree that lost its links, or never held a directory, still has its
        # entries named in the bodyfile; a check must see them to say that a
        # unit is masked or that a script exists though it was not collected.
        located = self._located(image_path)
        names: set[str] = set()
        if located is not None and stat.S_ISDIR(located[1].st_mode):
            names.update(
                decode_component(child.name) for child in safe_iterdir(located[0])
            )
        if self.bodyfile is not None:
            names.update(self.bodyfile.children(self.real_path(image_path)))
        return sorted(names)

    # None means only that the tree holds no such file. A file that is there
    # and cannot be read whole raises, so its content is never taken for empty.
    def read_bytes(self, image_path: str, limit: int) -> bytes | None:
        """Read a file of the tree, raising OSError or ValueError when it cannot be."""
        entry = self._regular_file(image_path)
        return None if entry is None else read_bounded(entry, limit)

    def read_text(self, image_path: str, limit: int) -> str | None:
        """Read a text file of the tree, undecodable bytes kept as escapes."""
        data = self.read_bytes(image_path, limit)
        if data is None:
            return None
        return data.decode("utf-8", errors="backslashreplace")

    def sha256(self, image_path: str) -> str:
        """Return the hex SHA-256 of a file in the tree, or empty when unreadable."""
        entry = self._regular_file(image_path)
        if entry is None:
            return ""
        try:
            return sha256_of(entry)
        except (OSError, ValueError):
            logger.debug("SHA-256 failed for %s", image_path, exc_info=True)
            return ""
