"""Reads a collected POSIX filesystem tree by the paths the image itself uses."""

from __future__ import annotations

import functools
import logging
import os
import stat
from pathlib import Path
from typing import NamedTuple
from urllib.parse import unquote

from pyrsistencesniper.core.filesystem import (
    io_path,
    is_link,
    on_windows,
    read_bounded,
    safe_iterdir,
    sha256_of,
)
from pyrsistencesniper.posix.bodyfile import BodyEntry, Bodyfile
from pyrsistencesniper.posix.paths import (
    PATH_MAX,
    byte_length,
    follow_links,
    join_path,
    split_path,
)

logger = logging.getLogger(__name__)

_WINDOWS_RESERVED_CHARACTERS = frozenset('?"*:|<>/\\')
_ESCAPED_CHARACTERS = _WINDOWS_RESERVED_CHARACTERS | {"%"}
_ESCAPED_AT_ENDS = (".", " ")


class _HostEntry(NamedTuple):
    """An entry of the tree as the host stores it, with its status."""

    path: Path
    status: os.stat_result


def _escape(character: str) -> str:
    """Return the %XX form of one ASCII character."""
    return f"%{ord(character):02X}"


def encode_component(name: str) -> str:
    """Return the name a zip-safe collector stores one path component under."""
    encoded = "".join(
        _escape(character) if character in _ESCAPED_CHARACTERS else character
        for character in name
    )
    if encoded.startswith(_ESCAPED_AT_ENDS):
        encoded = _escape(encoded[0]) + encoded[1:]
    if encoded.endswith(_ESCAPED_AT_ENDS):
        encoded = encoded[:-1] + _escape(encoded[-1])
    return encoded


def _is_path_syntax(name: str) -> bool:
    """Report whether a name is path syntax: one dot, two dots or one with a slash."""
    return name in (".", "..") or "/" in name


def decode_component(name: str) -> str:
    """Undo a stored component's exact escape, unless it decodes into path syntax."""
    if "%" not in name:
        return name
    decoded = unquote(name, errors="surrogateescape")
    if _is_path_syntax(decoded) or encode_component(decoded) != name:
        return name
    return decoded


def _held_as_spelled(name: str) -> bool:
    """Report whether this host's tree may hold a name under its own spelling."""
    if not on_windows():
        return True
    trimmed = name.endswith(_ESCAPED_AT_ENDS)
    reserved = not _WINDOWS_RESERVED_CHARACTERS.isdisjoint(name)
    escapes_another_name = decode_component(name) != name
    return not (trimmed or reserved or escapes_another_name)


def _is_overlong(image_path: str) -> bool:
    """Report whether a path is too long to open on Linux, PATH_MAX bytes or longer."""
    return byte_length(image_path) >= PATH_MAX


def _is_directory(status: os.stat_result) -> bool:
    """Report whether a status describes a directory, a junction left out."""
    return stat.S_ISDIR(status.st_mode) and not is_link(status)


class PosixImage:
    """Follows image paths through a collected tree without leaving it."""

    def __init__(self, root: Path, bodyfile: Bodyfile | None = None) -> None:
        self._image_root = root
        self.bodyfile = bodyfile
        self._entries: dict[str, _HostEntry | None] = {}
        self._dead_end = ""
        self._listings: dict[str, frozenset[str]] = {}
        self._resolved: dict[str, str] = {}

    @functools.cached_property
    def holds_programs(self) -> bool:
        """Report whether the tree holds the programs, judged by its own /bin/sh."""
        return self._regular_file("/bin/sh") is not None

    @functools.cached_property
    def _root_entry(self) -> _HostEntry | None:
        """Return the image root as a host entry, or None for a root the host lacks."""
        try:
            return _HostEntry(self._image_root, io_path(self._image_root).stat())
        except OSError:
            return None

    def _listing(self, directory: Path) -> frozenset[str]:
        """Return the names a host directory lists, read once, none where refused."""
        key = str(directory)
        if key not in self._listings:
            names = frozenset(child.name for child in safe_iterdir(directory))
            self._listings[key] = names
        return self._listings[key]

    def _child(self, directory: Path, name: str) -> _HostEntry | None:
        """Return the host entry a directory lists for one component, or None."""
        listed = self._listing(directory)
        encoded = encode_component(name)
        spellings = (name, encoded) if _held_as_spelled(name) else (encoded,)
        for spelling in dict.fromkeys(spellings):
            if spelling not in listed:
                continue
            # Joined as text: each Path built with / re-joins every segment above it.
            host_path = Path(os.path.join(directory, spelling))  # noqa: PTH118
            try:
                return _HostEntry(host_path, io_path(host_path).lstat())
            except OSError:
                continue
        return None

    def _entry(self, resolved_path: str) -> _HostEntry | None:
        """Return a link-free path's host entry, from its parent's or from the root."""
        if resolved_path in self._entries:
            return self._entries[resolved_path]
        if self._dead_end and resolved_path.rstrip("/").startswith(self._dead_end):
            return None
        parent = resolved_path.rpartition("/")[0]
        walked = parent if parent in self._entries else ""
        located = self._entries[walked] if walked else self._root_entry
        for name in split_path(resolved_path[len(walked) :]):
            if located is None or not _is_directory(located.status):
                self._dead_end = f"{walked}/"
                return None
            walked = f"{walked}/{name}"
            if walked not in self._entries:
                self._entries[walked] = self._child(located.path, name)
            located = self._entries[walked]
        return located

    def _link_at(self, resolved_path: str) -> str:
        """Return a tree link's target, or the bodyfile's where no folder is stored."""
        located = self._entry(resolved_path)
        if located is None or not is_link(located.status):
            stored_folder = located is not None and stat.S_ISDIR(located.status.st_mode)
            if self.bodyfile is None or stored_folder:
                return ""
            return self.bodyfile.link_target(resolved_path)
        try:
            target = str(io_path(located.path).readlink())
        except OSError:
            return ""
        return target.replace("\\", "/") if on_windows() else target

    def resolve(self, image_path: str) -> str:
        """Return the path named with links followed, an overlong path left as is."""
        if _is_overlong(image_path):
            return image_path
        if image_path not in self._resolved:
            self._resolved[image_path] = follow_links(image_path, self._link_at)
        return self._resolved[image_path]

    def _located(self, image_path: str) -> _HostEntry | None:
        """Return the host entry a path leads to once its links are followed."""
        if _is_overlong(image_path):
            return None
        return self._entry(self.resolve(image_path))

    def real_path(self, image_path: str) -> str:
        """Return the one path a file has in the image, whichever way it was reached."""
        real = self.resolve(image_path)
        return real if self.bodyfile is None else self.bodyfile.resolve(real)

    def link_target(self, image_path: str) -> str:
        """Return the target of a path that is itself a link, or empty."""
        parts = split_path(image_path)
        if not parts or _is_overlong(image_path):
            return ""
        parent = self.resolve(join_path(parts[:-1]))
        return self._link_at(f"{parent.rstrip('/')}/{parts[-1]}")

    def metadata(self, image_path: str) -> BodyEntry | None:
        """Return what the bodyfile recorded about a path, links followed."""
        if self.bodyfile is None or _is_overlong(image_path):
            return None
        return self.bodyfile.lookup(self.real_path(image_path))

    def _type(self, image_path: str) -> str | None:
        """Return a path's ls type letter, empty if known absent, None if unknown."""
        located = self._located(image_path)
        if located is not None:
            return stat.filemode(located.status.st_mode)[0]
        recorded = self.metadata(image_path)
        if recorded is not None:
            if recorded.is_regular_file:
                return "-"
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

    def _regular_file(self, image_path: str) -> _HostEntry | None:
        """Return the host entry of a regular file, the one kind safe to open."""
        located = self._located(image_path)
        if located is None or not stat.S_ISREG(located.status.st_mode):
            return None
        return located

    def size(self, image_path: str) -> int | None:
        """Return the size of a regular file in the tree, or None without one."""
        regular = self._regular_file(image_path)
        return None if regular is None else regular.status.st_size

    def list_names(self, image_path: str) -> list[str]:
        """Return the names in a directory, sorted, from the tree and the bodyfile."""
        if _is_overlong(image_path):
            return []
        names: set[str] = set()
        located = self._located(image_path)
        if located is not None and _is_directory(located.status):
            names.update(map(decode_component, self._listing(located.path)))
        if self.bodyfile is not None:
            names.update(self.bodyfile.children(self.real_path(image_path)))
        return sorted(names)

    def read_bytes(self, image_path: str, limit: int) -> bytes | None:
        """Return a regular file's bytes, None without one; a failed read raises."""
        regular = self._regular_file(image_path)
        return None if regular is None else read_bounded(regular.path, limit)

    def read_text(self, image_path: str, limit: int) -> str | None:
        """Read a text file of the tree, undecodable bytes kept as escapes."""
        content = self.read_bytes(image_path, limit)
        if content is None:
            return None
        return content.decode("utf-8", errors="backslashreplace")

    def sha256(self, image_path: str) -> str:
        """Return the hex SHA-256 of a regular file, or empty when none is read."""
        regular = self._regular_file(image_path)
        if regular is None:
            return ""
        try:
            return sha256_of(regular.path)
        except OSError:
            logger.debug("SHA-256 failed for %s", image_path, exc_info=True)
            return ""
