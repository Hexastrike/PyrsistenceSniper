"""Bodyfile reader: file metadata recorded when the evidence was taken."""

from __future__ import annotations

import dataclasses
import functools
import logging
import re
from dataclasses import dataclass
from pathlib import Path

from pyrsistencesniper.core.filesystem import io_path
from pyrsistencesniper.posix.paths import follow_links

logger = logging.getLogger(__name__)

_FIELDS_AFTER_NAME = 9
_NON_REGULAR_MODE = r"[^-r](?:[-r][-w][-xsS]){2}[-r][-w][-xtT]"
_NON_EXECUTABLE_MODE = r"[-r](?:[-r][-w][-S]){2}[-r][-w][-T]"
_UNRUNNABLE_MODE = re.compile(f"{_NON_REGULAR_MODE}|{_NON_EXECUTABLE_MODE}")
_MAX_NUMBER_DIGITS = len(str(2**64 - 1))
_MAX_BODYFILE_ENTRIES = 8_000_000


@dataclass(frozen=True, slots=True)
class BodyEntry:
    """What a bodyfile recorded about one path."""

    # The mode as written, such as "-rwsr-xr-x", or "r/rrwxr-xr-x" from fls
    mode: str = ""
    size: int = 0
    modified: int = 0
    changed: int = 0
    born: int = 0
    link_target: str = ""

    @property
    def permissions(self) -> str:
        """Return the ten-character type and permission string."""
        return self.mode.rpartition("/")[2]

    @property
    def is_symlink(self) -> bool:
        """Report whether the path is a symbolic link."""
        return self.permissions.startswith("l")

    @property
    def is_directory(self) -> bool:
        """Report whether the path is a directory."""
        return self.permissions.startswith("d")

    @property
    def is_regular_file(self) -> bool:
        """Report whether the path is a regular file, typed "-" by find, "r" by fls."""
        return self.permissions.startswith(("-", "r"))

    @property
    def may_be_executable_file(self) -> bool:
        """Report whether the mode allows a regular file with an execute bit."""
        return _UNRUNNABLE_MODE.fullmatch(self.permissions) is None


def _is_digits(text: str) -> bool:
    """Report whether text is one or more ASCII digits."""
    return text.isascii() and text.isdigit()


def _number(field: str) -> int:
    """Return the whole part of a decimal field, or 0 when it holds no such number."""
    whole, _, fraction = field.partition(".")
    digits = whole.removeprefix("-")
    if len(digits) > _MAX_NUMBER_DIGITS or not _is_digits(digits):
        return 0
    if fraction and not _is_digits(fraction):
        return 0
    return int(whole)


def _index_key(path: str) -> str:
    """Return the form a path is indexed under: absolute, without a trailing slash."""
    return "/" + path.strip("/")


def _is_deleted(name: str, mode: str) -> bool:
    """Report whether fls marked an entry deleted, its directory slot unallocated."""
    return "/" in mode and name.endswith((" (deleted)", " (deleted-realloc)"))


def _parse_line(line: str) -> tuple[str, BodyEntry] | None:
    """Split a line into its path and entry, None for a broken, deleted or dot entry."""
    fields = line.rstrip("\r\n").rsplit("|", _FIELDS_AFTER_NAME)
    if len(fields) != _FIELDS_AFTER_NAME + 1:
        return None
    _digest, separator, name = fields[0].partition("|")
    _inode, mode, _uid, _gid, size, _accessed, modified, changed, born = fields[1:]
    if not separator or not name or _is_deleted(name, mode):
        return None
    entry = BodyEntry(
        mode=mode,
        size=_number(size),
        modified=_number(modified),
        changed=_number(changed),
        born=_number(born),
    )
    if entry.is_symlink and " -> " in name:
        name, _, target = name.partition(" -> ")
        entry = dataclasses.replace(entry, link_target=target)
    path = _index_key(name)
    if path.rpartition("/")[2] in (".", ".."):
        return None
    return path, entry


class Bodyfile:
    """Looks up the recorded metadata of image paths."""

    def __init__(self, entries: dict[str, BodyEntry], source: Path) -> None:
        self._entries = entries
        self.source = source

    @classmethod
    def load(cls, source: Path) -> Bodyfile:
        """Read a bodyfile, keeping each path's first entry, up to the entry limit."""
        entries: dict[str, BodyEntry] = {}
        with io_path(source).open(
            "r", encoding="utf-8", errors="surrogateescape", newline="\n"
        ) as handle:
            for line in handle:
                parsed = _parse_line(line)
                if parsed is None:
                    continue
                path, entry = parsed
                if path in entries:
                    continue
                if len(entries) == _MAX_BODYFILE_ENTRIES:
                    logger.warning(
                        "Bodyfile %s holds more than %d entries; the rest is ignored",
                        source,
                        _MAX_BODYFILE_ENTRIES,
                    )
                    break
                entries[path] = entry
        return cls(entries, source)

    def __len__(self) -> int:
        """Return how many paths the bodyfile records."""
        return len(self._entries)

    @functools.cached_property
    def _names_by_directory(self) -> dict[str, list[str]]:
        """Index the recorded names by the directory that holds them."""
        index: dict[str, list[str]] = {}
        for path in self._entries:
            parent, _, name = path.rpartition("/")
            if name:
                index.setdefault(parent or "/", []).append(name)
        return index

    def lookup(self, image_path: str) -> BodyEntry | None:
        """Return the entry recorded for an image path, or None."""
        return self._entries.get(_index_key(image_path))

    def link_target(self, image_path: str) -> str:
        """Return where a recorded symbolic link points, or empty for anything else."""
        entry = self.lookup(image_path)
        return "" if entry is None else entry.link_target

    def resolve(self, image_path: str) -> str:
        """Return the path the bodyfile lists a file under, recorded links followed."""
        return follow_links(image_path, self.link_target)

    def children(self, image_path: str) -> list[str]:
        """Return the names recorded directly inside a directory."""
        return self._names_by_directory.get(_index_key(image_path), [])

    def lists_directory(self, image_path: str) -> bool:
        """Report whether the bodyfile records this path as a directory."""
        entry = self.lookup(image_path)
        return entry is not None and entry.is_directory
