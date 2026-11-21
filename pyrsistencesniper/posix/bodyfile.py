"""Bodyfile reader: file metadata recorded when the evidence was taken."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path

from pyrsistencesniper.core.filesystem import io_path
from pyrsistencesniper.posix.paths import follow_links

logger = logging.getLogger(__name__)

# name, then inode, mode, uid, gid, size, atime, mtime, ctime, crtime
_TRAILING_FIELDS = 9
_LINK_ARROW = " -> "
# fls marks entries it recovered from unallocated directory slots. Those files
# were already deleted on the running host.
_DELETED_MARKERS = (" (deleted)", " (deleted-realloc)")
# A bodyfile of a whole filesystem holds a line per file. This bound is far
# above any real host and still refuses a file built to exhaust memory.
_MAX_ENTRIES = 8_000_000


@dataclass(frozen=True, slots=True)
class BodyEntry:
    """What a bodyfile recorded about one path."""

    # The mode as written, such as "-rwsr-xr-x", or "r/rrwxr-xr-x" from fls
    mode: str = ""
    size: int = 0
    modified: int = 0
    changed: int = 0
    born: int = 0
    # Where a symbolic link points, empty for anything else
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
        """Report whether the path is a regular file."""
        return self.permissions.startswith("-")


def _number(text: str) -> int:
    """Read an integer field, treating anything else as unknown."""
    try:
        return int(float(text))
    except ValueError:
        return 0


def _normalize(path: str) -> str:
    """Return an absolute path with no trailing slash, the index key form."""
    return "/" + path.strip("/")


def _parse_line(line: str) -> tuple[str, BodyEntry] | None:
    """Split one bodyfile line into its path and entry, or None when unusable."""
    # A file name may itself contain the separator, so the fixed fields are
    # peeled from the right and whatever remains after the first one is the name.
    fields = line.rstrip("\r\n").rsplit("|", _TRAILING_FIELDS)
    if len(fields) != _TRAILING_FIELDS + 1:
        return None
    _digest, separator, name = fields[0].partition("|")
    if not separator or not name:
        return None
    if name.endswith(_DELETED_MARKERS):
        return None
    _inode, mode, _uid, _gid, size, _accessed, modified, changed, born = fields[1:]
    link_target = ""
    if mode.rpartition("/")[2].startswith("l") and _LINK_ARROW in name:
        name, _, link_target = name.partition(_LINK_ARROW)
    return _normalize(name), BodyEntry(
        mode=mode,
        size=_number(size),
        modified=_number(modified),
        changed=_number(changed),
        born=_number(born),
        link_target=link_target,
    )


class Bodyfile:
    """Looks up the recorded metadata of image paths."""

    def __init__(self, entries: dict[str, BodyEntry], source: Path) -> None:
        self._entries = entries
        self._children: dict[str, list[str]] | None = None
        self.source = source

    @classmethod
    def load(cls, source: Path) -> Bodyfile:
        """Read a bodyfile, keeping the first live entry recorded for each path."""
        entries: dict[str, BodyEntry] = {}
        with io_path(source).open(
            "r", encoding="utf-8", errors="surrogateescape", newline="\n"
        ) as handle:
            for line in handle:
                parsed = _parse_line(line)
                if parsed is None:
                    continue
                path, entry = parsed
                entries.setdefault(path, entry)
                if len(entries) >= _MAX_ENTRIES:
                    logger.warning(
                        "Bodyfile %s holds more than %d entries; the rest is ignored",
                        source,
                        _MAX_ENTRIES,
                    )
                    break
        return cls(entries, source)

    def __len__(self) -> int:
        return len(self._entries)

    def lookup(self, image_path: str) -> BodyEntry | None:
        """Return the entry recorded for an image path, or None."""
        return self._entries.get(_normalize(image_path))

    def link_target(self, image_path: str) -> str:
        """Return where a recorded symbolic link points, or empty for anything else."""
        entry = self._entries.get(image_path)
        return entry.link_target if entry is not None else ""

    def resolve(self, image_path: str) -> str:
        """Return the path an image path names once recorded links are followed."""
        # The bodyfile lists every file under its real path. A collector may
        # still store a file under a path that crossed a link on the host, such
        # as /lib/systemd on a merged-/usr system, so lookups go through here.
        return follow_links(image_path, self.link_target)

    def children(self, image_path: str) -> list[str]:
        """Return the names recorded directly inside a directory."""
        if self._children is None:
            index: dict[str, list[str]] = {}
            for path in self._entries:
                parent, _, name = path.rpartition("/")
                if name:
                    index.setdefault(parent or "/", []).append(name)
            self._children = index
        return self._children.get(_normalize(image_path), [])

    def lists_directory(self, image_path: str) -> bool:
        """Report whether the bodyfile walked this directory at all."""
        # Absence is only evidence inside a directory the collector listed. A
        # path below a filesystem it skipped is unknown.
        entry = self.lookup(image_path)
        return entry is not None and entry.is_directory
