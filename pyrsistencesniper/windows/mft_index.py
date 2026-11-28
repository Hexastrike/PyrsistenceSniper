"""Index of the $MFT entries of an image by path, read on the first lookup."""

from __future__ import annotations

import functools
import logging
from pathlib import Path
from unicodedata import ucd_3_2_0
from urllib.parse import unquote

from pyrsistencesniper.core.filesystem import io_path, list_directory, safe_is_file
from pyrsistencesniper.windows.filesystem import WindowsImage
from pyrsistencesniper.windows.mft import ROOT_RECORD, MftEntry, parse_mft

logger = logging.getLogger(__name__)

_DISCOVERY_DEPTH = 2
_FIRST_ASTRAL_CODE = 0x10000
_CASED_RANGES_ADDED_FROM_UNICODE_4_0_TO_5_1: tuple[tuple[int, int], ...] = (
    (0x0237, 0x024F),
    (0x0370, 0x0377),
    (0x037B, 0x037D),
    (0x03CF, 0x03CF),
    (0x03F7, 0x03FF),
    (0x04CF, 0x04CF),
    (0x04F6, 0x04F7),
    (0x04FA, 0x04FF),
    (0x0510, 0x0523),
    (0x1D79, 0x1D79),
    (0x1D7D, 0x1D7D),
    (0x1EFA, 0x1EFF),
    (0x214E, 0x214E),
    (0x2184, 0x2184),
    (0x2C00, 0x2C2E),
    (0x2C30, 0x2C5E),
    (0x2C60, 0x2C6F),
    (0x2C71, 0x2C7D),
    (0x2C80, 0x2CE3),
    (0x2D00, 0x2D25),
    (0xA640, 0xA65F),
    (0xA662, 0xA66D),
    (0xA680, 0xA697),
    (0xA722, 0xA78C),
)

_LITERAL_PREFIXES = ("\\\\?\\", "\\??\\", "\\dosdevices\\", "\\global??\\")
_NORMALIZED_DEVICE_PREFIXES = ("\\\\.\\", "\\\\?\\")
_NT_SYSTEM_ROOT = "\\systemroot\\"
_NON_NAMES = frozenset({"", ".", ".."})


def mft_lookup_key(windows_path: str) -> str:
    """Return the folded volume path of the file Windows opens for a path, or empty."""
    return _folded("\\".join(_volume_names(_unquoted(windows_path))))


def _folded(text: str) -> str:
    """Lower each character NTFS compares to its lowercase, leaving the rest."""
    return text.translate(_ntfs_lowercase())


@functools.cache
def _ntfs_lowercase() -> dict[int, str]:
    """Map each BMP capital to the lowercase it pairs with in a Windows 11 $UpCase."""
    table: dict[int, str] = {}
    for code in range(_FIRST_ASTRAL_CODE):
        character = chr(code)
        lower = character.lower()
        if (
            len(lower) == 1
            and lower != character
            and _simple_upper(lower) == character
            and _assigned_by_unicode_5_1(character)
            and _assigned_by_unicode_5_1(lower)
        ):
            table[code] = lower
    return table


def _simple_upper(character: str) -> str:
    """Return the single-character uppercase of a character, itself when it has none."""
    for upper in (character.upper(), character.title()):
        if len(upper) == 1:
            return upper
    return character


def _assigned_by_unicode_5_1(character: str) -> bool:
    """Report whether Unicode 5.1 holds a character, its uncased 4.0-5.1 ones aside."""
    code = ord(character)
    return ucd_3_2_0.category(character) != "Cn" or any(
        first <= code <= last
        for first, last in _CASED_RANGES_ADDED_FROM_UNICODE_4_0_TO_5_1
    )


def _unquoted(path: str) -> str:
    """Strip blanks and double quotes around a path, and apostrophes as a pair."""
    unquoted = path.strip(" \t\r\n").strip('"')
    if len(unquoted) > 1 and unquoted[0] == unquoted[-1] == "'":
        return unquoted[1:-1]
    return unquoted


def _volume_names(path: str) -> list[str]:
    """Return the names a path walks below the volume root, none off the volume."""
    for prefix in _LITERAL_PREFIXES:
        if _starts_with_folded(path, prefix):
            return _below_drive(_as_written(path[len(prefix) :]))
    if _starts_with_folded(path, _NT_SYSTEM_ROOT):
        below_system_root = path[len(_NT_SYSTEM_ROOT) :]
        return _as_written(f"Windows\\{below_system_root}")
    return _win32_names(path.replace("/", "\\"))


def _starts_with_folded(path: str, folded_prefix: str) -> bool:
    """Report whether a path starts with a folded prefix in any letter case."""
    return _folded(path[: len(folded_prefix)]) == folded_prefix


def _win32_names(path: str) -> list[str]:
    """Return the names below the volume root of a path Windows normalizes, //?/ too."""
    for prefix in _NORMALIZED_DEVICE_PREFIXES:
        if path.startswith(prefix):
            return _below_drive(_settled(path.removeprefix(prefix)))
    if path.startswith("\\\\"):
        return []
    if path[1:2] == ":":
        return _settled(path[2:])
    if _folded(path).startswith(("system32\\", "syswow64\\")):
        return _settled(f"Windows\\{path}")
    return _settled(path)


def _as_written(path: str) -> list[str]:
    """Return a path's names as written, none when one is empty, '.' or '..'."""
    parts = path.removesuffix("\\").split("\\")
    if any(part in _NON_NAMES for part in parts):
        return []
    return parts


def _settled(path: str) -> list[str]:
    """Settle the dots, spaces and separators of a path as GetFullPathNameW does."""
    *inner, last = path.split("\\")
    names: list[str] = []
    for part in [*map(_without_one_trailing_dot, inner), last]:
        if part == "..":
            if names:
                names.pop()
        elif part not in _NON_NAMES:
            names.append(part)
    # A path ending in a separator keeps the dots and spaces before it.
    if last and names:
        names[-1] = names[-1].rstrip(". ")
        if not names[-1]:
            names.pop()
    return names


def _without_one_trailing_dot(name: str) -> str:
    """Drop the dot Windows removes from an inner name ending in exactly one dot."""
    trailing_dots = len(name) - len(name.rstrip("."))
    return name[:-1] if trailing_dots == 1 else name


def _below_drive(names: list[str]) -> list[str]:
    """Return the names after the drive they start with, none without a drive."""
    if names and names[0][1:] == ":":
        return names[1:]
    return []


class MftIndex:
    """Find the $MFT entry of an image path, reading the $MFT on first use."""

    def __init__(
        self,
        filesystem: WindowsImage,
        explicit_path: Path | None = None,
    ) -> None:
        self._image_root = filesystem.image_root
        self._explicit_path = explicit_path

    @property
    def available(self) -> bool:
        """Report whether an $MFT was found and yielded usable records."""
        return bool(self._entries)

    def lookup(self, windows_path: str) -> MftEntry | None:
        """Return the entry of the file a path opens, trying it percent-decoded too."""
        return self._find(mft_lookup_key(windows_path)) or self._find(
            mft_lookup_key(unquote(windows_path))
        )

    def _find(self, key: str) -> MftEntry | None:
        """Walk a key down from the root through the names each directory lists."""
        entry: MftEntry | None = None
        directory = ROOT_RECORD
        for name in key.split("\\"):
            entry = self._entries.get((directory, name))
            if entry is None:
                return None
            directory = entry.record_number
        return entry

    @functools.cached_property
    def _entries(self) -> dict[tuple[int, str], MftEntry]:
        """Return the $MFT entries by directory and folded name, read on first use."""
        source = self._explicit_path or _discover(self._image_root)
        return {} if source is None else _read_entries(source)


def _read_entries(source: Path) -> dict[tuple[int, str], MftEntry]:
    """Parse an $MFT file into entries keyed by directory and folded name or alias."""
    try:
        with io_path(source).open("rb") as handle:
            entries = {
                (link.directory, _folded(name)): link.entry
                for link in parse_mft(handle)
                for name in (link.name, *link.aliases)
            }
    except OSError:
        logger.warning("Unreadable $MFT at %s; no file is dated from it", source)
        return {}
    if not entries:
        logger.warning("No usable records in $MFT at %s", source)
    return entries


def _discover(image_root: Path) -> Path | None:
    """Look for an $MFT in the image root, beside it, then in nearby folders."""
    for candidate in (image_root / "$MFT", image_root.parent / "$MFT"):
        if safe_is_file(candidate):
            return candidate
    return _search(image_root.parent, _DISCOVERY_DEPTH)


def _search(directory: Path, depth: int) -> Path | None:
    """Search below a directory for an $MFT, files first, to a depth limit."""
    subdirectories, files = list_directory(directory)
    for file in files:
        if unquote(file.name) == "$MFT":
            return file
    if depth == 0:
        return None
    for subdirectory in subdirectories:
        found = _search(subdirectory, depth - 1)
        if found is not None:
            return found
    return None
