"""Lazy $MFT lookup index keyed by normalized image-relative paths."""

from __future__ import annotations

import logging
from pathlib import Path
from urllib.parse import unquote

from pyrsistencesniper.core.filesystem import io_path, list_directory, safe_is_file
from pyrsistencesniper.windows.filesystem import WindowsImage
from pyrsistencesniper.windows.mft import MftEntry, parse_mft

logger = logging.getLogger(__name__)

_MFT_NAME = "$MFT"
_DISCOVERY_DEPTH = 2


def mft_lookup_key(windows_path: str) -> str:
    """Reduce a path to the casefolded, drive-less form $MFT entries are keyed by."""
    text = windows_path.replace("/", "\\")
    for prefix in ("\\\\?\\", "\\\\.\\"):
        if text.startswith(prefix):
            text = text[len(prefix) :]
    if text[1:2] == ":":
        text = text[2:]
    return text.strip("\\").casefold()


class MftIndex:
    """Resolves image paths to their $MFT record timestamps."""

    def __init__(
        self,
        filesystem: WindowsImage,
        explicit_path: Path | None = None,
    ) -> None:
        self._fs = filesystem
        self._explicit = explicit_path
        self._entries: dict[str, MftEntry] | None = None

    @property
    def available(self) -> bool:
        """Report whether an $MFT was found and yielded usable records."""
        return bool(self._load())

    def lookup(self, windows_path: str) -> MftEntry | None:
        """Return the $MFT entry for the path, trying a percent-decoded key too."""
        entries = self._load()
        return entries.get(mft_lookup_key(windows_path)) or entries.get(
            mft_lookup_key(unquote(windows_path))
        )

    def _load(self) -> dict[str, MftEntry]:
        """Return the parsed entries, parsing the $MFT on first request."""
        if self._entries is None:
            source = self._explicit or self._discover()
            self._entries = self._parse(source) if source else {}
        return self._entries

    def _parse(self, source: Path) -> dict[str, MftEntry]:
        """Parse an $MFT file into entries keyed by casefolded path."""
        entries: dict[str, MftEntry] = {}
        try:
            with io_path(source).open("rb") as handle:
                for entry in parse_mft(handle):
                    entries[entry.path.casefold()] = entry
        except OSError:
            logger.warning("Cannot read $MFT at %s; MFT evidence disabled", source)
            return {}
        if not entries:
            logger.warning("No usable records in $MFT at %s", source)
        return entries

    def _discover(self) -> Path | None:
        """Look for an $MFT in the image root, beside it, then in nearby folders."""
        root = self._fs.image_root
        for candidate in (root / _MFT_NAME, root.parent / _MFT_NAME):
            if safe_is_file(candidate):
                return candidate
        return self._search(root.parent, _DISCOVERY_DEPTH)

    def _search(self, directory: Path, depth: int) -> Path | None:
        """Search below a directory for an $MFT, files first, to a depth limit."""
        subdirectories, files = list_directory(directory)
        for entry in files:
            if unquote(entry.name) == _MFT_NAME:
                return entry
        if depth > 0:
            for subdirectory in subdirectories:
                found = self._search(subdirectory, depth - 1)
                if found is not None:
                    return found
        return None
