"""Maps Windows paths onto the image root and inspects the files behind them."""

from __future__ import annotations

import functools
import logging
from pathlib import Path, PureWindowsPath

from pyrsistencesniper.core.filesystem import (
    list_directory,
    on_windows,
    safe_is_file,
    sha256_of,
)
from pyrsistencesniper.windows.paths import (
    image_relative_path,
    is_representable_windows_path,
)

logger = logging.getLogger(__name__)


class WindowsImage:
    """Resolves Windows paths to host paths and inspects files under the image root."""

    def __init__(self, image_root: Path) -> None:
        self.image_root = image_root
        self._names: dict[Path, dict[str, str]] = {}

    # Resolved once: every lookup compares against it, and resolving it per
    # call doubles the filesystem round trips of a scan.
    @functools.cached_property
    def _resolved_root(self) -> Path | None:
        """Return the image root with links followed, or None when it cannot be."""
        try:
            return self.image_root.resolve()
        except (OSError, ValueError):
            logger.debug("Unresolvable image root: %s", self.image_root, exc_info=True)
            return None

    # Values come from untrusted images. A path that is empty, that no Windows
    # volume could hold, or that leaves the image yields None, so a caller only
    # ever lists the folder it asked for.
    def resolve(self, windows_path: str) -> Path | None:
        """Map a Windows path to a host path under the image root, or None."""
        relative = image_relative_path(windows_path)
        if not relative or not is_representable_windows_path(relative):
            return None
        root = self._resolved_root
        located = self._locate(PureWindowsPath(relative).parts)
        if root is None or located is None:
            return None
        try:
            joined = located.resolve()
        except (OSError, ValueError):
            logger.debug("Unresolvable path: %.80s", windows_path, exc_info=True)
            return None
        if not joined.is_relative_to(root):
            logger.warning("Path leaves the image root, ignoring: %.80s", windows_path)
            return None
        return joined

    def _locate(self, parts: tuple[str, ...]) -> Path | None:
        """Join path components below the root the way Windows names them."""
        # Windows settles ".." on the path text before any directory is read,
        # so it is settled here the same way and never reaches the host.
        kept: list[str] = []
        for part in parts:
            if part == "..":
                if not kept:
                    return None
                kept.pop()
            else:
                kept.append(part)
        located = self.image_root
        for part in kept:
            located = located / self._stored_name(located, part)
        return located

    # NTFS ignores case and the analysis host may not. Without this the same
    # image reads differently on Linux and on Windows: a value spelled
    # C:\WINDOWS\system32 would miss a tree stored as Windows/System32.
    def _stored_name(self, directory: Path, name: str) -> str:
        """Return the spelling a directory stores a name under, whatever its case."""
        if on_windows():
            return name
        names = self._names.get(directory)
        if names is None:
            try:
                stored = [entry.name for entry in directory.iterdir()]
            except OSError:
                stored = []
            names = {}
            for entry in sorted(stored):
                names.setdefault(entry.casefold(), entry)
            names.update((entry, entry) for entry in stored)
            self._names[directory] = names
        return names.get(name) or names.get(name.casefold(), name)

    def image_relative(self, host_path: Path) -> str:
        """Return a host path as the Windows path it occupies inside the image."""
        for root in (self.image_root, self._resolved_root):
            if root is not None and host_path.is_relative_to(root):
                return str(PureWindowsPath(host_path.relative_to(root)))
        # A path from outside the image is still the best identity a finding
        # has, so it is reported whole.
        logger.debug("Path not relative to image root: %s", host_path)
        return str(host_path)

    def exists(self, windows_path: str) -> bool | None:
        """Report whether the path is a file, None when that cannot be told."""
        # Absence is evidence downstream, so an unresolvable path answers None.
        resolved = self.resolve(windows_path)
        return None if resolved is None else safe_is_file(resolved)

    def directories(self, directory: Path) -> list[Path]:
        """Return the subdirectories of an image directory, links left out."""
        return list_directory(directory)[0]

    def files(self, directory: Path) -> list[Path]:
        """Return the regular files of an image directory, links left out."""
        return list_directory(directory)[1]

    def sha256(self, windows_path: str) -> str:
        """Return the hex SHA-256 digest of the file, or empty string on error."""
        resolved = self.resolve(windows_path)
        if resolved is None:
            return ""
        try:
            return sha256_of(resolved)
        except FileNotFoundError:
            logger.debug("SHA-256 skipped, file not in collection: %s", resolved)
        except OSError:
            logger.debug("SHA-256 failed for %s", resolved, exc_info=True)
        return ""
