"""Host file access for image content: guarded probes and bounded reads."""

from __future__ import annotations

import errno
import hashlib
import logging
import os
import stat
from pathlib import Path

from pyrsistencesniper.core import ledger

logger = logging.getLogger(__name__)

_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_REPARSE_TAG_MOUNT_POINT = 0xA0000003
_HASH_CHUNK_BYTES = 65536

_LONG_PATH_PREFIX = "\\\\?\\"
_UNC_PREFIX = "\\\\"
_LONG_PATH_UNC_PREFIX = "\\\\?\\UNC\\"

# Win32 caps a path at MAX_PATH (260) and a directory at MAX_PATH minus room for
# an 8.3 name, so 248 is the first length at which any call may start refusing.
_LONG_PATH_LIMIT = 248


def on_windows() -> bool:
    """Report whether this process is running on Windows itself."""
    # The one place the host OS is read, and what a test of the Win32-only
    # branches patches. Patching os.name on Python 3.11 also changes what
    # pathlib.Path() builds and makes any bare Path() on POSIX raise.
    return os.name == "nt"


def io_path(path: Path) -> Path:
    """Return the path to hand a syscall, prefixed where Windows needs it."""
    # With LongPathsEnabled at 0, Win32 reports a path at or over MAX_PATH as
    # "not found", which a scanner cannot tell from an absent file. The prefix
    # lifts the limit but disables normalization, so it is applied only to an
    # absolute path with no relative segment, and only where the result goes
    # straight to the OS. Never use it for a path that is logged or compared
    # against the image root, which is why resolve() does not.
    if not on_windows():
        return path
    text = str(path)
    if len(text) < _LONG_PATH_LIMIT or text.startswith(_LONG_PATH_PREFIX):
        return path
    if not path.is_absolute() or ".." in path.parts:
        return path
    if text.startswith(_UNC_PREFIX):
        return Path(_LONG_PATH_UNC_PREFIX + text[len(_UNC_PREFIX) :])
    return Path(_LONG_PATH_PREFIX + text)


# Every whole-file read of something the image supplies goes through here. A
# hostile image names its own file sizes, so an uncapped read hands it the
# scanner's memory.
def read_bounded(path: Path, limit: int) -> bytes:
    """Read a whole file, raising ValueError when it is larger than the limit."""
    with io_path(path).open("rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"file exceeds {limit} bytes")
    return data


def sha256_of(path: Path) -> str:
    """Return the hex SHA-256 of a file, raising OSError when it cannot be read."""
    hasher = hashlib.sha256()
    with io_path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(_HASH_CHUNK_BYTES), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def _is_reparse_point(path: Path) -> bool:
    """Report whether a path is a reparse point, without opening it."""
    # A junction or symlink on a mounted image routinely refuses to open while
    # its target stays enumerable under its real name, so failing to read one
    # costs no coverage. The attribute lives in the parent's directory index,
    # which is why this never touches the entry itself.
    if not on_windows():
        return False
    try:
        with os.scandir(io_path(path.parent)) as entries:
            for entry in entries:
                if entry.name.lower() == path.name.lower():
                    attributes = getattr(
                        entry.stat(follow_symlinks=False), "st_file_attributes", 0
                    )
                    return bool(attributes & _FILE_ATTRIBUTE_REPARSE_POINT)
    except OSError:
        return False
    return False


def _record_skip(path: Path, error: OSError) -> None:
    """Note an unreadable path, at the level its cause deserves."""
    if error.errno in (errno.ENOENT, errno.ENOTDIR):
        return
    if _is_reparse_point(path):
        logger.debug("Reparse point will not open, target read separately: %s", path)
        return
    logger.debug("Cannot read %s", path, exc_info=True)
    ledger.record_skip(path, error)


def safe_is_file(path: Path) -> bool | None:
    """Report whether a path is a file, or None when that cannot be determined."""
    # None and False mean different things: a file the scan could not look at
    # versus one the image does not contain. Collapsing them would let an
    # unreadable path be reported as evidence of absence.
    try:
        return io_path(path).is_file()
    except OSError as error:
        _record_skip(path, error)
        return None


def safe_is_dir(path: Path) -> bool | None:
    """Report whether a path is a directory, or None when undeterminable."""
    try:
        return io_path(path).is_dir()
    except OSError as error:
        _record_skip(path, error)
        return None


def safe_exists(path: Path) -> bool | None:
    """Report whether a path exists at all, or None when undeterminable."""
    try:
        return io_path(path).exists()
    except OSError as error:
        _record_skip(path, error)
        return None


def safe_iterdir(directory: Path) -> list[Path]:
    """List directory entries, returning empty list on any OS error."""
    try:
        # Children of a prefixed directory carry the prefix; rebuild them under
        # the caller's path so it never leaks into logs or comparisons.
        return [directory / child.name for child in io_path(directory).iterdir()]
    except OSError as error:
        _record_skip(directory, error)
        return []


def is_link(status: os.stat_result) -> bool:
    """Report whether an lstat result describes a symbolic link or a junction."""
    if stat.S_ISLNK(status.st_mode):
        return True
    return getattr(status, "st_reparse_tag", 0) == _REPARSE_TAG_MOUNT_POINT


def _leads_elsewhere(entry: os.DirEntry[str]) -> bool:
    """Report whether a directory entry is a symbolic link or a junction."""
    if entry.is_symlink():
        return True
    if not on_windows():
        return False
    try:
        return is_link(entry.stat(follow_symlinks=False))
    except OSError:
        return False


# A link inside an image points wherever its author chose. On a mounted image
# that is the analyst's own disk, and two links pointing at each other make a
# walk that never ends, so a walk of image content lists through here.
def list_directory(directory: Path) -> tuple[list[Path], list[Path]]:
    """Return a directory's subdirectories and regular files, links left out."""
    subdirectories: list[Path] = []
    files: list[Path] = []
    try:
        with os.scandir(io_path(directory)) as entries:
            for entry in entries:
                try:
                    if _leads_elsewhere(entry):
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        subdirectories.append(directory / entry.name)
                    elif entry.is_file(follow_symlinks=False):
                        files.append(directory / entry.name)
                except OSError as error:
                    _record_skip(directory / entry.name, error)
    except OSError as error:
        _record_skip(directory, error)
    subdirectories.sort(key=lambda path: path.name.casefold())
    files.sort(key=lambda path: path.name.casefold())
    return subdirectories, files
