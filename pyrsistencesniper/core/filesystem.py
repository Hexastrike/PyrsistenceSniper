"""Host file access for image content: guarded probes, bounded reads and listings."""

from __future__ import annotations

import hashlib
import logging
import os
import stat
from pathlib import Path

from pyrsistencesniper.core import ledger

logger = logging.getLogger(__name__)

_LONG_PATH_PREFIX = "\\\\?\\"
_DEVICE_NAMESPACE_PREFIX = "\\\\.\\"
_UNC_PREFIX = "\\\\"

_MAX_PATH = 260
_SHORT_NAME_CHARS = 12
_DIRECTORY_PATH_LIMIT = _MAX_PATH - _SHORT_NAME_CHARS
_UTF16_UNIT_BYTES = 2

_REPARSE_TAG_MOUNT_POINT = 0xA0000003
_NO_FILE_TYPE = 0


def on_windows() -> bool:
    """Report whether this process runs on Windows, the package's only host check."""
    return os.name == "nt"


def _utf16_length(text: str) -> int:
    """Count the UTF-16 code units Win32 measures the length of a path in."""
    return len(text.encode("utf-16-le", "surrogatepass")) // _UTF16_UNIT_BYTES


def io_path(path: Path) -> Path:
    """Return the path for I/O, in the long path form where Win32 refuses its length."""
    if not on_windows():
        return path
    text = str(path)
    if (
        text.startswith(_LONG_PATH_PREFIX)
        or _utf16_length(text) < _DIRECTORY_PATH_LIMIT
    ):
        return path
    # The long path form takes a full path and leaves ".." unresolved.
    if not path.is_absolute() or ".." in path.parts:
        return path
    return Path(long_path_form(text))


def long_path_form(text: str) -> str:
    """Return a full drive, share or device namespace path in the long path form."""
    if text.startswith(_DEVICE_NAMESPACE_PREFIX):
        return _LONG_PATH_PREFIX + text.removeprefix(_DEVICE_NAMESPACE_PREFIX)
    if text.startswith(_UNC_PREFIX):
        return _LONG_PATH_PREFIX + "UNC\\" + text.removeprefix(_UNC_PREFIX)
    return _LONG_PATH_PREFIX + text


def _open_without_blocking(path: str, flags: int) -> int:
    """Open a path with O_NONBLOCK where the host has it, so a FIFO opens at once."""
    return os.open(path, flags | getattr(os, "O_NONBLOCK", 0))


def read_bounded(path: Path, limit: int) -> bytes:
    """Read a regular file of at most limit bytes; other files raise ValueError."""
    with open(io_path(path), "rb", opener=_open_without_blocking) as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError("file is a FIFO or device")
        content = handle.read(limit + 1)
    if len(content) > limit:
        raise ValueError(f"file exceeds {limit} bytes")
    return content


def sha256_of(path: Path) -> str:
    """Return a file's SHA-256 as lowercase hex; an unreadable file raises OSError."""
    with io_path(path).open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def is_link(status: os.stat_result) -> bool:
    """Report whether an lstat result describes a symbolic link or a junction."""
    if stat.S_ISLNK(status.st_mode):
        return True
    return getattr(status, "st_reparse_tag", 0) == _REPARSE_TAG_MOUNT_POINT


def _is_windows_link(entry: os.DirEntry[str]) -> bool:
    """Report whether a Windows listing shows an entry as a link, junctions included."""
    return on_windows() and is_link(entry.stat(follow_symlinks=False))


def _listed_as_link(path: Path) -> bool:
    """Report whether, on Windows, the folder above a path lists it as a link."""
    if not on_windows():
        return False
    wanted = path.name.lower()
    try:
        with os.scandir(io_path(path.parent)) as entries:
            entry = next(
                (listed for listed in entries if listed.name.lower() == wanted), None
            )
    except OSError:
        return False
    return entry is not None and _is_windows_link(entry)


def _record_skip(path: Path, error: OSError) -> None:
    """Record a path the host refused to read, unless it is absent or a link."""
    if ledger.is_absence(error):
        return
    if _listed_as_link(path):
        logger.debug("Link refused to open, which costs no coverage: %s", path)
        return
    logger.debug("Host refused to read %s", path, exc_info=True)
    ledger.record_skip(path, error)


def _file_type(path: Path) -> int | None:
    """Return the type bits of what a path leads to, None when the host refuses."""
    try:
        return stat.S_IFMT(io_path(path).stat().st_mode)
    except ValueError:
        # stat raises ValueError for a name holding NUL or unencodable on this host.
        return _NO_FILE_TYPE
    except OSError as error:
        if ledger.is_absence(error):
            return _NO_FILE_TYPE
        _record_skip(path, error)
        return None


def safe_is_file(path: Path) -> bool | None:
    """Report whether a path leads to a regular file, None when the host refuses."""
    file_type = _file_type(path)
    return None if file_type is None else file_type == stat.S_IFREG


def safe_is_dir(path: Path) -> bool | None:
    """Report whether a path leads to a directory, None when the host refuses."""
    file_type = _file_type(path)
    return None if file_type is None else file_type == stat.S_IFDIR


def safe_exists(path: Path) -> bool | None:
    """Report whether a path leads to anything, None when the host refuses."""
    file_type = _file_type(path)
    return None if file_type is None else file_type != _NO_FILE_TYPE


def safe_iterdir(directory: Path) -> list[Path]:
    """List a directory's entries under the path given, empty when it is unlistable."""
    try:
        with os.scandir(io_path(directory)) as entries:
            return [directory / entry.name for entry in entries]
    except OSError as error:
        _record_skip(directory, error)
        return []


def _folded_name(path: Path) -> str:
    """Return the casefolded name a listing sorts a path by."""
    return path.name.casefold()


def list_directory(directory: Path) -> tuple[list[Path], list[Path]]:
    """Return a directory's subdirectories and regular files by name, links left out."""
    subdirectories: list[Path] = []
    files: list[Path] = []
    try:
        with os.scandir(io_path(directory)) as entries:
            for entry in entries:
                path = directory / entry.name
                try:
                    if entry.is_symlink() or _is_windows_link(entry):
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        subdirectories.append(path)
                    elif entry.is_file(follow_symlinks=False):
                        files.append(path)
                except OSError as error:
                    _record_skip(path, error)
    except OSError as error:
        _record_skip(directory, error)
    subdirectories.sort(key=_folded_name)
    files.sort(key=_folded_name)
    return subdirectories, files
