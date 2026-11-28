"""Maps Windows paths onto the image root and inspects the files behind them."""

from __future__ import annotations

import errno
import functools
import logging
import os
import sys
from pathlib import Path
from urllib.parse import unquote

from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.filesystem import (
    list_directory,
    long_path_form,
    on_windows,
    safe_is_file,
    sha256_of,
)
from pyrsistencesniper.windows.paths import (
    image_relative_path,
    is_representable_windows_path,
    opens_only_a_folder,
    win32_names,
)

logger = logging.getLogger(__name__)

_MAX_LINKS_FOLLOWED = 63

_ERROR_FILE_NOT_FOUND = 2
_ERROR_PATH_NOT_FOUND = 3
_ERROR_INVALID_NAME = 123
_ERROR_DIRECTORY = 267
_ERROR_CANT_ACCESS_FILE = 1920
_ERROR_CANT_RESOLVE_FILENAME = 1921
_TEXT_JOINED_WINERRORS: frozenset[int] = frozenset(
    {
        _ERROR_FILE_NOT_FOUND,
        _ERROR_PATH_NOT_FOUND,
        _ERROR_INVALID_NAME,
        _ERROR_DIRECTORY,
        _ERROR_CANT_ACCESS_FILE,
        _ERROR_CANT_RESOLVE_FILENAME,
    }
)
_ABSENT_ERRNOS: frozenset[int] = frozenset({errno.ENOENT, errno.ENOTDIR})
_MAX_UNOPENED_STEPS = 32
if sys.platform == "linux":
    _LOOKUP_ONLY_OPEN = os.O_PATH | os.O_DIRECTORY
else:
    _LOOKUP_ONLY_OPEN = 0

_MAX_LOGGED_PATH_CHARS = 80


class _UnknownEntryError(Exception):
    """Raised when it stays unknown whether the image holds an entry."""


class _UnstorableNameError(Exception):
    """Raised for a path holding a name no folder of the image can store."""


def _is_storable(name: str) -> bool:
    """Report whether a folder can hold a name a verbatim path keeps as written."""
    return name not in ("", ".", "..") and "/" not in name


def _stream_holder(name: str) -> str:
    """Return the file whose named data stream a name opens, empty for other names."""
    holder, _, stream = name.partition(":")
    if stream.casefold().endswith(":$data"):
        stream = stream[: -len(":$data")]
    if holder and stream and ":" not in stream:
        return holder
    return ""


def _joined(base: str, names: list[str]) -> str:
    """Append names to a host path as text, each kept whole as one name."""
    if not names:
        return base
    return os.sep.join((base.rstrip(os.sep), *names))  # noqa: PTH118


def _plain_path(path: str) -> str:
    """Return a Windows host path without the long path prefix."""
    if path.startswith("\\\\?\\UNC\\"):
        return "\\\\" + path.removeprefix("\\\\?\\UNC\\")
    return path.removeprefix("\\\\?\\")


def _within_path_limit(path: str) -> bool:
    """Report whether a host path fits 32,767 units, as its long form on Windows."""
    return is_representable_windows_path(long_path_form(path) if on_windows() else path)


def _lies_within(path: Path, root: Path) -> bool:
    """Report whether a path is at or below the root, as the host compares names."""
    depth = len(root.parts)
    return [os.path.normcase(part) for part in _plain(path).parts[:depth]] == [
        os.path.normcase(part) for part in root.parts
    ]


def _plain(path: Path) -> Path:
    """Return a host path without the long path prefix."""
    return Path(_plain_path(str(path)))


def _name_kept_path(path: str) -> Path:
    """Return a Windows host path, in the long path form where Win32 trims a name."""
    names = list(Path(path).parts[1:])
    if win32_names("\\".join(names)) == names:
        return Path(path)
    return Path(long_path_form(path))


def _windows_host_path(root: Path, names: list[str]) -> Path:
    """Return the host path of the deepest prefix Windows opens, in either spelling."""
    base = str(root)
    spelled = list(names)
    opened, respelled = 0, 0
    opened_path = base
    while True:
        high = len(spelled)
        failure: OSError | None = None
        while opened < high:
            middle = (opened + high + 1) // 2
            prefix = long_path_form(_joined(base, spelled[:middle]))
            try:
                real_prefix = os.path.realpath(prefix, strict=True)
            except OSError as error:
                high, failure = middle - 1, error
            else:
                opened, opened_path = middle, _plain_path(real_prefix)
        if failure is not None:
            if getattr(failure, "winerror", None) not in _TEXT_JOINED_WINERRORS:
                ledger.record_skip(Path(_joined(base, spelled[: opened + 1])), failure)
                raise _UnknownEntryError from failure
            stored = _collector_spelling(names[opened])
            if opened >= respelled and stored != names[opened]:
                spelled[opened] = stored
                respelled = opened + 1
                continue
        return _name_kept_path(_joined(opened_path, names[opened:]))


def _absent_unless_folder(path: Path) -> Path:
    """Return a path named as a folder, one naming a file changed to probe absent."""
    return Path(f"{path}::$INDEX_ALLOCATION") if safe_is_file(path) else path


def _collector_spelling(name: str) -> str:
    """Return the name a zip-safe collector stores a Windows name under."""
    stored = name.replace("%", _escaped("%"))
    if stored.startswith((".", " ")):
        stored = _escaped(stored[0]) + stored[1:]
    if stored.endswith((".", " ")):
        stored = stored[:-1] + _escaped(stored[-1])
    return stored


def _escaped(character: str) -> str:
    """Return the %XX form of one ASCII character."""
    return f"%{ord(character):02X}"


def _windows_name(stored: str) -> str:
    """Return the Windows name a collector stored under a name, else the name."""
    if "%" not in stored:
        return stored
    decoded = unquote(stored)
    if _is_storable(decoded) and _collector_spelling(decoded) == stored:
        return decoded
    return stored


def _spelling_map(stored: list[str]) -> dict[str, str]:
    """Map stored and unclaimed Windows names to stored names, exact before casefold."""
    spellings: dict[str, str] = {}
    for name in sorted(stored):
        spellings.setdefault(name.casefold(), name)
    spellings.update((name, name) for name in stored)
    unclaimed = [
        (windows_name, name)
        for name in sorted(stored)
        if (windows_name := _windows_name(name)).casefold() not in spellings
    ]
    for windows_name, name in unclaimed:
        spellings.setdefault(windows_name, name)
    for windows_name, name in unclaimed:
        spellings.setdefault(windows_name.casefold(), name)
    return spellings


def _link_steps(target: str) -> list[str]:
    """Split a link target into the names and parent steps a lookup takes."""
    return [step for step in target.split("/") if step and step != "."]


class _Folder:
    """A host folder a walk reached, with the names it stores once they are listed."""

    __slots__ = ("children", "name", "parent", "refused", "spellings")

    def __init__(self, name: str = "", parent: _Folder | None = None) -> None:
        self.name = name
        self.parent = parent
        self.children: dict[str, _Folder] = {}
        self.spellings: dict[str, str] | None = None
        self.refused = False

    def child(self, name: str) -> _Folder:
        """Return the folder kept for a stored name of this one."""
        if name not in self.children:
            self.children[name] = _Folder(name, self)
        return self.children[name]

    def host_path(self) -> str:
        """Return the host path of this folder."""
        names: list[str] = []
        folder = self
        while folder.parent is not None:
            names.append(folder.name)
            folder = folder.parent
        return "/" + "/".join(reversed(names))


class _PosixWalk:
    """A lookup of Windows names on a POSIX host, from the folder it holds open."""

    def __init__(self, top: _Folder, root: Path) -> None:
        self._top = top
        self._root = root
        self._folder = top
        self._held: int | None = None
        self._steps: list[str] = []

    def __enter__(self) -> _PosixWalk:
        """Return the walk, which starts at the top folder."""
        return self

    def __exit__(self, *exc_info: object) -> None:
        """Close the folder the walk holds open."""
        self._release()

    def host_path(self, names: list[str]) -> Path:
        """Find each name below the root in any case, following at most 63 links."""
        self._step_down_to_root()
        missing: list[str] = []
        pending = names[::-1]
        links_followed = 0
        while pending:
            name = pending.pop()
            if name == "..":
                if missing:
                    missing.pop()
                else:
                    self._step(self._folder.parent or self._folder, "..")
                continue
            if missing:
                missing.append(name)
                continue
            stored = self._stored_name(name)
            if stored is None:
                holder = _stream_holder(name)
                if not pending and holder and self._stored_name(holder) is not None:
                    raise _UnknownEntryError
                missing.append(name)
                continue
            target = self._link_target(stored)
            if target is None:
                if pending:
                    self._step(self._folder.child(stored), stored)
                else:
                    missing.append(stored)
                continue
            links_followed += 1
            if links_followed > _MAX_LINKS_FOLLOWED:
                # The host follows fewer links than Windows, so this path probes absent.
                return Path(_joined(str(self._root), names))
            if target.startswith("/"):
                self._release()
                self._folder = self._top
            pending.extend(reversed(_link_steps(target)))
        return Path(_joined(self._folder.host_path(), missing))

    def _step_down_to_root(self) -> None:
        """Step from the top folder down to the image root, by the names of its path."""
        for name in self._root.parts[1:]:
            self._step(self._folder.child(name), name)

    def _step(self, reached: _Folder, step: str) -> None:
        """Step to the folder a name or ".." leads to, opened once the steps add up."""
        if step == ".." and self._steps and self._steps[-1] != step:
            self._steps.pop()
        else:
            self._steps.append(step)
        self._folder = reached
        if len(self._steps) < _MAX_UNOPENED_STEPS:
            return
        if reached.refused:
            self._hold_for_lookups()
        else:
            self._opened_folder()

    def _opened_folder(self) -> int | None:
        """Hold the walk's folder open and return it, None when refused or absent."""
        try:
            opened = os.open(self._path_to("."), os.O_RDONLY, dir_fd=self._held)
        except OSError as error:
            if error.errno in _ABSENT_ERRNOS:
                self._folder.spellings = {}
            else:
                self._folder.refused = True
                self._record_refusal(self._folder.host_path(), error)
                self._hold_for_lookups()
            return None
        self._hold(opened)
        return opened

    def _hold_for_lookups(self) -> None:
        """Hold the walk's folder open for lookups alone, where the host allows it."""
        if not _LOOKUP_ONLY_OPEN:
            return
        try:
            opened = os.open(self._path_to("."), _LOOKUP_ONLY_OPEN, dir_fd=self._held)
        except OSError:
            return
        self._hold(opened)

    def _hold(self, opened: int) -> None:
        """Hold an opened folder in place of the one held before, steps counted anew."""
        self._release()
        self._held = opened

    def _release(self) -> None:
        """Close the folder held open, so steps count from the top folder again."""
        if self._held is not None:
            os.close(self._held)
            self._held = None
        self._steps.clear()

    def _path_to(self, name: str) -> str:
        """Return the path of a name in the walk's folder, from the folder held open."""
        relative = "/".join((*self._steps, name))
        return relative if self._held is not None else "/" + relative

    def _stored_name(self, name: str) -> str | None:
        """Return the stored spelling of a name, None when the folder holds none."""
        spellings = self._listing()
        if spellings is not None:
            return spellings.get(name) or spellings.get(name.casefold())
        try:
            os.lstat(self._path_to(name), dir_fd=self._held)
        except (OSError, ValueError) as error:
            raise _UnknownEntryError from error
        return name

    def _listing(self) -> dict[str, str] | None:
        """Return the names in the walk's folder, None when the host refuses them."""
        folder = self._folder
        if folder.spellings is not None or folder.refused:
            return folder.spellings
        opened = self._opened_folder()
        if opened is not None:
            try:
                with os.scandir(opened) as entries:
                    folder.spellings = _spelling_map([entry.name for entry in entries])
            except OSError as error:
                folder.refused = True
                self._record_refusal(folder.host_path(), error)
        return folder.spellings

    def _link_target(self, name: str) -> str | None:
        """Return where a link in the folder points, None for any other name."""
        try:
            return os.readlink(self._path_to(name), dir_fd=self._held)
        except OSError as error:
            if error.errno == errno.EINVAL or error.errno in _ABSENT_ERRNOS:
                return None
            self._record_refusal(_joined(self._folder.host_path(), [name]), error)
            raise _UnknownEntryError from error

    def _record_refusal(self, host_path: str, error: OSError) -> None:
        """Record a path the host refused to read, when it lies in the image."""
        path = Path(host_path)
        if _lies_within(path, self._root):
            ledger.record_skip(path, error)


class WindowsImage:
    """Resolves Windows paths to host paths and inspects files under the image root."""

    def __init__(self, image_root: Path) -> None:
        self.image_root = image_root
        self._top_folder = _Folder()

    @functools.cached_property
    def _resolved_root(self) -> Path | None:
        """Return the image root with links followed, None when the host refuses."""
        try:
            return Path(_plain_path(os.path.realpath(self.image_root)))
        except (OSError, ValueError):
            logger.debug(
                "Unresolvable image root: %.*s",
                _MAX_LOGGED_PATH_CHARS,
                self.image_root,
                exc_info=True,
            )
            return None

    def _host_path(self, windows_path: str) -> Path | None:
        """Map a Windows path to its host path in the image, None when unknown."""
        relative = image_relative_path(windows_path)
        if not relative or not is_representable_windows_path(relative):
            return None
        names = win32_names(relative)
        if names is None:
            return None
        if not all(map(_is_storable, names)):
            raise _UnstorableNameError
        root = self._resolved_root
        if root is None or not _within_path_limit(_joined(str(root), names)):
            return None
        try:
            if on_windows():
                resolved = _windows_host_path(root, names)
            else:
                with _PosixWalk(self._top_folder, root) as walk:
                    resolved = walk.host_path(names)
        except _UnknownEntryError:
            return None
        if not _lies_within(resolved, root):
            logger.warning(
                "Path leaves the image root, ignoring: %.*s",
                _MAX_LOGGED_PATH_CHARS,
                windows_path,
            )
            return None
        return (
            _absent_unless_folder(resolved)
            if opens_only_a_folder(relative)
            else resolved
        )

    def resolve(self, windows_path: str) -> Path | None:
        """Map a Windows path to the host path it names inside the image, else None."""
        try:
            return self._host_path(windows_path)
        except _UnstorableNameError:
            return None

    def resolve_file(self, windows_path: str) -> Path | None:
        """Return the host path of the regular file a Windows path names, else None."""
        resolved = self.resolve(windows_path)
        return resolved if resolved is not None and safe_is_file(resolved) else None

    def image_relative(self, host_path: Path) -> str:
        """Return a host path as the Windows path it holds in the image, else whole."""
        plain_path = _plain(host_path)
        for root in (self.image_root, self._resolved_root):
            if root is not None and _lies_within(plain_path, root):
                names = map(_windows_name, plain_path.parts[len(root.parts) :])
                return "\\".join(names) or "."
        logger.debug(
            "Path outside the image root, reported whole: %.*s",
            _MAX_LOGGED_PATH_CHARS,
            host_path,
        )
        return str(host_path)

    def exists(self, windows_path: str) -> bool | None:
        """Report whether the path names a file, None when that is unknown."""
        try:
            resolved = self._host_path(windows_path)
        except _UnstorableNameError:
            return False
        return None if resolved is None else safe_is_file(resolved)

    def directories(self, directory: Path) -> list[Path]:
        """Return the subdirectories of an image directory, links left out."""
        return list_directory(directory)[0]

    def files(self, directory: Path) -> list[Path]:
        """Return the regular files of an image directory, links left out."""
        return list_directory(directory)[1]

    def sha256(self, windows_path: str) -> str:
        """Return the hex SHA-256 digest of a regular file, empty for anything else."""
        resolved = self.resolve_file(windows_path)
        if resolved is None:
            return ""
        try:
            return sha256_of(resolved)
        except OSError:
            logger.debug(
                "SHA-256 failed for %.*s",
                _MAX_LOGGED_PATH_CHARS,
                windows_path,
                exc_info=True,
            )
            return ""
