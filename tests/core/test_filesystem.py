"""Tests for host file access: guarded probes, bounded reads and link-free listing."""

from __future__ import annotations

import contextlib
import errno
import hashlib
import os
import stat
from collections.abc import Callable
from pathlib import Path, PureWindowsPath
from types import SimpleNamespace
from typing import NoReturn

import pytest
from pyrsistencesniper.core import filesystem
from pyrsistencesniper.core.filesystem import (
    io_path,
    is_link,
    list_directory,
    long_path_form,
    read_bounded,
    safe_exists,
    safe_is_dir,
    safe_is_file,
    safe_iterdir,
    sha256_of,
)
from pyrsistencesniper.core.ledger import skipped_paths

from ..conftest import link_directory, remove_over_length_tree

_CORRUPTION_MESSAGE = "The file or directory is corrupted and unreadable"
_RECORDED_CORRUPTION = f"OSError: [Errno 22] {_CORRUPTION_MESSAGE}"

_LINK_LOOP_MESSAGE = "Too many levels of symbolic links"
_FIFO_OR_DEVICE_REFUSAL = r"^file is a FIFO or device$"

_PAYLOAD_NAME = "payload.exe"
_PAYLOAD = b"abc"
_PAYLOAD_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
_ONE_MEBIBYTE = bytes(range(256)) * 4096

_DIRECTORY_MODE = stat.S_IFDIR | 0o755
_FILE_MODE = stat.S_IFREG | 0o644
_LINK_MODE = stat.S_IFLNK | 0o777
_JUNCTION_TAG = 0xA0000003
_CLOUD_FILE_TAG = 0x9000001A
_ERROR_NOT_READY = 21
_ERROR_CANT_RESOLVE_FILENAME = 1921

_DIRECTORY_PATH_LIMIT = 248
_PAST_MAX_PATH_UNITS = 300
_UTF16_UNIT_BYTES = 2
_DRIVE_ROOT = "C:\\"
_UNC_PREFIX = "\\\\"
_LONG_PATH_PREFIX = "\\\\?\\"
_LONG_PATH_UNC_PREFIX = f"{_LONG_PATH_PREFIX}UNC\\"
_DEVICE_NAMESPACE_PREFIX = "\\\\.\\"
_EMOJI = "\U0001f600"
_LONE_SURROGATE = "\ud800"
_NAME_AT_THE_LIMIT = "d" * (_DIRECTORY_PATH_LIMIT - len(_DRIVE_ROOT))
_NAME_UNDER_THE_LIMIT = _NAME_AT_THE_LIMIT[:-1]
_EMOJI_NAME_AT_THE_LIMIT = _EMOJI + _NAME_UNDER_THE_LIMIT[1:]
_SURROGATE_NAME_AT_THE_LIMIT = _LONE_SURROGATE + _NAME_UNDER_THE_LIMIT

_Probe = Callable[[Path], bool | None]
_PROBES = [safe_is_file, safe_is_dir, safe_exists]
_NOT_A_DIRECTORY = [
    pytest.param("absent", id="missing"),
    pytest.param(_PAYLOAD_NAME, id="a file"),
]
_WINDOWS_ONLY = pytest.mark.skipif(os.name != "nt", reason="a Win32 error code")


def _corruption_error() -> OSError:
    """Build the error an FTK-mounted image raised for its legacy reparse points."""
    return OSError(errno.EINVAL, _CORRUPTION_MESSAGE)


def _windows_error(winerror: int, message: str) -> OSError:
    """Build the OSError Python raises for a Win32 error code."""
    return OSError(0, message, None, winerror)


def _utf16_length(text: str) -> int:
    """Count the UTF-16 code units Win32 measures the length of a path in."""
    return len(text.encode("utf-16-le")) // _UTF16_UNIT_BYTES


def _pretend_host(monkeypatch: pytest.MonkeyPatch, *, windows: bool) -> None:
    """Make on_windows answer as given, whatever host runs the test."""
    monkeypatch.setattr(filesystem, "on_windows", lambda: windows)


def _refuse_stat(monkeypatch: pytest.MonkeyPatch, target: Path, error: OSError) -> None:
    """Make stat fail for one path, leaving every other path readable."""
    host_stat = os.stat

    def refusing_stat(
        path: int | str | os.PathLike[str], **options: bool | int | None
    ) -> os.stat_result:
        """Raise for the refused path and stat any other as the host does."""
        if not isinstance(path, int) and Path(path) == target:
            raise error
        return host_stat(path, **options)

    monkeypatch.setattr(os, "stat", refusing_stat)


def _list_as(
    monkeypatch: pytest.MonkeyPatch, directory: Path, entries: list[SimpleNamespace]
) -> None:
    """Have scandir list one directory as the entries given, and any other as it is."""
    host_scandir = os.scandir

    def faked_scandir(path: int | str | os.PathLike[str]) -> object:
        """List the faked directory as given and any other as the host does."""
        if isinstance(path, int) or Path(path) != directory:
            return host_scandir(path)
        return contextlib.nullcontext(iter(entries))

    monkeypatch.setattr(os, "scandir", faked_scandir)


def _refuse_listing(
    monkeypatch: pytest.MonkeyPatch, directory: Path, error: OSError
) -> None:
    """Make scandir fail for one directory, leaving every other directory listable."""
    host_scandir = os.scandir

    def refusing_scandir(path: int | str | os.PathLike[str]) -> object:
        """Raise for the refused directory and list any other as the host does."""
        if isinstance(path, int) or Path(path) != directory:
            return host_scandir(path)
        raise error

    monkeypatch.setattr(os, "scandir", refusing_scandir)


def _entry(name: str, mode: int, reparse_tag: int = 0) -> SimpleNamespace:
    """Build an entry as scandir lists it, from the mode and tag of its lstat."""
    status = SimpleNamespace(st_mode=mode, st_reparse_tag=reparse_tag)
    return SimpleNamespace(
        name=name,
        stat=lambda follow_symlinks: status,
        is_symlink=lambda: stat.S_ISLNK(mode),
        is_dir=lambda follow_symlinks: stat.S_ISDIR(mode),
        is_file=lambda follow_symlinks: stat.S_ISREG(mode),
    )


def _refused_entry(name: str, error: OSError) -> SimpleNamespace:
    """Build an entry listed without its type, whose lstat fails with the error."""

    def refuse(follow_symlinks: bool = False) -> NoReturn:
        """Fail as the host failed."""
        raise error

    return SimpleNamespace(
        name=name, stat=refuse, is_symlink=refuse, is_dir=refuse, is_file=refuse
    )


def _verbatim(path: Path) -> Path:
    """Return a path in the long path form, which lets Win32 create it past MAX_PATH."""
    return Path(_LONG_PATH_PREFIX + str(path))


def _plain_tree(root: Path) -> Path:
    """Nest plain folders below the root until their path passes MAX_PATH."""
    deep = root
    while _utf16_length(str(deep)) < _PAST_MAX_PATH_UNITS:
        deep /= "d" * 40
        _verbatim(deep).mkdir()
    return deep


def _emoji_folder(root: Path) -> Path:
    """Make an emoji folder whose payload is under 248 code points and past MAX_PATH."""
    emoji_count = (_DIRECTORY_PATH_LIMIT - len(str(root))) // _utf16_length(_EMOJI)
    folder = root / (_EMOJI * emoji_count)
    if len(str(folder / _PAYLOAD_NAME)) >= _DIRECTORY_PATH_LIMIT:
        pytest.skip("the tmp root is too long for the emoji case")
    _verbatim(folder).mkdir()
    return folder


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        pytest.param(
            f"{_DRIVE_ROOT}{_NAME_AT_THE_LIMIT}",
            f"{_LONG_PATH_PREFIX}{_DRIVE_ROOT}{_NAME_AT_THE_LIMIT}",
            id="path at the length limit",
        ),
        pytest.param(
            f"{_DRIVE_ROOT}{_EMOJI_NAME_AT_THE_LIMIT}",
            f"{_LONG_PATH_PREFIX}{_DRIVE_ROOT}{_EMOJI_NAME_AT_THE_LIMIT}",
            id="emoji at the limit in UTF-16 units",
        ),
        pytest.param(
            f"{_DRIVE_ROOT}{_SURROGATE_NAME_AT_THE_LIMIT}",
            f"{_LONG_PATH_PREFIX}{_DRIVE_ROOT}{_SURROGATE_NAME_AT_THE_LIMIT}",
            id="lone surrogate at the limit",
        ),
        pytest.param(
            f"{_UNC_PREFIX}fileserver\\triage\\{_NAME_AT_THE_LIMIT}",
            f"{_LONG_PATH_UNC_PREFIX}fileserver\\triage\\{_NAME_AT_THE_LIMIT}",
            id="share past the limit",
        ),
        pytest.param(
            f"{_DEVICE_NAMESPACE_PREFIX}{_DRIVE_ROOT}{_NAME_AT_THE_LIMIT}",
            f"{_LONG_PATH_PREFIX}{_DRIVE_ROOT}{_NAME_AT_THE_LIMIT}",
            id="device namespace past the limit",
        ),
    ],
)
def test_io_path_prefixes_a_path_win32_would_report_absent(
    monkeypatch: pytest.MonkeyPatch, text: str, expected: str
) -> None:
    """Past the limit the long path form keeps Win32 from reporting a file absent."""
    _pretend_host(monkeypatch, windows=True)

    assert str(io_path(PureWindowsPath(text))) == expected


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(f"{_DRIVE_ROOT}Windows\\System32\\cmd.exe", id="short path"),
        pytest.param(
            f"{_DRIVE_ROOT}{_NAME_UNDER_THE_LIMIT}", id="one character under the limit"
        ),
        pytest.param(f"Users\\{_NAME_AT_THE_LIMIT}", id="relative path"),
        pytest.param(f"{_DRIVE_ROOT}Temp\\..\\{_NAME_AT_THE_LIMIT}", id="parent step"),
        pytest.param(
            f"{_LONG_PATH_PREFIX}{_DRIVE_ROOT}{_NAME_AT_THE_LIMIT}", id="long path form"
        ),
    ],
)
def test_io_path_leaves_a_path_win32_takes_as_written(
    monkeypatch: pytest.MonkeyPatch, text: str
) -> None:
    """A short path, a path Win32 resolves, or the long path form goes as written."""
    _pretend_host(monkeypatch, windows=True)
    path = PureWindowsPath(text)

    assert io_path(path) is path


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        pytest.param(
            f"{_DRIVE_ROOT}Windows",
            f"{_LONG_PATH_PREFIX}{_DRIVE_ROOT}Windows",
            id="drive",
        ),
        pytest.param(
            f"{_UNC_PREFIX}fileserver\\triage",
            f"{_LONG_PATH_UNC_PREFIX}fileserver\\triage",
            id="share",
        ),
        pytest.param(
            f"{_DEVICE_NAMESPACE_PREFIX}{_DRIVE_ROOT}Windows",
            f"{_LONG_PATH_PREFIX}{_DRIVE_ROOT}Windows",
            id="device namespace",
        ),
    ],
)
def test_long_path_form_prefixes_each_kind_of_full_path(
    text: str, expected: str
) -> None:
    """A drive, share or device namespace path takes its own long path prefix."""
    assert long_path_form(text) == expected


def test_io_path_is_a_no_op_off_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    """A POSIX host takes its paths as written."""
    _pretend_host(monkeypatch, windows=False)
    path = PureWindowsPath(f"{_DRIVE_ROOT}{_NAME_AT_THE_LIMIT}")

    assert io_path(path) is path


@pytest.mark.skipif(os.name != "nt", reason="only Win32 limits the length of a path")
@pytest.mark.parametrize(
    ("make_folder", "prefix"),
    [
        pytest.param(_plain_tree, "", id="drive path"),
        pytest.param(_emoji_folder, "", id="emoji past MAX_PATH in UTF-16 units"),
        pytest.param(_plain_tree, _DEVICE_NAMESPACE_PREFIX, id="device namespace"),
    ],
)
def test_file_past_max_path_is_found_read_and_listed(
    tmp_path: Path, make_folder: Callable[[Path], Path], prefix: str
) -> None:
    """Every probe and read reaches a file that plain Win32 calls report missing."""
    planted = make_folder(tmp_path)
    _verbatim(planted / _PAYLOAD_NAME).write_bytes(_PAYLOAD)
    folder = Path(prefix + str(planted))
    payload = folder / _PAYLOAD_NAME

    try:
        assert safe_exists(payload) is True
        assert safe_is_file(payload) is True
        assert safe_is_dir(folder) is True
        assert read_bounded(payload, len(_PAYLOAD)) == _PAYLOAD
        assert sha256_of(payload) == _PAYLOAD_SHA256
        assert safe_iterdir(folder) == [payload]
        assert list_directory(folder) == ([], [payload])
    finally:
        remove_over_length_tree(planted / _PAYLOAD_NAME, tmp_path)


def test_read_bounded_returns_a_file_that_fills_the_limit(tmp_path: Path) -> None:
    """A file no larger than the limit is read whole."""
    target = tmp_path / _PAYLOAD_NAME
    target.write_bytes(_PAYLOAD)

    assert read_bounded(target, len(_PAYLOAD)) == _PAYLOAD


def test_read_bounded_refuses_a_file_over_the_limit(tmp_path: Path) -> None:
    """An image names its own file sizes, so a file over the limit raises ValueError."""
    target = tmp_path / _PAYLOAD_NAME
    target.write_bytes(_PAYLOAD)
    limit = len(_PAYLOAD) - 1

    with pytest.raises(ValueError, match=rf"^file exceeds {limit} bytes$"):
        read_bounded(target, limit)


def test_read_bounded_leaves_a_missing_file_to_the_caller(tmp_path: Path) -> None:
    """Absence stays an OSError, so a caller can tell it from an oversized file."""
    with pytest.raises(FileNotFoundError):
        read_bounded(tmp_path / "absent", len(_PAYLOAD))


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="this host makes no FIFO")
def test_read_bounded_refuses_a_fifo_at_once(tmp_path: Path) -> None:
    """A FIFO without a writer raises ValueError at once and stays unread."""
    fifo = tmp_path / _PAYLOAD_NAME
    os.mkfifo(fifo)

    with pytest.raises(ValueError, match=_FIFO_OR_DEVICE_REFUSAL):
        read_bounded(fifo, len(_PAYLOAD))


@pytest.mark.skipif(os.name != "nt", reason="only Win32 maps NUL to a device")
def test_read_bounded_refuses_the_nul_device(tmp_path: Path) -> None:
    """The NUL device Win32 opens for a path named NUL raises ValueError unread."""
    with pytest.raises(ValueError, match=_FIFO_OR_DEVICE_REFUSAL):
        read_bounded(tmp_path / "NUL", len(_PAYLOAD))


def test_sha256_of_returns_the_lowercase_hex_digest(tmp_path: Path) -> None:
    """The digest is the standard lowercase hex form analysts search for."""
    target = tmp_path / _PAYLOAD_NAME
    target.write_bytes(_PAYLOAD)

    assert sha256_of(target) == _PAYLOAD_SHA256


def test_sha256_of_hashes_a_large_file_to_its_end(tmp_path: Path) -> None:
    """A file of many read buffers is hashed to its last byte."""
    target = tmp_path / _PAYLOAD_NAME
    target.write_bytes(_ONE_MEBIBYTE)

    assert sha256_of(target) == hashlib.sha256(_ONE_MEBIBYTE).hexdigest()


def test_sha256_of_leaves_a_missing_file_to_the_caller(tmp_path: Path) -> None:
    """A missing file raises FileNotFoundError and yields no digest."""
    with pytest.raises(FileNotFoundError):
        sha256_of(tmp_path / "absent")


@pytest.mark.parametrize(
    ("probe", "entry", "expected"),
    [
        (safe_is_file, _PAYLOAD_NAME, True),
        (safe_is_file, "Startup", False),
        (safe_is_file, "absent", False),
        (safe_is_dir, _PAYLOAD_NAME, False),
        (safe_is_dir, "Startup", True),
        (safe_is_dir, "absent", False),
        (safe_exists, _PAYLOAD_NAME, True),
        (safe_exists, "Startup", True),
        (safe_exists, "absent", False),
    ],
)
def test_probe_answers_for_a_readable_path(
    tmp_path: Path, probe: _Probe, entry: str, expected: bool
) -> None:
    """A path that can be looked at gets a plain answer and leaves no skip."""
    (tmp_path / _PAYLOAD_NAME).write_bytes(_PAYLOAD)
    (tmp_path / "Startup").mkdir()

    assert probe(tmp_path / entry) is expected
    assert skipped_paths() == {}


@pytest.mark.parametrize("probe", _PROBES)
@pytest.mark.parametrize("collected", [True, False], ids=["listed", "unlisted"])
def test_probe_answers_none_for_a_path_the_host_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, probe: _Probe, collected: bool
) -> None:
    """A stat the host refuses makes the probe say None and records the path."""
    target = tmp_path / "corrupt.lnk"
    if collected:
        target.write_bytes(b"")
    _refuse_stat(monkeypatch, target, _corruption_error())

    assert probe(target) is None
    assert skipped_paths() == {str(target): _RECORDED_CORRUPTION}


@pytest.mark.parametrize("probe", _PROBES)
@pytest.mark.parametrize(
    "refusal",
    [
        pytest.param(OSError(errno.EBADF, "Bad file descriptor"), id="bad descriptor"),
        pytest.param(
            _windows_error(_ERROR_NOT_READY, "The device is not ready"),
            id="unready drive",
            marks=_WINDOWS_ONLY,
        ),
    ],
)
def test_probe_answers_none_for_a_host_that_failed_to_look(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, probe: _Probe, refusal: OSError
) -> None:
    """On a bad descriptor or unready drive a probe says None and records the path."""
    target = tmp_path / _PAYLOAD_NAME
    _refuse_stat(monkeypatch, target, refusal)

    assert probe(target) is None
    assert list(skipped_paths()) == [str(target)]


@pytest.mark.parametrize("probe", _PROBES)
@pytest.mark.parametrize(
    "absence",
    [
        FileNotFoundError(errno.ENOENT, "No such file or directory"),
        NotADirectoryError(errno.ENOTDIR, "Not a directory"),
        OSError(errno.ELOOP, _LINK_LOOP_MESSAGE),
    ],
    ids=["missing", "below a file", "link loop"],
)
def test_probe_of_a_path_that_leads_nowhere_answers_false_without_a_skip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, probe: _Probe, absence: OSError
) -> None:
    """A stat that finds nothing at the path is a plain answer and records no skip."""
    target = tmp_path / _PAYLOAD_NAME / "child.dll"
    _refuse_stat(monkeypatch, target, absence)

    assert probe(target) is False
    assert skipped_paths() == {}


@pytest.mark.parametrize("probe", _PROBES)
def test_probe_of_a_name_holding_nul_answers_false(
    tmp_path: Path, probe: _Probe
) -> None:
    """A name holding NUL names no file, so the probe says False and records nothing."""
    assert probe(tmp_path / "payload\x00.exe") is False
    assert skipped_paths() == {}


@pytest.mark.skipif(os.name != "nt", reason="only Win32 refuses these characters")
def test_name_win32_refuses_is_absent_to_probes_and_listings(tmp_path: Path) -> None:
    """A name with a character Win32 refuses holds nothing, so nothing is recorded."""
    refused = tmp_path / "Start|up"

    assert safe_is_file(refused) is False
    assert safe_exists(refused) is False
    assert safe_iterdir(refused) == []
    assert list_directory(refused) == ([], [])
    assert skipped_paths() == {}


@_WINDOWS_ONLY
def test_links_win32_gave_up_resolving_hold_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Win32 stopped following the links, which leaves nothing at the path to record."""
    loop = tmp_path / "loop"
    error = _windows_error(
        _ERROR_CANT_RESOLVE_FILENAME,
        "The name of the file cannot be resolved by the system",
    )
    _refuse_stat(monkeypatch, loop, error)
    _refuse_listing(monkeypatch, loop, error)

    assert safe_exists(loop) is False
    assert safe_iterdir(loop) == []
    assert skipped_paths() == {}


@pytest.mark.skipif(os.name != "nt", reason="junctions are a Windows concept")
def test_junction_that_refuses_to_open_records_no_skip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A junction that refuses to open costs nothing: its target is read by name."""
    users = tmp_path / "Users"
    users.mkdir()
    junction = tmp_path / "Documents and Settings"
    link_directory(junction, users)
    _refuse_stat(monkeypatch, junction, _corruption_error())

    assert safe_is_dir(junction) is None
    assert skipped_paths() == {}


def test_cloud_placeholder_that_refuses_to_open_is_recorded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A placeholder holds its own content, so a refusal to open it is lost coverage."""
    placeholder = tmp_path / "Quarterly.xlsx"
    _pretend_host(monkeypatch, windows=True)
    _list_as(
        monkeypatch, tmp_path, [_entry(placeholder.name, _FILE_MODE, _CLOUD_FILE_TAG)]
    )
    _refuse_stat(monkeypatch, placeholder, _corruption_error())

    assert safe_is_file(placeholder) is None
    assert skipped_paths() == {str(placeholder): _RECORDED_CORRUPTION}


def test_entry_of_an_unlistable_folder_is_recorded_when_it_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the folder unlistable as well, nothing shows the entry is a link."""
    target = tmp_path / "corrupt.lnk"
    _pretend_host(monkeypatch, windows=True)
    _refuse_stat(monkeypatch, target, _corruption_error())
    _refuse_listing(monkeypatch, tmp_path, _corruption_error())

    assert safe_is_file(target) is None
    assert skipped_paths() == {str(target): _RECORDED_CORRUPTION}


def test_safe_iterdir_returns_entries_under_the_callers_path(tmp_path: Path) -> None:
    """A clean listing names each entry below the directory asked for, and no gap."""
    entries = [tmp_path / "a.txt", tmp_path / "b.txt"]
    for entry in entries:
        entry.write_text(entry.name)

    assert sorted(safe_iterdir(tmp_path)) == entries
    assert skipped_paths() == {}


def test_safe_iterdir_records_a_directory_the_host_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A directory the host refuses to list is recorded, as it hides what it held."""
    _refuse_listing(monkeypatch, tmp_path, _corruption_error())

    assert safe_iterdir(tmp_path) == []
    assert skipped_paths() == {str(tmp_path): _RECORDED_CORRUPTION}


@pytest.mark.parametrize("entry", _NOT_A_DIRECTORY)
def test_safe_iterdir_of_no_directory_is_empty_without_a_skip(
    tmp_path: Path, entry: str
) -> None:
    """A folder the image lacks, or a file in its place, lists no entry and no skip."""
    (tmp_path / _PAYLOAD_NAME).write_bytes(_PAYLOAD)

    assert safe_iterdir(tmp_path / entry) == []
    assert skipped_paths() == {}


@pytest.mark.parametrize(
    ("lister", "empty"),
    [(safe_iterdir, []), (list_directory, ([], []))],
    ids=["safe_iterdir", "list_directory"],
)
def test_listing_of_a_link_loop_records_no_skip(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    lister: Callable[[Path], object],
    empty: object,
) -> None:
    """A folder path that loops through links holds nothing, so nothing is recorded."""
    _refuse_listing(monkeypatch, tmp_path, OSError(errno.ELOOP, _LINK_LOOP_MESSAGE))

    assert lister(tmp_path) == empty
    assert skipped_paths() == {}


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        pytest.param(SimpleNamespace(st_mode=_LINK_MODE), True, id="symbolic link"),
        pytest.param(
            SimpleNamespace(st_mode=_DIRECTORY_MODE, st_reparse_tag=_JUNCTION_TAG),
            True,
            id="junction",
        ),
        pytest.param(
            SimpleNamespace(st_mode=_DIRECTORY_MODE, st_reparse_tag=_CLOUD_FILE_TAG),
            False,
            id="cloud file placeholder",
        ),
        pytest.param(
            SimpleNamespace(st_mode=_DIRECTORY_MODE, st_reparse_tag=0),
            False,
            id="plain directory",
        ),
        pytest.param(SimpleNamespace(st_mode=_FILE_MODE), False, id="plain file"),
    ],
)
def test_is_link_recognises_symbolic_links_and_junctions(
    status: os.stat_result, expected: bool
) -> None:
    """Both kinds of link lead wherever their author chose; nothing else does."""
    assert is_link(status) is expected


def test_is_link_holds_for_a_link_this_host_created(tmp_path: Path) -> None:
    """The lstat result of a real link passes is_link and that of its target fails."""
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"
    link_directory(link, target)

    assert is_link(link.lstat()) is True
    assert is_link(target.lstat()) is False


def test_list_directory_splits_and_sorts_without_regard_to_case(tmp_path: Path) -> None:
    """Subdirectories and files come back apart, each in a stable name order."""
    for name in ("beta", "Alpha"):
        (tmp_path / name).mkdir()
    for name in ("zeta.txt", "Eta.txt", "alpha.txt"):
        (tmp_path / name).write_text(name)

    assert list_directory(tmp_path) == (
        [tmp_path / "Alpha", tmp_path / "beta"],
        [tmp_path / "alpha.txt", tmp_path / "Eta.txt", tmp_path / "zeta.txt"],
    )


def test_list_directory_leaves_out_a_link_to_a_directory(tmp_path: Path) -> None:
    """A link points wherever the image's author chose, so a walk leaves it out."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("the analyst's own file")
    image = tmp_path / "image"
    real = image / "real"
    real.mkdir(parents=True)
    link_directory(image / "link", outside)

    assert list_directory(image) == ([real], [])


def test_list_directory_leaves_out_a_link_to_a_file(tmp_path: Path) -> None:
    """A linked file is as much the author's choice of target as a linked folder."""
    real = tmp_path / "real.txt"
    real.write_text("collected")
    try:
        (tmp_path / "link.txt").symlink_to(real)
    except (OSError, NotImplementedError):
        pytest.skip("this host lacks the right to create symbolic links")

    assert list_directory(tmp_path) == ([], [real])


def test_posix_listing_leaves_out_links_and_special_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A POSIX listing leaves out a symbolic link and a FIFO and sorts the rest."""
    _pretend_host(monkeypatch, windows=False)
    _list_as(
        monkeypatch,
        tmp_path,
        [
            _entry("initctl", stat.S_IFIFO | 0o600),
            _entry("crontab", _FILE_MODE),
            _entry("cron.weekly", _LINK_MODE),
            _entry("cron.d", _DIRECTORY_MODE),
        ],
    )

    assert list_directory(tmp_path) == ([tmp_path / "cron.d"], [tmp_path / "crontab"])


def test_windows_listing_leaves_out_a_junction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows lists a junction as a folder, and its reparse tag leaves it out."""
    _pretend_host(monkeypatch, windows=True)
    _list_as(
        monkeypatch,
        tmp_path,
        [
            _entry("Default User", _DIRECTORY_MODE, _JUNCTION_TAG),
            _entry("Default", _DIRECTORY_MODE),
        ],
    )

    assert list_directory(tmp_path) == ([tmp_path / "Default"], [])


@pytest.mark.parametrize("entry", _NOT_A_DIRECTORY)
def test_list_directory_of_no_directory_is_empty_without_a_skip(
    tmp_path: Path, entry: str
) -> None:
    """A folder the image lacks, or a file in its place, splits into two empty lists."""
    (tmp_path / _PAYLOAD_NAME).write_bytes(_PAYLOAD)

    assert list_directory(tmp_path / entry) == ([], [])
    assert skipped_paths() == {}


def test_list_directory_records_a_directory_the_host_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A directory the host refuses to list is recorded and splits into empty lists."""
    _refuse_listing(monkeypatch, tmp_path, _corruption_error())

    assert list_directory(tmp_path) == ([], [])
    assert skipped_paths() == {str(tmp_path): _RECORDED_CORRUPTION}


def test_list_directory_records_an_entry_the_host_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An entry whose lstat the host refuses, as POSIX can, is recorded and left out."""
    _pretend_host(monkeypatch, windows=False)
    refusal = PermissionError(errno.EACCES, "Permission denied")
    _list_as(
        monkeypatch,
        tmp_path,
        [_refused_entry("shadow", refusal), _entry("passwd", _FILE_MODE)],
    )

    assert list_directory(tmp_path) == ([], [tmp_path / "passwd"])
    assert skipped_paths() == {
        str(tmp_path / "shadow"): "PermissionError: [Errno 13] Permission denied"
    }
