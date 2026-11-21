"""Tests for host file access: guarded probes, bounded reads and link-free listing."""

from __future__ import annotations

import errno
import hashlib
import os
import stat
from collections.abc import Callable
from pathlib import Path, PureWindowsPath
from types import SimpleNamespace

import pytest
from pyrsistencesniper.core import filesystem
from pyrsistencesniper.core.filesystem import (
    io_path,
    is_link,
    list_directory,
    read_bounded,
    safe_exists,
    safe_is_dir,
    safe_is_file,
    safe_iterdir,
    sha256_of,
)
from pyrsistencesniper.core.ledger import skipped_paths

from ..conftest import remove_over_length_tree

# The failure that ended a whole scan of an FTK-mounted image: four legacy
# reparse points answered every probe with it. A virtual-disk driver raises it,
# so the tests inject every such error.
_CORRUPTION_MESSAGE = "The file or directory is corrupted and unreadable"
_RECORDED_CORRUPTION = f"OSError: [Errno 22] {_CORRUPTION_MESSAGE}"

_ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

_JUNCTION_TAG = 0xA0000003
_CLOUD_FILE_TAG = 0x9000001A

_Probe = Callable[[Path], bool | None]


def _corruption_error() -> OSError:
    """Build the error a mounted image raises on a path it cannot read."""
    return OSError(errno.EINVAL, _CORRUPTION_MESSAGE)


class _RefusingPath:
    """Stands in for one path whose every probe fails with a fixed error."""

    def __init__(self, error: OSError) -> None:
        self._error = error

    def _refuse(self) -> bool:
        """Fail the way the image fails, whichever probe was asked."""
        raise self._error

    is_file = is_dir = exists = iterdir = _refuse


def _refuse(monkeypatch: pytest.MonkeyPatch, target: Path, error: OSError) -> None:
    """Make every probe of one path fail, leaving all other paths readable."""
    stand_in = _RefusingPath(error)
    monkeypatch.setattr(
        filesystem, "io_path", lambda path: stand_in if path == target else path
    )


def _refuse_listing(
    monkeypatch: pytest.MonkeyPatch, directory: Path, error: OSError
) -> None:
    """Make scanning one directory fail, leaving every other directory listable."""
    scandir = os.scandir

    def refusing_scandir(path: Path) -> os.ScandirIterator[str]:
        """List any directory but the refused one."""
        if Path(path) == directory:
            raise error
        return scandir(path)

    monkeypatch.setattr(os, "scandir", refusing_scandir)


def _link_directory(link: Path, target: Path) -> None:
    """Create a directory link by whichever means this host allows, or skip."""
    try:
        link.symlink_to(target, target_is_directory=True)
    except (OSError, NotImplementedError):
        if os.name != "nt":
            pytest.skip("this host cannot create symbolic links")
        # A junction needs no privilege, unlike a symbolic link on Windows.
        import _winapi

        _winapi.CreateJunction(str(target), str(link))


def _over_limit(prefix: str) -> str:
    """Build a path string well past the length at which Win32 starts refusing."""
    return prefix + ("\\" + "d" * 40) * 8


# io_path is a pure string transformation, so PureWindowsPath exercises the
# Windows semantics on the Linux and macOS CI runners too.
@pytest.mark.parametrize(
    ("text", "expected"),
    [
        pytest.param(
            r"C:\Windows\System32\cmd.exe",
            r"C:\Windows\System32\cmd.exe",
            id="short path is left alone",
        ),
        pytest.param(
            "C:\\" + "d" * 244,
            "C:\\" + "d" * 244,
            id="one character under the limit is left alone",
        ),
        pytest.param(
            "C:\\" + "d" * 245,
            "\\\\?\\C:\\" + "d" * 245,
            id="at the limit the prefix is added",
        ),
        pytest.param(
            _over_limit("\\\\server\\share"),
            _over_limit("\\\\?\\UNC\\server\\share"),
            id="a share takes the UNC form of the prefix",
        ),
        pytest.param(
            _over_limit("relative"),
            _over_limit("relative"),
            id="a relative path cannot carry the prefix",
        ),
        pytest.param(
            _over_limit("C:") + "\\..\\payload.exe",
            _over_limit("C:") + "\\..\\payload.exe",
            id="the prefix would stop .. from being resolved",
        ),
        pytest.param(
            _over_limit("\\\\?\\C:"),
            _over_limit("\\\\?\\C:"),
            id="a prefixed path is not prefixed twice",
        ),
    ],
)
def test_io_path_prefixes_only_what_win32_would_refuse(
    monkeypatch: pytest.MonkeyPatch, text: str, expected: str
) -> None:
    """Past the limit the prefix is what keeps Win32 from reporting a file absent."""
    monkeypatch.setattr(filesystem, "on_windows", lambda: True)

    assert str(io_path(PureWindowsPath(text))) == expected  # type: ignore[arg-type]


def test_io_path_is_a_no_op_off_windows(monkeypatch: pytest.MonkeyPatch) -> None:
    """Only Win32 has the limit, and the prefix would corrupt a POSIX path."""
    monkeypatch.setattr(filesystem, "on_windows", lambda: False)
    path = PureWindowsPath(_over_limit("C:"))

    assert io_path(path) is path  # type: ignore[arg-type]


@pytest.mark.skipif(os.name != "nt", reason="only Win32 limits the length of a path")
def test_file_past_max_path_is_read_rather_than_reported_absent(tmp_path: Path) -> None:
    """Every probe and read reaches a file that plain Win32 calls report missing."""
    deep = tmp_path
    while len(str(deep)) < 300:
        deep /= "d" * 40
        Path("\\\\?\\" + str(deep)).mkdir()
    payload = deep / "payload.exe"
    Path("\\\\?\\" + str(payload)).write_bytes(b"abc")

    try:
        assert safe_exists(payload) is True
        assert safe_is_file(payload) is True
        assert safe_is_dir(deep) is True
        assert read_bounded(payload, 3) == b"abc"
        assert sha256_of(payload) == _ABC_SHA256
        assert safe_iterdir(deep) == [payload]
        assert list_directory(deep) == ([], [payload])
    finally:
        remove_over_length_tree(payload, tmp_path)


def test_read_bounded_returns_a_file_that_fills_the_limit(tmp_path: Path) -> None:
    """A file no larger than the limit is read whole."""
    target = tmp_path / "small.bin"
    target.write_bytes(b"12345678")

    assert read_bounded(target, 8) == b"12345678"


def test_read_bounded_refuses_a_file_over_the_limit(tmp_path: Path) -> None:
    """An image names its own file sizes, so an oversized file is never read whole."""
    target = tmp_path / "large.bin"
    target.write_bytes(b"123456789")

    with pytest.raises(ValueError, match=r"^file exceeds 8 bytes$"):
        read_bounded(target, 8)


def test_read_bounded_leaves_a_missing_file_to_the_caller(tmp_path: Path) -> None:
    """Absence stays an OSError, so a caller can tell it from an oversized file."""
    with pytest.raises(FileNotFoundError):
        read_bounded(tmp_path / "absent.bin", 8)


def test_sha256_of_a_known_file(tmp_path: Path) -> None:
    """The digest is the standard lowercase hex form analysts search for."""
    target = tmp_path / "payload.exe"
    target.write_bytes(b"abc")

    assert sha256_of(target) == _ABC_SHA256


def test_sha256_of_covers_a_file_longer_than_one_read(tmp_path: Path) -> None:
    """A file longer than one read chunk is hashed to its end."""
    content = bytes(range(256)) * 600
    target = tmp_path / "large.bin"
    target.write_bytes(content)

    assert sha256_of(target) == hashlib.sha256(content).hexdigest()


def test_sha256_of_leaves_a_missing_file_to_the_caller(tmp_path: Path) -> None:
    """A missing file raises FileNotFoundError and yields no digest."""
    with pytest.raises(FileNotFoundError):
        sha256_of(tmp_path / "absent.exe")


@pytest.mark.parametrize(
    ("probe", "entry", "expected"),
    [
        (safe_is_file, "payload.exe", True),
        (safe_is_file, "Startup", False),
        (safe_is_file, "absent", False),
        (safe_is_dir, "payload.exe", False),
        (safe_is_dir, "Startup", True),
        (safe_is_dir, "absent", False),
        (safe_exists, "payload.exe", True),
        (safe_exists, "Startup", True),
        (safe_exists, "absent", False),
    ],
)
def test_probe_answers_for_a_readable_path(
    tmp_path: Path, probe: _Probe, entry: str, expected: bool
) -> None:
    """A path that can be looked at gets a plain answer and leaves no skip."""
    (tmp_path / "payload.exe").write_bytes(b"persistence")
    (tmp_path / "Startup").mkdir()

    assert probe(tmp_path / entry) is expected
    assert skipped_paths() == {}


@pytest.mark.parametrize("probe", [safe_is_file, safe_is_dir, safe_exists])
@pytest.mark.parametrize("collected", [True, False], ids=["listed", "unlisted"])
def test_probe_answers_none_for_a_path_it_cannot_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, probe: _Probe, collected: bool
) -> None:
    """An unreadable path answers None and is recorded."""
    target = tmp_path / "corrupt.lnk"
    if collected:
        target.write_bytes(b"")
    _refuse(monkeypatch, target, _corruption_error())

    assert probe(target) is None
    assert skipped_paths() == {str(target): _RECORDED_CORRUPTION}


@pytest.mark.parametrize(
    "absence",
    [
        FileNotFoundError(errno.ENOENT, "not found"),
        NotADirectoryError(errno.ENOTDIR, "not a directory"),
    ],
    ids=["missing", "below a file"],
)
def test_probe_that_fails_on_absence_records_no_skip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, absence: OSError
) -> None:
    """A probe that fails because the path is absent records no skip."""
    target = tmp_path / "payload.exe" / "child.dll"
    _refuse(monkeypatch, target, absence)

    assert safe_is_file(target) is None
    assert skipped_paths() == {}


@pytest.mark.skipif(os.name != "nt", reason="reparse points are a Windows concept")
def test_reparse_point_that_will_not_open_records_no_skip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A junction that will not open costs nothing: its target is read by name."""
    (tmp_path / "Users").mkdir()
    junction = tmp_path / "Documents and Settings"
    _link_directory(junction, tmp_path / "Users")
    _refuse(monkeypatch, junction, _corruption_error())

    assert safe_is_dir(junction) is None
    assert skipped_paths() == {}


def test_unreadable_parent_does_not_excuse_an_unreadable_entry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the parent unreadable too, nothing shows the entry is a reparse point."""
    target = tmp_path / "corrupt.lnk"
    monkeypatch.setattr(filesystem, "on_windows", lambda: True)
    _refuse(monkeypatch, target, _corruption_error())
    _refuse_listing(monkeypatch, tmp_path, _corruption_error())

    assert safe_is_file(target) is None
    assert skipped_paths() == {str(target): _RECORDED_CORRUPTION}


def test_safe_iterdir_returns_entries_under_the_callers_path(tmp_path: Path) -> None:
    """A clean listing names each entry below the directory asked for, and no gap."""
    (tmp_path / "a.txt").write_text("a")
    (tmp_path / "b.txt").write_text("b")

    assert sorted(safe_iterdir(tmp_path)) == [tmp_path / "a.txt", tmp_path / "b.txt"]
    assert skipped_paths() == {}


def test_safe_iterdir_records_a_directory_it_cannot_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A directory that will not enumerate hides whatever it held, and says so."""
    _refuse(monkeypatch, tmp_path, _corruption_error())

    assert safe_iterdir(tmp_path) == []
    assert skipped_paths() == {str(tmp_path): _RECORDED_CORRUPTION}


@pytest.mark.parametrize("entry", ["absent", "payload.exe"], ids=["missing", "a file"])
def test_safe_iterdir_of_no_directory_is_empty_without_a_skip(
    tmp_path: Path, entry: str
) -> None:
    """A directory the image never had is an absence the report should not carry."""
    (tmp_path / "payload.exe").write_bytes(b"persistence")

    assert safe_iterdir(tmp_path / entry) == []
    assert skipped_paths() == {}


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        pytest.param(
            SimpleNamespace(st_mode=stat.S_IFLNK | 0o777), True, id="symbolic link"
        ),
        pytest.param(
            SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_reparse_tag=_JUNCTION_TAG),
            True,
            id="junction",
        ),
        pytest.param(
            SimpleNamespace(
                st_mode=stat.S_IFDIR | 0o755, st_reparse_tag=_CLOUD_FILE_TAG
            ),
            False,
            id="reparse point that is not a link",
        ),
        pytest.param(
            SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_reparse_tag=0),
            False,
            id="plain directory",
        ),
        pytest.param(
            SimpleNamespace(st_mode=stat.S_IFREG | 0o644), False, id="plain file"
        ),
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
    _link_directory(link, target)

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
    """A link points wherever the image's author chose, so a walk never follows it."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("the analyst's own file")
    image = tmp_path / "image"
    (image / "real").mkdir(parents=True)
    _link_directory(image / "link", outside)

    assert list_directory(image) == ([image / "real"], [])


def test_list_directory_leaves_out_a_link_to_a_file(tmp_path: Path) -> None:
    """A linked file is as much the author's choice of target as a linked folder."""
    (tmp_path / "real.txt").write_text("collected")
    try:
        (tmp_path / "link.txt").symlink_to(tmp_path / "real.txt")
    except (OSError, NotImplementedError):
        pytest.skip("this host cannot create symbolic links")

    assert list_directory(tmp_path) == ([], [tmp_path / "real.txt"])


@pytest.mark.parametrize("entry", ["absent", "payload.exe"], ids=["missing", "a file"])
def test_list_directory_of_no_directory_is_empty_without_a_skip(
    tmp_path: Path, entry: str
) -> None:
    """A directory the image never had lists as empty and records no skip."""
    (tmp_path / "payload.exe").write_bytes(b"persistence")

    assert list_directory(tmp_path / entry) == ([], [])
    assert skipped_paths() == {}


def test_list_directory_records_a_directory_it_cannot_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A walk that cannot enter a directory records the gap."""
    _refuse_listing(monkeypatch, tmp_path, _corruption_error())

    assert list_directory(tmp_path) == ([], [])
    assert skipped_paths() == {str(tmp_path): _RECORDED_CORRUPTION}
