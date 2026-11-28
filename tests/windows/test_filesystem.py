"""Tests for WindowsImage: path resolution, containment, listing and hashing."""

from __future__ import annotations

import contextlib
import errno
import hashlib
import os
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.windows import filesystem as filesystem_module
from pyrsistencesniper.windows.filesystem import WindowsImage

from ..conftest import link_directory, remove_over_length_tree

_ON_WINDOWS = os.name == "nt"
_NEEDS_POSIX_HOST = pytest.mark.skipif(
    _ON_WINDOWS, reason="Windows opens image paths itself"
)
_NEEDS_POSIX_USER = pytest.mark.skipif(
    _ON_WINDOWS or os.geteuid() == 0, reason="needs a POSIX user without root"
)
_NEEDS_WINDOWS_HOST = pytest.mark.skipif(
    not _ON_WINDOWS, reason="Windows opens image paths only there"
)
_NEEDS_COLONS_IN_NAMES = pytest.mark.skipif(
    _ON_WINDOWS, reason="NTFS holds no colon in a name"
)

_CMD_PARTS = ("Windows", "System32", "cmd.exe")
_CMD = r"C:\Windows\System32\cmd.exe"
_CORRUPT_DLL = r"C:\Windows\corrupt.dll"
_NOTES_STREAM = r"C:\Windows\System32\notes.txt:evil.exe"
_PE_CONTENT = b"MZ"
_ERROR_FILE_CORRUPT = 1392
_ERROR_CANT_ACCESS_FILE = 1920
_WINDOWS_PATH_LIMIT = 32_767
_NTFS_NAME_LIMIT = 255
_MAX_PATH = 260
_LINKS_WINDOWS_FOLLOWS = 63
_LONG_PATH_PREFIX = "\\\\?\\"
_TRAVERSE_ONLY_MODE = 0o311
_RESOLVE_SECONDS_ALLOWED = 1.0
_LINKED_RESOLVE_SECONDS_ALLOWED = 2.0
_DEEP_FOLDER = "a"
_DEEP_TREE_DEPTH = 2_000
_LINKED_TREE_DEPTH = 1_500
_CHAINED_LINKS = 10
_PAYLOAD = "payload.exe"


def _plant_cmd(root: Path) -> Path:
    """Write cmd.exe where Windows keeps it below an image root and return its path."""
    cmd = root.joinpath(*_CMD_PARTS)
    cmd.parent.mkdir(parents=True)
    cmd.write_bytes(_PE_CONTENT)
    return cmd


def _plant_corrupt_dll(root: Path) -> Path:
    """Write the DLL whose entry a test has the host refuse, and return its path."""
    corrupt = root / "Windows" / "corrupt.dll"
    corrupt.parent.mkdir()
    corrupt.write_bytes(_PE_CONTENT)
    return corrupt


def _plant_notes(root: Path) -> Path:
    """Write the text file whose named stream a test reads, and return its path."""
    notes = root / "Windows" / "System32" / "notes.txt"
    notes.parent.mkdir(parents=True)
    notes.write_bytes(b"notes")
    return notes


def _as_written(path: Path) -> Path:
    """Return the form of a path whose trailing spaces and periods the host keeps."""
    return Path(_LONG_PATH_PREFIX + str(path)) if _ON_WINDOWS else path


def _plain(path: Path) -> Path:
    """Return a host path without the long path prefix a Windows host gives it."""
    return Path(str(path).removeprefix(_LONG_PATH_PREFIX))


def _link_each_other(first: Path, second: Path) -> None:
    """Make two folders link to each other; a junction needs an existing target."""
    second.mkdir(parents=True)
    link_directory(first, second)
    second.rmdir()
    link_directory(second, first)


def _link_chain(root: Path, length: int) -> str:
    """Chain links to a folder with payload.exe and return the first one's name."""
    target = root / "target"
    target.mkdir(parents=True)
    (target / _PAYLOAD).write_bytes(_PE_CONTENT)
    for index in reversed(range(length)):
        link = root / f"link{index}"
        link_directory(link, target)
        target = link
    return target.name


def _moved_to(folder: int, name: str) -> int:
    """Open the folder a name leads to from an open folder, and close the open one."""
    opened = os.open(name, os.O_RDONLY, dir_fd=folder)
    os.close(folder)
    return opened


def _write_at(folder: int, name: str, content: bytes) -> None:
    """Write a new file into an open folder."""
    handle = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, dir_fd=folder)
    try:
        os.write(handle, content)
    finally:
        os.close(handle)


@contextlib.contextmanager
def _deep_tree(root: Path, depth: int) -> Iterator[int]:
    """Chain folders named a below a root, yield the deepest open, then remove them."""
    folder = os.open(root, os.O_RDONLY)
    made = 0
    try:
        for _ in range(depth):
            os.mkdir(_DEEP_FOLDER, dir_fd=folder)
            folder = _moved_to(folder, _DEEP_FOLDER)
            made += 1
        yield folder
    finally:
        with os.scandir(folder) as entries:
            planted = [entry.name for entry in entries]
        for name in planted:
            os.unlink(name, dir_fd=folder)
        for _ in range(made):
            folder = _moved_to(folder, os.pardir)
            os.rmdir(_DEEP_FOLDER, dir_fd=folder)
        os.close(folder)


def _refuse_to_resolve(
    monkeypatch: pytest.MonkeyPatch, refused: Path, winerror: int
) -> None:
    """Have the host refuse to resolve one path, failing with a Windows error code."""
    host_realpath = os.path.realpath

    def realpath(path: str | os.PathLike[str], *, strict: bool = False) -> str:
        """Raise for the refused path, with or without the prefix; resolve the rest."""
        if Path(os.fspath(path).removeprefix(_LONG_PATH_PREFIX)) == refused:
            raise OSError(
                None, "The host refused to open the entry", os.fspath(path), winerror
            )
        return host_realpath(path, strict=strict)

    monkeypatch.setattr(os.path, "realpath", realpath)


def _refuse_to_read_link(monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    """Have the host fail to read one entry of a folder, as a corrupt entry fails."""
    host_readlink = os.readlink

    def readlink(path: str, *, dir_fd: int | None = None) -> str:
        """Fail for the entry of that name and read any other one as the host does."""
        if Path(path).name == name:
            raise OSError(errno.EIO, os.strerror(errno.EIO), path)
        return host_readlink(path, dir_fd=dir_fd)

    monkeypatch.setattr(os, "readlink", readlink)


def _refuse_to_list(monkeypatch: pytest.MonkeyPatch, refused: Path) -> None:
    """Have the host refuse to list one folder while it still opens what it holds."""
    host_scandir = os.scandir
    refused_inode = refused.stat().st_ino

    def scandir(path: int | str) -> Iterator[os.DirEntry[str]]:
        """Refuse the listing of that folder and list any other one as the host does."""
        if isinstance(path, int) and os.fstat(path).st_ino == refused_inode:
            raise PermissionError(errno.EACCES, os.strerror(errno.EACCES))
        return host_scandir(path)

    monkeypatch.setattr(os, "scandir", scandir)


@pytest.mark.parametrize(
    "windows_path",
    [
        pytest.param(r"C:\Windows\System32\config\SOFTWARE", id="drive_letter"),
        pytest.param(r"Windows\System32\config\SOFTWARE", id="no_drive_letter"),
        pytest.param(r"\Windows\System32\config\SOFTWARE", id="leading_backslash"),
        pytest.param("C:/Windows/System32/config/SOFTWARE", id="forward_slashes"),
        pytest.param(r"\\?\C:\Windows\System32\config\SOFTWARE", id="long_path_prefix"),
        pytest.param(r"\??\C:\Windows\System32\config\SOFTWARE", id="nt_object_prefix"),
        pytest.param('"C:\\Windows\\System32\\config\\SOFTWARE"', id="quoted"),
    ],
)
def test_resolve_maps_every_spelling_onto_the_image_root(
    tmp_path: Path, windows_path: str
) -> None:
    """Each way a value spells one file lands on the same host path under the root."""
    expected = tmp_path.resolve() / "Windows" / "System32" / "config" / "SOFTWARE"

    assert WindowsImage(tmp_path).resolve(windows_path) == expected


@pytest.mark.parametrize(
    "windows_path",
    [
        pytest.param("", id="empty"),
        pytest.param("   ", id="whitespace"),
        pytest.param("C:\\", id="bare_drive"),
        pytest.param(r"\\server\share\file.txt", id="network_share"),
        pytest.param("C:\\evil\x00payload.exe", id="embedded_nul"),
        pytest.param(
            "C:\\" + "A" * (_WINDOWS_PATH_LIMIT + 1),
            id="longer_than_any_windows_path",
        ),
        pytest.param(
            "C:\\Windows\\" + "A" * (_NTFS_NAME_LIMIT + 1),
            id="component_over_the_ntfs_limit",
        ),
        pytest.param("..", id="parent_of_the_root"),
        pytest.param(r"..\..\..\etc\passwd", id="leading_traversal"),
        pytest.param(r"Windows\..\..\etc\passwd", id="embedded_traversal"),
    ],
)
def test_resolve_refuses_a_path_naming_nothing_in_the_image(
    tmp_path: Path, windows_path: str
) -> None:
    """A path that names nothing inside the image resolves to None."""
    (tmp_path / "Windows").mkdir()
    image = WindowsImage(tmp_path)

    assert image.resolve(windows_path) is None
    assert image.exists(windows_path) is None
    assert image.sha256(windows_path) == ""


@pytest.mark.parametrize(
    ("windows_path", "names"),
    [
        pytest.param(
            r"C:\Windows.\System32.\cmd.exe", _CMD_PARTS, id="period_after_a_folder"
        ),
        pytest.param(
            r"C:\Windows .\System32\cmd.exe",
            ("Windows ", "System32", "cmd.exe"),
            id="period_after_a_space",
        ),
        pytest.param(
            r"C:\Windows..\System32\cmd.exe",
            ("Windows..", "System32", "cmd.exe"),
            id="two_periods_after_a_folder",
        ),
        pytest.param(
            r"C:\Windows \System32\cmd.exe",
            ("Windows ", "System32", "cmd.exe"),
            id="space_after_a_folder",
        ),
        pytest.param(
            r"C:\Windows\System32\cmd.exe. . .",
            _CMD_PARTS,
            id="periods_and_spaces_after_the_last_name",
        ),
        pytest.param(
            r"C:\Windows\System32\...",
            ("Windows", "System32"),
            id="last_name_of_periods",
        ),
        pytest.param(
            "C:\\Windows \\", ("Windows ",), id="space_before_a_closing_separator"
        ),
        pytest.param(
            r"C:\Windows\System32\cmd.exe::$DATA. ",
            _CMD_PARTS,
            id="unnamed_data_stream_of_the_last_name",
        ),
        pytest.param(
            r"C:\Windows::$INDEX_ALLOCATION\System32\cmd.exe",
            _CMD_PARTS,
            id="index_of_a_folder",
        ),
        pytest.param(
            r"C:\Windows:$I30:$index_allocation\System32\cmd.exe",
            _CMD_PARTS,
            id="named_index_of_a_folder",
        ),
        pytest.param(
            r"C:\Windows\System32::$INDEX_ALLOCATION",
            ("Windows", "System32"),
            id="index_of_the_last_folder",
        ),
        pytest.param(
            r"C:\Windows\System32\::$DATA",
            ("Windows", "System32", "::$DATA"),
            id="stream_without_a_name_before_it",
        ),
    ],
)
def test_resolve_trims_each_name_as_win32_does(
    tmp_path: Path, windows_path: str, names: tuple[str, ...]
) -> None:
    """Each name loses the periods, spaces and own stream Win32 drops before opening."""
    root = tmp_path.resolve()

    resolved = WindowsImage(root).resolve(windows_path)

    assert resolved is not None
    assert _plain(resolved).parts[len(root.parts) :] == names


@pytest.mark.parametrize(
    ("windows_path", "expected"),
    [
        pytest.param(r"C:\Windows\System32\cmd.exe.", True, id="period_after_the_file"),
        pytest.param(
            r"C:\Windows\System32\cmd.exe..", True, id="two_periods_after_the_file"
        ),
        pytest.param(
            r"C:\Windows\System32\cmd.exe. . .",
            True,
            id="periods_and_spaces_after_the_file",
        ),
        pytest.param(r"C:\Windows.\System32\cmd.exe", True, id="period_after_windows"),
        pytest.param(r"C:\Windows\System32.\cmd.exe", True, id="period_after_system32"),
        pytest.param(
            r"C:\Windows \System32\cmd.exe", False, id="mock_folder_with_a_space"
        ),
        pytest.param(
            r"C:\Windows..\System32\cmd.exe", False, id="mock_folder_with_two_periods"
        ),
        pytest.param(
            r"C:\Windows\System32\cmd.exe\evil.dll", False, id="name_below_a_file"
        ),
        pytest.param(
            r"C:\Windows\System32\cmd.exe::$DATA", True, id="unnamed_data_stream"
        ),
        pytest.param(
            r"C:\Windows\System32\cmd.exe::$data",
            True,
            id="unnamed_data_stream_in_lower_case",
        ),
        pytest.param(
            r"C:\Windows::$INDEX_ALLOCATION\System32\cmd.exe",
            True,
            id="index_of_a_folder_on_the_way",
        ),
        pytest.param(
            r"C:\Windows\System32\cmd.exe:", False, id="separator_without_a_stream"
        ),
        pytest.param(
            r"C:\Windows\System32\C:cmd.exe", False, id="drive_before_the_last_name"
        ),
        pytest.param(r"C:\Windows\C:\cmd.exe", False, id="drive_as_a_folder_name"),
        pytest.param(
            r"C:\Windows\System32\cmd.exe.::$DATA",
            False,
            id="period_before_the_unnamed_data_stream",
        ),
        pytest.param(
            r"C:\Windows\System32\cmd.exe ::$DATA",
            False,
            id="space_before_the_unnamed_data_stream",
        ),
        pytest.param(
            r"C:\Windows.::$INDEX_ALLOCATION\System32\cmd.exe",
            False,
            id="period_before_the_index_of_a_folder",
        ),
        pytest.param(
            "C:\\Windows\\System32\\cmd.exe \\",
            False,
            id="space_before_a_closing_separator_of_the_file",
        ),
        pytest.param(
            r"C:\Windows\..::$INDEX_ALLOCATION\Windows\System32\cmd.exe",
            False,
            id="index_of_a_parent_step",
        ),
        pytest.param(
            r"C:\Windows\.::$INDEX_ALLOCATION\System32\cmd.exe",
            False,
            id="index_of_a_current_folder_step",
        ),
        pytest.param(
            r"C:\Windows\..:$I30:$INDEX_ALLOCATION\Windows\System32\cmd.exe",
            False,
            id="named_index_of_a_parent_step",
        ),
        pytest.param(
            r"C:\..\Windows\System32\cmd.exe", True, id="parent_step_at_the_root"
        ),
        pytest.param(
            r"C:\Windows\System32\cmd.exe\.", True, id="current_folder_step_after_it"
        ),
        pytest.param(r"\\?\C:\Windows\System32\cmd.exe", True, id="long_path_prefix"),
        pytest.param(
            r"\\?\C:\Windows\System32\cmd.exe::$DATA",
            True,
            id="unnamed_data_stream_behind_a_long_path_prefix",
        ),
        pytest.param(
            r"\\?\C:\Windows\System32\cmd.exe.",
            False,
            id="period_kept_behind_a_long_path_prefix",
        ),
        pytest.param(
            "\\\\?\\C:\\Windows\\System32\\cmd.exe ",
            False,
            id="space_kept_behind_a_long_path_prefix",
        ),
        pytest.param(
            r"\??\C:\Windows\System32\cmd.exe.",
            False,
            id="period_kept_behind_an_nt_object_prefix",
        ),
        pytest.param(
            r"\\?\C:\Windows\System32.\cmd.exe",
            False,
            id="folder_period_kept_behind_a_long_path_prefix",
        ),
        pytest.param(
            r"\\?\C:\Windows\..\Windows\System32\cmd.exe",
            False,
            id="parent_step_kept_behind_a_long_path_prefix",
        ),
        pytest.param(
            r"\\?\C:\Windows\.\System32\cmd.exe",
            False,
            id="current_folder_step_kept_behind_a_long_path_prefix",
        ),
        pytest.param(
            r"\\?\C:\Windows\System32\\cmd.exe",
            False,
            id="empty_name_kept_behind_a_long_path_prefix",
        ),
        pytest.param(
            r"\\?\C:\Windows\System32/cmd.exe",
            False,
            id="slash_kept_behind_a_long_path_prefix",
        ),
        pytest.param(
            r"\\.\C:\Windows\System32\cmd.exe.",
            True,
            id="period_after_the_file_behind_a_device_prefix",
        ),
        pytest.param(
            "//?/C:/Windows/../Windows/System32/cmd.exe.",
            True,
            id="slashed_prefix_settled_as_a_device_prefix",
        ),
    ],
)
def test_exists_answers_for_the_file_windows_opens(
    tmp_path: Path, windows_path: str, expected: bool
) -> None:
    """A value finds the planted cmd.exe exactly when Win32 opens it for that value."""
    _plant_cmd(tmp_path)

    assert WindowsImage(tmp_path).exists(windows_path) is expected


@pytest.mark.parametrize(
    "windows_path",
    [
        pytest.param(r"C:\Windows\System32\cmd.exe::$INDEX_ALLOCATION", id="index"),
        pytest.param(
            r"C:\Windows\System32\cmd.exe:$I30:$INDEX_ALLOCATION", id="named_index"
        ),
        pytest.param("C:\\Windows\\System32\\cmd.exe\\", id="closing_separator"),
        pytest.param(r"C:\Windows\System32\cmd.exe\...", id="last_name_of_periods"),
        pytest.param(
            "C:\\Windows\\System32\\cmd.exe\\. \\.",
            id="period_and_space_before_a_current_folder_step",
        ),
        pytest.param(
            "C:\\Windows\\System32\\cmd.exe\\ \\.",
            id="space_before_a_current_folder_step",
        ),
        pytest.param("C:\\Windows\\System32\\cmd.exe\\ ..", id="space_and_two_periods"),
        pytest.param(
            "\\\\?\\C:\\Windows\\System32\\cmd.exe\\",
            id="closing_separator_behind_a_long_path_prefix",
        ),
    ],
)
def test_a_file_named_as_a_folder_is_absent(tmp_path: Path, windows_path: str) -> None:
    """A file named as a folder, by a trimmed last name or a closing, answers absent."""
    _plant_cmd(tmp_path)
    image = WindowsImage(tmp_path)

    assert image.exists(windows_path) is False
    assert image.sha256(windows_path) == ""


@pytest.mark.parametrize(
    "windows_path",
    [
        pytest.param(r"C:\Windows\System32::$INDEX_ALLOCATION", id="index"),
        pytest.param("C:\\Windows\\System32\\", id="closing_separator"),
    ],
)
def test_a_folder_named_as_a_folder_lists_its_files(
    tmp_path: Path, windows_path: str
) -> None:
    """A folder named with its index or a closing separator lists the files it holds."""
    cmd = _plant_cmd(tmp_path)
    image = WindowsImage(tmp_path)

    folder = image.resolve(windows_path)

    assert folder is not None
    assert [file.name for file in image.files(folder)] == [cmd.name]


def test_index_of_a_parent_step_at_the_root_answers_absent_quietly(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A parent step written with a folder index stays a name and leaves no warning."""
    (tmp_path / "secret.txt").write_bytes(b"notes")

    assert (
        WindowsImage(tmp_path).exists(r"C:\..::$INDEX_ALLOCATION\secret.txt") is False
    )
    assert "Path leaves the image root" not in caplog.text


def test_a_file_named_with_a_period_before_its_stream_is_read(tmp_path: Path) -> None:
    """A planted cmd.exe. beside cmd.exe is the file its data stream value reads."""
    root = tmp_path.resolve()
    cmd = _plant_cmd(root)
    content = b"MZ from the mock file"
    _as_written(cmd.with_name("cmd.exe.")).write_bytes(content)

    digest = WindowsImage(root).sha256(r"C:\Windows\System32\cmd.exe.::$DATA")

    assert digest == hashlib.sha256(content).hexdigest()


def test_a_folder_named_with_a_period_lists_its_own_files(tmp_path: Path) -> None:
    """A planted Startup. folder beside Startup is the folder its index value opens."""
    root = tmp_path.resolve()
    genuine = root / "Users" / "alice" / "Startup"
    genuine.mkdir(parents=True)
    (genuine / "genuine.lnk").write_bytes(b"notes")
    planted = _as_written(genuine.with_name("Startup."))
    planted.mkdir()
    (planted / "planted.lnk").write_bytes(b"notes")
    image = WindowsImage(root)

    folder = image.resolve(r"C:\Users\alice\Startup.::$INDEX_ALLOCATION")

    assert folder is not None
    files = image.files(folder)
    assert [file.name for file in files] == ["planted.lnk"]
    assert image.image_relative(files[0]) == r"Users\alice\Startup.\planted.lnk"


def test_resolve_file_names_only_a_regular_file(tmp_path: Path) -> None:
    """resolve_file returns a planted file and None for a folder or a missing path."""
    root = tmp_path.resolve()
    cmd = _plant_cmd(root)
    image = WindowsImage(root)

    assert image.resolve_file(_CMD) == cmd
    assert image.resolve_file(r"C:\Windows\System32") is None
    assert image.resolve_file(r"C:\Windows\Missing.exe") is None


def test_a_mock_folder_the_image_holds_is_told_from_the_genuine_one(
    tmp_path: Path,
) -> None:
    """A value through the mock Windows folder reads its file, the real one its own."""
    root = tmp_path.resolve()
    _plant_cmd(root)
    mock_folder = root / "Windows " / "System32"
    mock_cmd = mock_folder / "cmd.exe"
    content = b"MZ from the mock folder"
    _as_written(mock_folder).mkdir(parents=True)
    _as_written(mock_cmd).write_bytes(content)
    image = WindowsImage(root)
    try:
        assert image.sha256(r"C:\Windows \System32\cmd.exe") == (
            hashlib.sha256(content).hexdigest()
        )
        assert image.sha256(_CMD) == hashlib.sha256(_PE_CONTENT).hexdigest()
    finally:
        _as_written(mock_cmd).unlink()
        _as_written(mock_folder).rmdir()
        _as_written(mock_folder.parent).rmdir()


def test_resolve_settles_parent_steps_on_the_path_text(tmp_path: Path) -> None:
    """A ".." removes the component before it without that component existing."""
    cmd = _plant_cmd(tmp_path)

    resolved = WindowsImage(tmp_path).resolve(
        r"C:\Missing\Folder\..\..\Windows\Temp\..\System32\cmd.exe"
    )

    assert resolved == cmd.resolve()


def test_resolve_settles_a_parent_step_after_a_link_on_the_path_text(
    tmp_path: Path,
) -> None:
    """A ".." after a link returns to the link's own folder, inside the image."""
    root = tmp_path / "image"
    cmd = _plant_cmd(root)
    outside = tmp_path / "outside" / "nested"
    outside.mkdir(parents=True)
    link_directory(root / "escape", outside)

    resolved = WindowsImage(root).resolve(r"escape\..\Windows\System32\cmd.exe")

    assert resolved == cmd.resolve()


def test_resolve_refuses_a_link_that_leaves_the_image(tmp_path: Path) -> None:
    """A link pointing outside the image yields nothing, for the link and below it."""
    root = tmp_path / "image"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("host file", encoding="utf-8")
    link_directory(root / "escape", outside)
    image = WindowsImage(root)
    through_link = r"escape\secret.txt"

    assert image.resolve("escape") is None
    assert image.resolve(through_link) is None
    assert image.exists(through_link) is None
    assert image.sha256(through_link) == ""


def test_resolve_follows_a_link_that_stays_inside_the_image(tmp_path: Path) -> None:
    """A link onto another folder of the image resolves to the file it reaches."""
    root = tmp_path / "image"
    cmd = _plant_cmd(root)
    link_directory(root / "Sysnative", cmd.parent)

    assert WindowsImage(root).resolve(r"C:\Sysnative\cmd.exe") == cmd.resolve()


def test_a_path_through_a_link_loop_is_absent(tmp_path: Path) -> None:
    """A path through two links naming each other is absent, on every Python version."""
    root = tmp_path / "image"
    _link_each_other(root / "first", root / "second")
    image = WindowsImage(root)
    through_loop = rf"C:\first\{_PAYLOAD}"

    assert image.exists(r"C:\first") is False
    assert image.exists(through_loop) is False
    assert image.sha256(through_loop) == ""


@pytest.mark.parametrize(
    ("length", "found"),
    [
        pytest.param(_LINKS_WINDOWS_FOLLOWS, True, id="as_many_as_windows_follows"),
        pytest.param(_LINKS_WINDOWS_FOLLOWS + 1, False, id="one_more"),
        pytest.param(
            sys.getrecursionlimit(),
            False,
            id="as_many_as_python_recurses",
            marks=pytest.mark.skipif(
                _ON_WINDOWS, reason="a Windows host follows links in its kernel"
            ),
        ),
    ],
)
def test_a_link_chain_is_followed_as_far_as_windows_follows_one(
    tmp_path: Path, length: int, found: bool
) -> None:
    """A chain within the 63 links Windows follows is read; a longer one is absent."""
    root = tmp_path / "image"
    first = _link_chain(root, length)
    image = WindowsImage(root)
    through_chain = rf"C:\{first}\{_PAYLOAD}"
    digest = hashlib.sha256(_PE_CONTENT).hexdigest() if found else ""

    assert image.exists(through_chain) is found
    assert image.sha256(through_chain) == digest


@_NEEDS_POSIX_HOST
@pytest.mark.parametrize(
    "target",
    [
        pytest.param("../Missing/../Windows/System32", id="relative_with_parent_steps"),
        pytest.param("{root}/Windows/System32", id="absolute"),
    ],
)
def test_windows_image_reads_a_link_target_from_the_link_folder(
    tmp_path: Path, target: str
) -> None:
    """A link target is read from the link's folder, an absolute one from the top."""
    root = tmp_path.resolve()
    cmd = _plant_cmd(root)
    (root / "Windows" / "Sysnative").symlink_to(target.format(root=root))

    resolved = WindowsImage(root).resolve(r"C:\WINDOWS\SYSNATIVE\CMD.EXE")

    assert str(resolved) == str(cmd)


def test_resolve_matches_names_without_regard_to_case_on_any_host(
    tmp_path: Path,
) -> None:
    """A value spelled in another case finds the file, spelled as the host stores it."""
    cmd = _plant_cmd(tmp_path)

    resolved = WindowsImage(tmp_path).resolve(r"C:\WINDOWS\SYSTEM32\CMD.EXE")

    assert str(resolved) == str(cmd.resolve())


def test_a_name_below_a_missing_folder_keeps_the_spelling_of_the_value(
    tmp_path: Path,
) -> None:
    """Below a folder the image lacks, each name is joined as the value spells it."""
    image = WindowsImage(tmp_path)
    windows_path = r"C:\Missing\Payload.EXE"

    resolved = image.resolve(windows_path)

    assert str(resolved) == str(tmp_path.resolve() / "Missing" / "Payload.EXE")
    assert image.exists(windows_path) is False


def test_a_lone_surrogate_in_a_folder_name_yields_no_file_and_no_error(
    tmp_path: Path,
) -> None:
    """A path through a folder named with half a surrogate pair names no file."""
    (tmp_path / "Windows").mkdir()
    image = WindowsImage(tmp_path)
    windows_path = "C:\\Windows\\\ud800\\evil.exe"

    assert image.exists(windows_path) is False
    assert image.sha256(windows_path) == ""


@_NEEDS_POSIX_HOST
@pytest.mark.parametrize(
    ("windows_path", "expected"),
    [
        pytest.param(_NOTES_STREAM, None, id="stream_of_a_file_present"),
        pytest.param(
            r"C:\Windows\System32\NOTES.TXT:evil.exe:$DATA",
            None,
            id="typed_stream_of_a_file_present",
        ),
        pytest.param(
            r"C:\Windows\System32\gone.txt:evil.exe",
            False,
            id="stream_of_a_file_absent",
        ),
    ],
)
def test_a_named_stream_is_unknown_where_the_copy_holds_its_file(
    tmp_path: Path, windows_path: str, expected: bool | None
) -> None:
    """A named stream of a present file is unknown, one of a missing file absent."""
    _plant_notes(tmp_path)

    assert WindowsImage(tmp_path).exists(windows_path) is expected


@_NEEDS_COLONS_IN_NAMES
def test_an_entry_named_like_a_stream_is_read_as_stored(tmp_path: Path) -> None:
    """A copy that keeps a stream as a file of that name has that file read."""
    notes = _plant_notes(tmp_path)
    content = b"MZ from a named stream"
    notes.with_name(f"{notes.name}:evil.exe").write_bytes(content)
    image = WindowsImage(tmp_path)

    assert image.exists(_NOTES_STREAM) is True
    assert image.sha256(_NOTES_STREAM) == hashlib.sha256(content).hexdigest()


@pytest.mark.skipif(not _ON_WINDOWS, reason="named streams are an NTFS feature")
def test_a_named_stream_is_read_from_a_windows_volume(tmp_path: Path) -> None:
    """On a Windows host a value naming a stream has the stream itself read."""
    notes = _plant_notes(tmp_path)
    content = b"MZ from a named stream"
    Path(f"{notes}:evil.exe").write_bytes(content)
    image = WindowsImage(tmp_path)

    assert image.exists(_NOTES_STREAM) is True
    assert image.sha256(_NOTES_STREAM) == hashlib.sha256(content).hexdigest()


@_NEEDS_WINDOWS_HOST
def test_an_entry_windows_refuses_to_open_is_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A file whose entry Windows refuses to open is unknown and counts as unread."""
    root = tmp_path.resolve()
    corrupt = _plant_corrupt_dll(root)
    _refuse_to_resolve(monkeypatch, corrupt, _ERROR_FILE_CORRUPT)
    image = WindowsImage(root)

    assert image.resolve(_CORRUPT_DLL) is None
    assert image.exists(_CORRUPT_DLL) is None
    assert image.sha256(_CORRUPT_DLL) == ""
    assert list(ledger.skipped_paths()) == [str(corrupt)]


@_NEEDS_WINDOWS_HOST
def test_a_reparse_point_windows_refuses_to_follow_is_probed_as_itself(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An app alias, a reparse point Windows refuses to follow, is probed as itself."""
    root = tmp_path.resolve()
    cmd = _plant_cmd(root)
    _refuse_to_resolve(monkeypatch, cmd, _ERROR_CANT_ACCESS_FILE)
    image = WindowsImage(root)

    assert image.resolve(_CMD) == cmd
    assert image.exists(_CMD) is True
    assert ledger.skipped_paths() == {}


@_NEEDS_POSIX_HOST
def test_an_entry_the_host_refuses_to_read_is_unknown(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A file whose entry the host refuses to read is unknown and counts as unread."""
    root = tmp_path.resolve()
    corrupt = _plant_corrupt_dll(root)
    _refuse_to_read_link(monkeypatch, corrupt.name)
    image = WindowsImage(root)

    assert image.resolve(_CORRUPT_DLL) is None
    assert image.exists(_CORRUPT_DLL) is None
    assert image.sha256(_CORRUPT_DLL) == ""
    assert list(ledger.skipped_paths()) == [str(corrupt)]


@_NEEDS_POSIX_HOST
def test_below_a_folder_that_refuses_its_listing_only_a_stored_spelling_is_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Below a folder that refuses its listing, an unconfirmed name is unknown."""
    root = tmp_path.resolve()
    _plant_cmd(root)
    windows = root / "Windows"
    _refuse_to_list(monkeypatch, windows)
    image = WindowsImage(root)

    assert image.exists(_CMD) is True
    assert image.exists(r"C:\Windows\Missing.exe") is None
    assert list(ledger.skipped_paths()) == [str(windows)]


@_NEEDS_POSIX_USER
def test_a_folder_without_the_right_to_list_it_leaves_another_case_unknown(
    tmp_path: Path,
) -> None:
    """With traverse rights alone, another case is unknown where the host keeps case."""
    root = tmp_path.resolve()
    _plant_cmd(root)
    host_folds_case = (root / "WINDOWS" / "SYSTEM32" / "CMD.EXE").exists()
    windows = root / "Windows"
    mode = windows.stat().st_mode
    windows.chmod(_TRAVERSE_ONLY_MODE)
    try:
        image = WindowsImage(root)

        assert image.exists(_CMD) is True
        assert image.exists(r"C:\WINDOWS\SYSTEM32\CMD.EXE") is (
            True if host_folds_case else None
        )
        assert image.exists(r"C:\Windows\Missing.exe") is None
        assert list(ledger.skipped_paths()) == [str(windows)]
    finally:
        windows.chmod(mode)


@_NEEDS_POSIX_USER
def test_links_with_parent_steps_lead_through_a_folder_the_user_may_not_list(
    tmp_path: Path,
) -> None:
    """Links with parent steps in and below an unlistable folder reach cmd.exe."""
    root = tmp_path.resolve()
    cmd = _plant_cmd(root)
    windows = root / "Windows"
    (windows / "Sysnative").symlink_to("../Windows/System32")
    (cmd.parent / "shell").symlink_to("../System32/cmd.exe")
    mode = windows.stat().st_mode
    windows.chmod(_TRAVERSE_ONLY_MODE)
    try:
        image = WindowsImage(root)

        assert image.resolve(r"C:\Windows\Sysnative\cmd.exe") == cmd
        assert image.resolve(r"C:\Windows\System32\shell") == cmd
    finally:
        windows.chmod(mode)


@_NEEDS_POSIX_USER
def test_a_link_to_a_host_folder_the_user_may_not_read_is_unknown_and_unrecorded(
    tmp_path: Path,
) -> None:
    """A value through a link to an unreadable host folder is unknown, unrecorded."""
    root = tmp_path / "image"
    (root / "Windows").mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    (root / "Windows" / "evil").symlink_to(outside)
    mode = outside.stat().st_mode
    outside.chmod(0o000)
    try:
        assert WindowsImage(root).exists(rf"C:\Windows\evil\{_PAYLOAD}") is None
        assert ledger.skipped_paths() == {}
    finally:
        outside.chmod(mode)


def test_an_unresolvable_image_root_resolves_nothing_below_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A root the volume refuses to resolve resolves nothing, and still names files."""
    (tmp_path / "Windows").mkdir()
    _refuse_to_resolve(monkeypatch, tmp_path, _ERROR_FILE_CORRUPT)
    image = WindowsImage(tmp_path)
    entry = tmp_path / "Windows" / "evil.exe"

    assert image.resolve(r"C:\Windows") is None
    assert image.image_relative(entry) == r"Windows\evil.exe"


def test_an_image_root_gone_after_its_first_lookup_holds_nothing(
    tmp_path: Path,
) -> None:
    """An image root removed after a first lookup answers each later value absent."""
    root = tmp_path / "image"
    _plant_cmd(root)
    image = WindowsImage(root)
    assert image.exists(_CMD) is True
    root.rename(tmp_path / "moved")

    assert image.exists(_CMD) is False


@pytest.mark.skipif(not _ON_WINDOWS, reason="an administrative share is Windows-only")
def test_an_image_root_on_a_network_share_resolves_names_below_it(
    tmp_path: Path,
) -> None:
    """An image reached through a share of the local host resolves names below it."""
    root = tmp_path.resolve()
    _plant_cmd(root)
    share = Path(f"\\\\localhost\\{root.drive.rstrip(':')}$")
    if not share.is_dir():
        pytest.skip("this host shares no drive as an administrative share")
    shared_root = share.joinpath(*root.parts[1:])
    image = WindowsImage(shared_root)

    assert image.resolve(_CMD) == shared_root.joinpath(*_CMD_PARTS)
    assert image.exists(_CMD) is True


@pytest.mark.skipif(not _ON_WINDOWS, reason="the long path form is Windows-only")
def test_an_image_root_in_the_long_path_form_resolves_to_plain_host_paths(
    tmp_path: Path,
) -> None:
    """A root given in the long path form resolves names to plain host paths."""
    root = tmp_path.resolve()
    _plant_cmd(root)
    image = WindowsImage(Path(_LONG_PATH_PREFIX + str(root)))

    assert image.resolve(_CMD) == root.joinpath(*_CMD_PARTS)
    assert image.exists(_CMD) is True


def test_a_value_too_long_for_a_host_path_stays_unknown(tmp_path: Path) -> None:
    """A value whose path below the image root passes 32,767 units stays unknown."""
    longest_names = (_WINDOWS_PATH_LIMIT + 1) // (_NTFS_NAME_LIMIT + 1)
    windows_path = "C:\\" + "\\".join(["a" * _NTFS_NAME_LIMIT] * longest_names)
    image = WindowsImage(tmp_path)

    assert image.resolve(windows_path) is None
    assert image.exists(windows_path) is None


def test_a_value_of_thousands_of_names_resolves_within_a_second(
    tmp_path: Path,
) -> None:
    """A value of 16,000 one-letter names resolves within a second."""
    root = tmp_path.resolve()
    names = [_DEEP_FOLDER] * 16_000
    windows_path = "C:\\" + "\\".join(names)

    started = time.perf_counter()
    resolved = WindowsImage(root).resolve(windows_path)
    elapsed = time.perf_counter() - started

    assert str(resolved) == str(root.joinpath(*names))
    assert elapsed < _RESOLVE_SECONDS_ALLOWED


@_NEEDS_POSIX_HOST
def test_a_value_through_two_thousand_real_folders_resolves_within_a_second(
    tmp_path: Path,
) -> None:
    """A value through 2,000 folders, cased unlike them, resolves within a second."""
    root = tmp_path.resolve()
    names = [_DEEP_FOLDER] * _DEEP_TREE_DEPTH
    windows_path = "C:\\" + "\\".join([*names, _PAYLOAD]).upper()
    with _deep_tree(root, _DEEP_TREE_DEPTH) as bottom:
        _write_at(bottom, _PAYLOAD, _PE_CONTENT)

        started = time.perf_counter()
        resolved = WindowsImage(root).resolve(windows_path)
        elapsed = time.perf_counter() - started

    assert str(resolved) == "/".join([str(root), *names, _PAYLOAD])
    assert elapsed < _RESOLVE_SECONDS_ALLOWED


@_NEEDS_POSIX_HOST
def test_ten_absolute_links_below_a_deep_tree_resolve_within_two_seconds(
    tmp_path: Path,
) -> None:
    """Ten chained absolute links below 1,500 folders resolve within two seconds."""
    root = tmp_path.resolve()
    names = [_DEEP_FOLDER] * _LINKED_TREE_DEPTH
    bottom_path = "/".join([str(root), *names])
    links = [f"link{index}" for index in range(_CHAINED_LINKS)]
    targets = [*(f"{bottom_path}/{link}" for link in links[1:]), bottom_path]
    if len(max(targets, key=len)) >= os.pathconf(root, "PC_PATH_MAX"):
        pytest.skip("this host keeps no link target that long")
    windows_path = "C:\\" + "\\".join([*names, links[0], _PAYLOAD])
    with _deep_tree(root, _LINKED_TREE_DEPTH) as bottom:
        _write_at(bottom, _PAYLOAD, _PE_CONTENT)
        for link, target in zip(links, targets, strict=True):
            os.symlink(target, link, dir_fd=bottom)

        started = time.perf_counter()
        resolved = WindowsImage(root).resolve(windows_path)
        elapsed = time.perf_counter() - started

    assert str(resolved) == f"{bottom_path}/{_PAYLOAD}"
    assert elapsed < _LINKED_RESOLVE_SECONDS_ALLOWED


@_NEEDS_POSIX_USER
@pytest.mark.skipif(
    not hasattr(os, "O_PATH"), reason="this host opens no folder for lookups alone"
)
def test_ten_absolute_links_below_traverse_only_folders_resolve_within_two_seconds(
    tmp_path: Path,
) -> None:
    """Ten absolute links below 1,500 unlistable folders resolve within two seconds."""
    root = tmp_path.resolve()
    names = [_DEEP_FOLDER] * _LINKED_TREE_DEPTH
    folders = [root.joinpath(*names[:depth]) for depth in range(1, len(names) + 1)]
    bottom_path = str(folders[-1])
    links = [f"link{index}" for index in range(_CHAINED_LINKS)]
    targets = [*(f"{bottom_path}/{link}" for link in links[1:]), bottom_path]
    if len(max(targets, key=len)) >= os.pathconf(root, "PC_PATH_MAX"):
        pytest.skip("this host keeps no link target that long")
    windows_path = "C:\\" + "\\".join([*names, links[0], _PAYLOAD])
    with _deep_tree(root, _LINKED_TREE_DEPTH) as bottom:
        _write_at(bottom, _PAYLOAD, _PE_CONTENT)
        for link, target in zip(links, targets, strict=True):
            os.symlink(target, link, dir_fd=bottom)
        modes = [folder.stat().st_mode for folder in folders]
        for folder in folders:
            folder.chmod(_TRAVERSE_ONLY_MODE)
        try:
            started = time.perf_counter()
            resolved = WindowsImage(root).resolve(windows_path)
            elapsed = time.perf_counter() - started
        finally:
            for folder, mode in zip(folders, modes, strict=True):
                folder.chmod(mode)

    assert str(resolved) == f"{bottom_path}/{_PAYLOAD}"
    assert elapsed < _LINKED_RESOLVE_SECONDS_ALLOWED


def test_exists_tells_a_file_from_a_directory_and_from_nothing(tmp_path: Path) -> None:
    """A regular file exists; a directory and a missing file both answer False."""
    software = tmp_path / "Windows" / "System32" / "config" / "SOFTWARE"
    software.parent.mkdir(parents=True)
    software.write_bytes(b"regf")
    image = WindowsImage(tmp_path)

    assert image.exists(r"C:\Windows\System32\config\SOFTWARE") is True
    assert image.exists(r"C:\Windows\System32\config") is False
    assert image.exists(r"C:\Windows\System32\missing.exe") is False


def test_exists_is_unknown_when_probing_the_file_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An unreadable path stays unknown: False would be evidence of absence."""
    probed: list[Path] = []

    def unreadable(path: Path) -> None:
        """Record the probed path and answer as a corrupt directory entry does."""
        probed.append(path)

    monkeypatch.setattr(filesystem_module, "safe_is_file", unreadable)

    assert WindowsImage(tmp_path).exists(r"C:\Windows\System32\corrupt.dll") is None
    assert probed == [tmp_path.resolve() / "Windows" / "System32" / "corrupt.dll"]


def test_sha256_is_the_plain_digest_of_the_file(tmp_path: Path) -> None:
    """The digest is the plain SHA-256 of the file, comparable with public sources."""
    content = b"hello"
    (tmp_path / "sample.bin").write_bytes(content)

    digest = WindowsImage(tmp_path).sha256(r"C:\sample.bin")

    assert digest == hashlib.sha256(content).hexdigest()


@pytest.mark.parametrize(
    "windows_path",
    [
        pytest.param(r"C:\missing.txt", id="missing_file"),
        pytest.param(r"C:\Windows", id="directory"),
    ],
)
def test_sha256_is_empty_for_a_path_without_a_readable_file(
    tmp_path: Path, windows_path: str
) -> None:
    """A path with no readable file behind it yields no digest and no error."""
    (tmp_path / "Windows").mkdir()

    assert WindowsImage(tmp_path).sha256(windows_path) == ""


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="this host makes no FIFO")
def test_sha256_leaves_a_fifo_unread(tmp_path: Path) -> None:
    """A FIFO planted where a file belongs yields no digest and stays unopened."""
    fifo = tmp_path / "Windows" / "evil.dll"
    fifo.parent.mkdir()
    os.mkfifo(fifo)
    image = WindowsImage(tmp_path)
    planted_fifo = r"C:\Windows\evil.dll"

    assert image.exists(planted_fifo) is False
    assert image.sha256(planted_fifo) == ""


def test_sha256_is_empty_for_a_file_the_host_will_not_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A file the host refuses to open yields an empty digest and raises nothing."""
    (tmp_path / "locked.dll").write_bytes(_PE_CONTENT)

    def refuse(path: Path) -> str:
        """Fail as a file held open without sharing does."""
        raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), str(path))

    monkeypatch.setattr(filesystem_module, "sha256_of", refuse)

    assert WindowsImage(tmp_path).sha256(r"C:\locked.dll") == ""


def test_sha256_leaves_a_device_name_unread(tmp_path: Path) -> None:
    """A value naming the NUL device yields no digest, as no file stands behind it."""
    (tmp_path / "Windows").mkdir()
    image = WindowsImage(tmp_path)
    nul_device = r"C:\Windows\NUL"

    assert image.exists(nul_device) is False
    assert image.sha256(nul_device) == ""


def test_image_relative_names_a_file_by_its_windows_path(tmp_path: Path) -> None:
    """A file under the root is reported by the path it holds inside the image."""
    entry = tmp_path / "Users" / "alice" / "Startup" / "evil.lnk"

    assert WindowsImage(tmp_path).image_relative(entry) == (
        r"Users\alice\Startup\evil.lnk"
    )


@_NEEDS_COLONS_IN_NAMES
@pytest.mark.parametrize(
    ("names", "expected"),
    [
        pytest.param(
            ("Users", "alice", "Startup", "C:evil.lnk"),
            r"Users\alice\Startup\C:evil.lnk",
            id="drive_letter_at_the_start_of_a_name",
        ),
        pytest.param(
            ("Users", "alice", "AppData", "C:", "svchost.exe"),
            r"Users\alice\AppData\C:\svchost.exe",
            id="folder_named_as_a_drive",
        ),
    ],
)
def test_image_relative_keeps_a_name_that_starts_like_a_drive(
    tmp_path: Path, names: tuple[str, ...], expected: str
) -> None:
    """A name that starts like a drive stays one name of the folder that holds it."""
    entry = tmp_path.joinpath(*names)

    assert WindowsImage(tmp_path).image_relative(entry) == expected


@pytest.mark.parametrize(
    ("stored_names", "windows_path"),
    [
        pytest.param(
            ("%2ENET Framework", "x.xml"), r".NET Framework\x.xml", id="leading_period"
        ),
        pytest.param(
            ("%2ENET Framework", "%2ENET Framework NGEN"),
            r".NET Framework\.NET Framework NGEN",
            id="folder_and_file_escaped",
        ),
        pytest.param(("Tasks", "100%25.xml"), r"Tasks\100%.xml", id="percent_sign"),
    ],
)
def test_name_a_collector_escaped_resolves_and_is_named_by_its_windows_name(
    tmp_path: Path, stored_names: tuple[str, ...], windows_path: str
) -> None:
    """A name stored with %XX escapes resolves by its Windows name and is named so."""
    root = tmp_path.resolve()
    stored = root.joinpath(*stored_names)
    stored.parent.mkdir()
    stored.write_bytes(_PE_CONTENT)
    image = WindowsImage(root)

    assert image.resolve(f"C:\\{windows_path}") == stored
    assert image.exists(f"C:\\{windows_path.upper()}") is True
    assert image.image_relative(stored) == windows_path


def test_name_found_as_written_wins_over_its_escaped_spelling(tmp_path: Path) -> None:
    """A folder stored under the Windows name itself is the one a value names."""
    root = tmp_path.resolve()
    for folder in (".NET Framework", "%2ENET Framework"):
        (root / folder).mkdir()
        (root / folder / "x.xml").write_bytes(_PE_CONTENT)

    assert WindowsImage(root).resolve(r"C:\.NET Framework\x.xml") == (
        root / ".NET Framework" / "x.xml"
    )


def test_name_found_in_another_case_wins_over_its_escaped_spelling(
    tmp_path: Path,
) -> None:
    """A folder stored under the Windows name in another case is the one named."""
    root = tmp_path.resolve()
    for folder in (".net", "%2ENET"):
        (root / folder).mkdir()
        (root / folder / "x.xml").write_bytes(_PE_CONTENT)

    assert WindowsImage(root).resolve(r"C:\.NET\x.xml") == root / ".net" / "x.xml"


@_NEEDS_POSIX_HOST
def test_escaped_twin_spelled_as_the_name_wins_over_one_in_another_case(
    tmp_path: Path,
) -> None:
    """Of escaped twins differing in case, the one escaping the exact name is found."""
    root = tmp_path.resolve()
    (root / "%2ENET").mkdir()
    if (root / "%2Enet").exists():
        pytest.skip("this host folder holds no two names differing in case")
    for folder in ("%2ENET", "%2Enet"):
        (root / folder).mkdir(exist_ok=True)
        (root / folder / "x.xml").write_bytes(_PE_CONTENT)

    assert WindowsImage(root).resolve(r"C:\.net\x.xml") == root / "%2Enet" / "x.xml"


def test_escaped_spelling_that_holds_no_such_file_leaves_it_absent(
    tmp_path: Path,
) -> None:
    """A file absent below an escaped folder, or in neither spelling, probes absent."""
    root = tmp_path.resolve()
    (root / "%2ENET Framework").mkdir()
    image = WindowsImage(root)

    assert image.exists(r"C:\.NET Framework\gone.xml") is False
    assert image.exists(r"C:\.missing\gone.xml") is False


def test_percent_escape_the_collector_never_writes_stays_in_the_name(
    tmp_path: Path,
) -> None:
    """A %XX a collector leaves unescaped stays part of the name it is stored in."""
    root = tmp_path.resolve()
    stored = root / "report%41.txt"
    stored.write_bytes(_PE_CONTENT)
    image = WindowsImage(root)

    assert image.exists(r"C:\reportA.txt") is False
    assert image.image_relative(stored) == "report%41.txt"


def test_image_relative_accepts_a_path_below_the_resolved_root(tmp_path: Path) -> None:
    """A resolved path is still named from a root that was given unresolved."""
    root = tmp_path.resolve() / "image"
    (root / "sub").mkdir(parents=True)
    image = WindowsImage(root / "sub" / "..")

    assert image.image_relative(root / "Windows" / "evil.exe") == r"Windows\evil.exe"


def test_image_relative_keeps_a_path_outside_the_image_whole(tmp_path: Path) -> None:
    """A path outside the image root is reported whole."""
    outsider = tmp_path / "elsewhere" / "evil.lnk"

    assert WindowsImage(tmp_path / "image").image_relative(outsider) == str(outsider)


def test_image_relative_names_the_root_itself_as_the_current_folder(
    tmp_path: Path,
) -> None:
    """The image root itself is reported as the current folder."""
    assert WindowsImage(tmp_path).image_relative(tmp_path) == "."


def test_listing_separates_directories_from_files_in_name_order(
    tmp_path: Path,
) -> None:
    """Subdirectories and files are listed apart, each sorted without regard to case."""
    for name in ("beta", "Alpha"):
        (tmp_path / name).mkdir()
    for name in ("b.txt", "A.txt"):
        (tmp_path / name).write_text("x", encoding="utf-8")
    image = WindowsImage(tmp_path)

    assert image.directories(tmp_path) == [tmp_path / "Alpha", tmp_path / "beta"]
    assert image.files(tmp_path) == [tmp_path / "A.txt", tmp_path / "b.txt"]


def test_listing_a_missing_directory_is_empty(tmp_path: Path) -> None:
    """A folder absent from the image lists as empty."""
    image = WindowsImage(tmp_path)

    assert image.directories(tmp_path / "absent") == []
    assert image.files(tmp_path / "absent") == []


def test_directories_leaves_a_directory_link_out(tmp_path: Path) -> None:
    """A linked folder is left out; its target is listed under its own name."""
    root = tmp_path / "image"
    users = root / "Users"
    alice = users / "alice"
    alice.mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    link_directory(users / "All Users", outside)
    link_directory(users / "Default User", alice)

    assert WindowsImage(root).directories(users) == [alice]


def test_files_leaves_a_file_link_out(tmp_path: Path) -> None:
    """A linked file is left out, so nothing outside the image is read through it."""
    outside = tmp_path / "outside.txt"
    outside.write_text("host file", encoding="utf-8")
    root = tmp_path / "image"
    root.mkdir()
    (root / "real.txt").write_text("image file", encoding="utf-8")
    try:
        (root / "linked.txt").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("a symbolic link to a file needs a privilege this host lacks")

    assert WindowsImage(root).files(root) == [root / "real.txt"]


def _long_paths_enabled() -> bool:
    """Report whether this host has had the MAX_PATH limit of Win32 lifted."""
    import winreg

    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\FileSystem"
        ) as key:
            return bool(winreg.QueryValueEx(key, "LongPathsEnabled")[0])
    except OSError:
        return False


@pytest.mark.skipif(not _ON_WINDOWS, reason="long-path prefixing is Windows-only")
def test_file_past_max_path_is_found_listed_and_hashed(tmp_path: Path) -> None:
    """A file past MAX_PATH is read, where Win32 alone would report it absent."""
    deep = tmp_path
    while len(str(deep)) <= _MAX_PATH:
        deep = deep / ("d" * 40)
        Path(_LONG_PATH_PREFIX + str(deep)).mkdir()
    payload = deep / _PAYLOAD
    content = b"persistence"
    try:
        with Path(_LONG_PATH_PREFIX + str(payload)).open("wb") as handle:
            handle.write(content)
        if not _long_paths_enabled():
            assert not payload.is_file()

        image = WindowsImage(tmp_path)
        windows_path = "C:\\" + str(payload.relative_to(tmp_path))

        assert image.exists(windows_path) is True
        assert image.sha256(windows_path) == hashlib.sha256(content).hexdigest()
        assert image.files(deep) == [payload]
    finally:
        remove_over_length_tree(payload, tmp_path)


def test_name_no_folder_stores_maps_to_no_host_path(tmp_path: Path) -> None:
    """A parent step kept by a long path prefix maps to no host path and no digest."""
    _plant_cmd(tmp_path)
    image = WindowsImage(tmp_path)
    windows_path = r"\\?\C:\Windows\..\Windows\System32\cmd.exe"

    assert image.resolve(windows_path) is None
    assert image.sha256(windows_path) == ""


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        pytest.param("notes.txt:evil.exe", "notes.txt", id="named_stream"),
        pytest.param(
            "notes.txt:evil.exe:$DATA", "notes.txt", id="named_stream_and_type"
        ),
        pytest.param("notes.txt:evil.exe:$data", "notes.txt", id="type_in_lower_case"),
        pytest.param("notes.txt", "", id="plain_name"),
        pytest.param("notes.txt::$DATA", "", id="unnamed_data_stream"),
        pytest.param(":evil.exe", "", id="stream_without_a_file"),
        pytest.param(
            "notes.txt:evil.exe:$INDEX_ALLOCATION", "", id="index_stream_type"
        ),
    ],
)
def test_named_data_stream_names_the_file_holding_it(name: str, expected: str) -> None:
    """A named data stream gives the file that holds it, any other name gives none."""
    assert filesystem_module._stream_holder(name) == expected


def test_stored_names_are_found_in_any_case_the_exact_one_first() -> None:
    """Each stored name maps to itself, its casefolded form to the first one sorted."""
    spellings = filesystem_module._spelling_map(["cmd.exe", "CMD.EXE", "Notes"])

    assert spellings == {
        "cmd.exe": "cmd.exe",
        "CMD.EXE": "CMD.EXE",
        "Notes": "Notes",
        "notes": "Notes",
    }


def test_windows_name_a_stored_name_matches_in_any_case_is_left_unmapped() -> None:
    """A Windows name behind a %XX spelling is left out when a stored name matches."""
    spellings = filesystem_module._spelling_map(["%2ENET", ".net", "report%41.txt"])

    assert spellings == {
        "%2ENET": "%2ENET",
        "%2enet": "%2ENET",
        ".net": ".net",
        "report%41.txt": "report%41.txt",
    }


def test_windows_name_no_stored_name_matches_maps_to_the_escaped_name() -> None:
    """A Windows name behind a %XX spelling, in either case, finds the escaped name."""
    spellings = filesystem_module._spelling_map(["%2ENET"])

    assert spellings == {
        "%2ENET": "%2ENET",
        "%2enet": "%2ENET",
        ".NET": "%2ENET",
        ".net": "%2ENET",
    }


def test_escaped_twins_differing_in_case_each_claim_their_exact_windows_name() -> None:
    """Each escaped twin maps its exact Windows name, ahead of a twin's casefold."""
    spellings = filesystem_module._spelling_map(["%2ENET", "%2Enet"])

    assert spellings == {
        "%2ENET": "%2ENET",
        "%2Enet": "%2Enet",
        "%2enet": "%2ENET",
        ".NET": "%2ENET",
        ".net": "%2Enet",
    }


def test_link_target_splits_into_its_names_and_parent_steps() -> None:
    """A link target splits into names and parent steps, empty and . names left out."""
    steps = filesystem_module._link_steps("/srv/./image//../Windows/")

    assert steps == ["srv", "image", "..", "Windows"]


def test_folder_keeps_one_child_per_name_and_knows_its_host_path() -> None:
    """A walked folder keeps one child per stored name and builds its host path."""
    top = filesystem_module._Folder()
    windows = top.child("srv").child("Windows")

    assert top.child("srv").child("Windows") is windows
    assert (top.host_path(), windows.host_path()) == ("/", "/srv/Windows")
