"""Tests for WindowsImage: path resolution, containment, listing and hashing."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest
from pyrsistencesniper.windows import filesystem as filesystem_module
from pyrsistencesniper.windows.filesystem import WindowsImage

from ..conftest import remove_over_length_tree
from .conftest import link_directory

_SOFTWARE_HIVE = ("Windows", "System32", "config", "SOFTWARE")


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
    expected = tmp_path.resolve().joinpath(*_SOFTWARE_HIVE)

    assert WindowsImage(tmp_path).resolve(windows_path) == expected


@pytest.mark.parametrize(
    "windows_path",
    [
        pytest.param("", id="empty"),
        pytest.param("   ", id="whitespace"),
        pytest.param("C:\\", id="bare_drive"),
        pytest.param(r"\\server\share\file.txt", id="network_share"),
        pytest.param("C:\\evil\x00payload.exe", id="embedded_nul"),
        pytest.param("C:\\" + "A" * 40000, id="longer_than_any_windows_path"),
        pytest.param("C:\\Windows\\" + "A" * 256, id="component_over_the_ntfs_limit"),
        pytest.param("..", id="parent_of_the_root"),
        pytest.param(r"..\..\..\etc\passwd", id="leading_traversal"),
        pytest.param(r"Windows\..\..\etc\passwd", id="embedded_traversal"),
    ],
)
def test_resolve_refuses_a_path_the_image_cannot_hold(
    tmp_path: Path, windows_path: str
) -> None:
    """A path that names nothing inside the image resolves to None."""
    (tmp_path / "Windows").mkdir()
    image = WindowsImage(tmp_path)

    assert image.resolve(windows_path) is None
    assert image.exists(windows_path) is None
    assert image.sha256(windows_path) == ""


def test_resolve_settles_parent_steps_on_the_path_text(tmp_path: Path) -> None:
    """A ".." removes the component before it without that component existing."""
    target = tmp_path / "Windows" / "System32" / "cmd.exe"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"MZ")
    image = WindowsImage(tmp_path)

    resolved = image.resolve(
        r"C:\Missing\Folder\..\..\Windows\Temp\..\System32\cmd.exe"
    )

    assert resolved == target.resolve()


def test_resolve_refuses_a_link_that_leaves_the_image(tmp_path: Path) -> None:
    """A link pointing outside the image yields nothing, for the link and below it."""
    root = tmp_path / "image"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("host file", encoding="utf-8")
    link_directory(root / "escape", outside)
    image = WindowsImage(root)

    assert image.resolve("escape") is None
    assert image.resolve(r"escape\secret.txt") is None
    assert image.exists(r"escape\secret.txt") is None
    assert image.sha256(r"escape\secret.txt") == ""


def test_resolve_follows_a_link_that_stays_inside_the_image(tmp_path: Path) -> None:
    """A link onto another folder of the image resolves to the file it reaches."""
    root = tmp_path / "image"
    target = root / "Windows" / "System32" / "cmd.exe"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"MZ")
    link_directory(root / "Sysnative", root / "Windows" / "System32")

    assert WindowsImage(root).resolve(r"C:\Sysnative\cmd.exe") == target.resolve()


# The host would step from the link's target to that target's parent, which
# lies outside the image. Windows never follows the link to settle "..".
def test_resolve_does_not_follow_a_link_to_settle_a_parent_step(tmp_path: Path) -> None:
    """A ".." after a link returns to the link's own folder, inside the image."""
    root = tmp_path / "image"
    target = root / "Windows" / "System32" / "cmd.exe"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"MZ")
    outside = tmp_path / "outside" / "nested"
    outside.mkdir(parents=True)
    link_directory(root / "escape", outside)

    resolved = WindowsImage(root).resolve(r"escape\..\Windows\System32\cmd.exe")

    assert resolved == target.resolve()


def test_resolve_matches_names_without_regard_to_case_on_any_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A value spelled in another case finds the file a case-sensitive host stores."""
    stored = tmp_path / "Windows" / "System32" / "cmd.exe"
    stored.parent.mkdir(parents=True)
    stored.write_bytes(b"MZ")
    monkeypatch.setattr(filesystem_module, "on_windows", lambda: False)
    image = WindowsImage(tmp_path)

    assert str(image.resolve(r"C:\WINDOWS\SYSTEM32\CMD.EXE")) == str(stored.resolve())
    # NTFS matches names without regard to case by itself, so on a Windows host
    # only the path as located, before the host resolves it, shows the spelling.
    located = image._locate(("WINDOWS", "SYSTEM32", "CMD.EXE"))
    assert located is not None
    assert located.relative_to(tmp_path).parts == ("Windows", "System32", "cmd.exe")


def test_exists_tells_a_file_from_a_directory_and_from_nothing(tmp_path: Path) -> None:
    """Only a regular file exists; a directory and an absent path are both absent."""
    config = tmp_path / "Windows" / "System32" / "config"
    config.mkdir(parents=True)
    (config / "SOFTWARE").write_bytes(b"\x00" * 16)
    image = WindowsImage(tmp_path)

    assert image.exists(r"C:\Windows\System32\config\SOFTWARE") is True
    assert image.exists(r"C:\Windows\System32\config") is False
    assert image.exists(r"C:\Windows\System32\nonexistent.exe") is False


def test_exists_is_unknown_when_the_file_cannot_be_probed(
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


def test_sha256_matches_hashlib(tmp_path: Path) -> None:
    """The digest is the plain SHA-256 of the file, comparable with public sources."""
    (tmp_path / "sample.bin").write_bytes(b"hello")

    digest = WindowsImage(tmp_path).sha256(r"C:\sample.bin")

    assert digest == hashlib.sha256(b"hello").hexdigest()


@pytest.mark.parametrize(
    "windows_path",
    [
        pytest.param(r"C:\does_not_exist.txt", id="missing_file"),
        pytest.param(r"C:\Windows", id="directory"),
    ],
)
def test_sha256_is_empty_for_what_cannot_be_read(
    tmp_path: Path, windows_path: str
) -> None:
    """A path with no readable file behind it yields no digest and no error."""
    (tmp_path / "Windows").mkdir()

    assert WindowsImage(tmp_path).sha256(windows_path) == ""


def test_image_relative_names_a_file_by_its_windows_path(tmp_path: Path) -> None:
    """A file under the root is reported by the path it holds inside the image."""
    entry = tmp_path / "Users" / "alice" / "Startup" / "evil.lnk"

    assert WindowsImage(tmp_path).image_relative(entry) == (
        r"Users\alice\Startup\evil.lnk"
    )


def test_image_relative_accepts_a_path_below_the_resolved_root(tmp_path: Path) -> None:
    """A resolved path is still named from a root that was given unresolved."""
    root = tmp_path.resolve() / "image"
    (root / "sub").mkdir(parents=True)
    image = WindowsImage(root / "sub" / "..")

    assert image.image_relative(root / "Windows" / "evil.exe") == r"Windows\evil.exe"


def test_image_relative_keeps_a_path_outside_the_image_whole(tmp_path: Path) -> None:
    """A path the image root does not contain is reported whole."""
    outsider = tmp_path / "elsewhere" / "evil.lnk"

    assert WindowsImage(tmp_path / "image").image_relative(outsider) == str(outsider)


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
    """A folder the image never held lists as empty."""
    image = WindowsImage(tmp_path)

    assert image.directories(tmp_path / "absent") == []
    assert image.files(tmp_path / "absent") == []


def test_directories_leaves_a_directory_link_out(tmp_path: Path) -> None:
    """A linked folder is not listed: its target is listed under its own name."""
    root = tmp_path / "image"
    (root / "Users" / "alice").mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    link_directory(root / "Users" / "All Users", outside)
    link_directory(root / "Users" / "Default User", root / "Users" / "alice")

    assert WindowsImage(root).directories(root / "Users") == [root / "Users" / "alice"]


def test_files_leaves_a_file_link_out(tmp_path: Path) -> None:
    """A linked file is not listed, so nothing outside the image is read through it."""
    outside = tmp_path / "outside.txt"
    outside.write_text("host file", encoding="utf-8")
    root = tmp_path / "image"
    root.mkdir()
    (root / "real.txt").write_text("image file", encoding="utf-8")
    try:
        (root / "linked.txt").symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("this host cannot create a symbolic link to a file")

    assert WindowsImage(root).files(root) == [root / "real.txt"]


def _long_paths_enabled() -> bool:
    """Report whether this host has had the MAX_PATH limit of Win32 lifted."""
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\FileSystem",
        ) as key:
            return bool(winreg.QueryValueEx(key, "LongPathsEnabled")[0])
    except OSError:
        return False


@pytest.mark.skipif(os.name != "nt", reason="long-path prefixing is Windows-only")
def test_file_past_max_path_is_found_listed_and_hashed(tmp_path: Path) -> None:
    """A file past MAX_PATH is read, where Win32 alone would report it absent."""
    deep = tmp_path
    while len(str(deep)) < 300:
        deep = deep / ("d" * 40)
        Path("\\\\?\\" + str(deep)).mkdir()
    payload = deep / "payload.exe"
    try:
        with Path("\\\\?\\" + str(payload)).open("wb") as handle:
            handle.write(b"persistence")
        # GitHub's Windows runners lift the limit, so the precondition holds
        # only where the limit still bites; the assertions hold either way.
        if not _long_paths_enabled():
            assert not payload.is_file()

        image = WindowsImage(tmp_path)
        windows_path = "C:\\" + str(payload.relative_to(tmp_path))

        assert image.exists(windows_path) is True
        assert image.sha256(windows_path) == hashlib.sha256(b"persistence").hexdigest()
        assert image.files(deep) == [payload]
    finally:
        remove_over_length_tree(payload, tmp_path)
