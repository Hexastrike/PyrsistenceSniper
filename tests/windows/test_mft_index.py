"""Tests for the $MFT index: lookup keys, discovery and lookups."""

from __future__ import annotations

from pathlib import Path

import pytest
from pyrsistencesniper.windows.filesystem import WindowsImage
from pyrsistencesniper.windows.mft import MftEntry
from pyrsistencesniper.windows.mft_index import MftIndex, mft_lookup_key

from .conftest import link_directory
from .test_mft import FN_MODIFIED_DT, SI_MODIFIED_DT, build_file_record

_ROOT = 5


def _mft(*names: str) -> bytes:
    """Build an $MFT holding one file per name, each directly below the root."""
    return b"".join(
        build_file_record(number, parent=_ROOT, name=name)
        for number, name in enumerate(names)
    )


def _write_mft(path: Path, *names: str) -> Path:
    """Write an $MFT holding these root-level files, creating its folder."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(_mft(*names))
    return path


def _image(tmp_path: Path) -> Path:
    """Create an image root two levels down, so discovery sees only test folders."""
    root = tmp_path / "case" / "image"
    root.mkdir(parents=True)
    return root


@pytest.mark.parametrize(
    ("windows_path", "expected"),
    [
        pytest.param(r"C:\Windows\Evil.EXE", r"windows\evil.exe", id="drive_and_case"),
        pytest.param(r"\\?\C:\A\B", r"a\b", id="long_path_prefix"),
        pytest.param(r"\\.\D:\A\B", r"a\b", id="device_prefix"),
        pytest.param("Windows/System32/x", r"windows\system32\x", id="forward_slash"),
        pytest.param("\\Windows\\x\\", r"windows\x", id="outer_backslashes"),
        pytest.param(r"C:\Straße\x", r"strasse\x", id="casefolded_not_lowered"),
    ],
)
def test_mft_lookup_key(windows_path: str, expected: str) -> None:
    """$MFT paths carry no drive and no fixed case, so a key carries neither."""
    assert mft_lookup_key(windows_path) == expected


def test_lookup_returns_the_record_of_a_path_in_any_spelling(tmp_path: Path) -> None:
    """A path matches its record whatever its drive, case or separators."""
    root = _image(tmp_path)
    mft = tmp_path / "external.mft"
    mft.write_bytes(
        build_file_record(0, parent=1, name="Evil")
        + build_file_record(1, parent=_ROOT, name="Tasks")
    )
    index = MftIndex(WindowsImage(root), explicit_path=mft)
    expected = MftEntry(0, r"Tasks\Evil", SI_MODIFIED_DT, FN_MODIFIED_DT)

    assert index.available is True
    assert index.lookup(r"C:\TASKS\evil") == expected
    assert index.lookup("Tasks/Evil") == expected
    assert index.lookup(r"Tasks\Missing") is None


def test_lookup_retries_a_path_with_its_percent_escapes_decoded(tmp_path: Path) -> None:
    """A collected name that escapes a character still finds the record it names."""
    root = _image(tmp_path)
    _write_mft(root / "$MFT", "Evil Task", "100%25.exe")
    index = MftIndex(WindowsImage(root))

    assert index.lookup("Evil Task") == MftEntry(
        0, "Evil Task", SI_MODIFIED_DT, FN_MODIFIED_DT
    )
    assert index.lookup("Evil%20Task") == index.lookup("Evil Task")
    assert index.lookup("100%25.exe") == MftEntry(
        1, "100%25.exe", SI_MODIFIED_DT, FN_MODIFIED_DT
    )
    assert index.lookup("Other%20Task") is None


def test_explicit_path_wins_over_a_discovered_mft(tmp_path: Path) -> None:
    """The $MFT an operator names is the one read, wherever another one lies."""
    root = _image(tmp_path)
    _write_mft(root / "$MFT", "discovered.exe")
    explicit = _write_mft(tmp_path / "external.mft", "explicit.exe")
    index = MftIndex(WindowsImage(root), explicit_path=explicit)

    assert index.lookup("explicit.exe") == MftEntry(
        0, "explicit.exe", SI_MODIFIED_DT, FN_MODIFIED_DT
    )
    assert index.lookup("discovered.exe") is None


@pytest.mark.parametrize(
    "location",
    [
        pytest.param(("image", "$MFT"), id="at_the_image_root"),
        pytest.param(("$MFT",), id="beside_the_image_root"),
        pytest.param(("mft", "%24MFT"), id="percent_encoded_in_a_sibling_folder"),
        pytest.param(("C", "$Extend", "$MFT"), id="two_folders_down"),
    ],
)
def test_mft_is_discovered_near_the_image_root(
    tmp_path: Path, location: tuple[str, ...]
) -> None:
    """Collection tools place the $MFT beside the hives or close to them."""
    root = _image(tmp_path)
    _write_mft(root.parent.joinpath(*location), "evil.exe")
    index = MftIndex(WindowsImage(root))

    assert index.available is True
    assert index.lookup("evil.exe") == MftEntry(
        0, "evil.exe", SI_MODIFIED_DT, FN_MODIFIED_DT
    )


def test_mft_at_the_image_root_is_preferred_over_one_beside_it(tmp_path: Path) -> None:
    """The nearest $MFT is the image's own, so it is read before any other."""
    root = _image(tmp_path)
    _write_mft(root.parent / "$MFT", "beside.exe")
    _write_mft(root.parent / "other" / "$MFT", "sibling.exe")
    _write_mft(root / "$MFT", "inside.exe")
    index = MftIndex(WindowsImage(root))

    assert index.lookup("inside.exe") is not None
    assert index.lookup("beside.exe") is None
    assert index.lookup("sibling.exe") is None


def test_mft_three_folders_down_is_not_searched_for(tmp_path: Path) -> None:
    """Discovery stops at a depth, so a deep collection is never walked whole."""
    root = _image(tmp_path)
    _write_mft(root.parent / "a" / "b" / "c" / "$MFT", "evil.exe")
    index = MftIndex(WindowsImage(root))

    assert index.available is False
    assert index.lookup("evil.exe") is None


def test_mft_behind_a_link_is_not_discovered(tmp_path: Path) -> None:
    """A link beside the image points wherever its author chose and is not walked."""
    root = _image(tmp_path)
    _write_mft(tmp_path / "elsewhere" / "$MFT", "evil.exe")
    link_directory(root.parent / "linked", tmp_path / "elsewhere")
    index = MftIndex(WindowsImage(root))

    assert index.available is False
    assert index.lookup("evil.exe") is None


def test_index_is_built_once(tmp_path: Path) -> None:
    """A multi-gigabyte $MFT is parsed on the first lookup and never again."""
    root = _image(tmp_path)
    mft = _write_mft(root / "$MFT", "a.exe", "b.exe")
    index = MftIndex(WindowsImage(root))

    assert index.lookup("a.exe") is not None
    mft.unlink()

    assert index.lookup("b.exe") == MftEntry(1, "b.exe", SI_MODIFIED_DT, FN_MODIFIED_DT)
    assert index.available is True


@pytest.mark.parametrize(
    "content",
    [
        pytest.param(None, id="file_that_is_not_there"),
        pytest.param(b"", id="empty_file"),
        pytest.param(b"not an mft" * 500, id="file_with_no_file_record"),
    ],
)
def test_unusable_mft_makes_the_index_unavailable(
    tmp_path: Path, content: bytes | None
) -> None:
    """An $MFT that yields no record is reported as a missing artifact."""
    root = _image(tmp_path)
    explicit = tmp_path / "external.mft"
    if content is not None:
        explicit.write_bytes(content)
    index = MftIndex(WindowsImage(root), explicit_path=explicit)

    assert index.available is False
    assert index.lookup("evil.exe") is None


def test_image_without_an_mft_has_no_index(tmp_path: Path) -> None:
    """No $MFT anywhere near the image is a clean absence."""
    index = MftIndex(WindowsImage(_image(tmp_path)))

    assert index.available is False
    assert index.lookup(r"Windows\evil.exe") is None
