"""Tests for the $MFT index: lookup keys, discovery and lookups."""

from __future__ import annotations

import tracemalloc
from pathlib import Path

import pytest
from pyrsistencesniper.windows.filesystem import WindowsImage
from pyrsistencesniper.windows.mft import MftEntry
from pyrsistencesniper.windows.mft_index import MftIndex, mft_lookup_key

from ..conftest import link_directory
from .test_mft import (
    CHAIN_START_RECORD,
    DOS_NAMESPACE,
    FN_MODIFIED_DT,
    NTFS_NAME_UNITS,
    POSIX_NAMESPACE,
    ROOT_RECORD,
    SI_MODIFIED_DT,
    build_file_record,
    file_name,
    nested_chain,
)

_DEEP_FOLDERS = 127
_DEEP_FILES = 250
_LINKS_PER_FILE = 9
_INDEXING_PEAK_LIMIT = 16 * 1024 * 1024


def _mft(*names: str) -> bytes:
    """Build an $MFT holding one file per name, each directly below the root."""
    return b"".join(
        build_file_record(number, parent=ROOT_RECORD, name=name)
        for number, name in enumerate(names)
    )


def _index(tmp_path: Path, mft: bytes) -> MftIndex:
    """Index an $MFT written beside a fresh image root as the explicit $MFT."""
    explicit = tmp_path / "external.mft"
    explicit.write_bytes(mft)
    return MftIndex(WindowsImage(_image(tmp_path)), explicit_path=explicit)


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
        pytest.param(r"C:\Straße\x", r"straße\x", id="sharp_s_kept"),
        pytest.param(r"C:\Évian\x", r"évian\x", id="accented_capital_lowered"),
        pytest.param("C:\\\u212aeylog.exe", "\u212aeylog.exe", id="kelvin_sign_kept"),
        pytest.param(
            "\\Do\u017fDevices\\C:\\x.sys",
            "do\u017fdevices\\c:\\x.sys",
            id="long_s_in_a_prefix_kept",
        ),
        pytest.param("C:\\\U00010400.txt", "\U00010400.txt", id="astral_capital_kept"),
        pytest.param(
            "C:\\\u2c00.txt", "\u2c30.txt", id="capital_assigned_by_unicode_5_1_lowered"
        ),
        pytest.param(
            "C:\\\u1f88.txt", "\u1f80.txt", id="lowercase_with_a_two_letter_full_upper"
        ),
        pytest.param(
            "C:\\\u2c70.txt", "\u2c70.txt", id="capital_assigned_after_unicode_5_1_kept"
        ),
        pytest.param("Windows/System32/x", r"windows\system32\x", id="forward_slash"),
        pytest.param("\\Windows\\x\\", r"windows\x", id="outer_backslashes"),
        pytest.param("C:\\", "", id="volume_root"),
        pytest.param(r'"C:\Program Files\x.dll"', r"program files\x.dll", id="quoted"),
        pytest.param(r"'C:\x.exe'", "x.exe", id="apostrophe_pair"),
        pytest.param(r" C:\x.exe ", "x.exe", id="surrounding_blanks"),
        pytest.param("C:\\x.exe\u3000", "x.exe\u3000", id="trailing_ideographic_space"),
        pytest.param("C:\\x.exe\xa0", "x.exe\xa0", id="trailing_no_break_space"),
        pytest.param(r"\\?\C:\A\B", r"a\b", id="long_path_prefix"),
        pytest.param(r"\??\C:\Windows\x", r"windows\x", id="nt_object_prefix"),
        pytest.param(
            r"\DosDevices\C:\Windows\x.sys", r"windows\x.sys", id="dos_devices_prefix"
        ),
        pytest.param(
            r"\GLOBAL??\C:\Windows\x.sys",
            r"windows\x.sys",
            id="global_dos_devices_prefix",
        ),
        pytest.param(
            r"\dosdevices\c:\windows\x.sys",
            r"windows\x.sys",
            id="dos_devices_prefix_in_lower_case",
        ),
        pytest.param(r"\\.\D:\A\B", r"a\b", id="device_prefix"),
        pytest.param("//?/C:/A/B", r"a\b", id="long_path_prefix_with_forward_slashes"),
        pytest.param(
            r"\SystemRoot\System32\x.sys", r"windows\system32\x.sys", id="system_root"
        ),
        pytest.param(
            r"System32\drivers\x.sys",
            r"windows\system32\drivers\x.sys",
            id="bare_system32",
        ),
        pytest.param(r"C:\System32\x.exe", r"system32\x.exe", id="system32_on_a_drive"),
        pytest.param(r"\System32\x.exe", r"system32\x.exe", id="system32_at_the_root"),
        pytest.param(r"\\server\share\x.exe", "", id="share"),
        pytest.param(r"\\?\UNC\server\share\x.exe", "", id="long_path_share"),
        pytest.param(
            r"C:\Windows\System32\..\x.exe", r"windows\x.exe", id="parent_folder"
        ),
        pytest.param(r"C:\..\x.exe", "x.exe", id="above_the_volume_root"),
        pytest.param(r"C:\Windows\.\x.exe", r"windows\x.exe", id="current_folder"),
        pytest.param(r"C:\Windows\\x.exe", r"windows\x.exe", id="doubled_separator"),
        pytest.param("C:\\x.exe. .", "x.exe", id="trailing_dots_and_spaces"),
        pytest.param("C:\\Windows\\. .", "windows", id="last_name_of_dots_and_spaces"),
        pytest.param(r"C:\dir.\x.exe", r"dir\x.exe", id="inner_name_ending_in_a_dot"),
        pytest.param(r"C:\dir..\x.exe", r"dir..\x.exe", id="inner_name_ending_in_dots"),
        pytest.param(
            "C:\\dir \\x.exe", "dir \\x.exe", id="inner_name_ending_in_a_space"
        ),
        pytest.param(r"\\.\C:\Windows\..\x.exe", "x.exe", id="device_path_settled"),
        pytest.param(r"\\.\C:\..\x.exe", "", id="device_path_above_its_drive"),
        pytest.param(
            r"\\?\C:\Windows\..\x.exe", "", id="parent_after_long_path_prefix"
        ),
        pytest.param(
            r"\??\C:\Windows\..\x.exe", "", id="parent_after_nt_object_prefix"
        ),
        pytest.param(
            r"\DosDevices\C:\Windows\..\x.sys", "", id="parent_after_dos_devices_prefix"
        ),
        pytest.param(
            r"\\?\C:\Windows\.\x.exe", "", id="current_after_long_path_prefix"
        ),
        pytest.param(r"\\?\C:\Windows\\x.exe", "", id="doubled_after_long_path_prefix"),
        pytest.param(
            r"\SystemRoot\System32\..\x.sys", "", id="parent_after_system_root"
        ),
        pytest.param(r"\\?\C:\x.exe.", "x.exe.", id="dot_after_long_path_prefix"),
        pytest.param(
            '"\\\\?\\C:\\x.exe "', "x.exe ", id="quoted_blank_after_long_path_prefix"
        ),
    ],
)
def test_lookup_key_is_the_folded_path_below_the_volume_root(
    windows_path: str, expected: str
) -> None:
    """A key is the folded volume path of the file Windows opens, else empty."""
    assert mft_lookup_key(windows_path) == expected


def test_lookup_returns_the_record_of_a_path_in_any_spelling(tmp_path: Path) -> None:
    """A path matches its record whatever its drive, case, quoting or separators."""
    index = _index(
        tmp_path,
        build_file_record(0, parent=1, name="Evil")
        + build_file_record(1, parent=ROOT_RECORD, name="Tasks"),
    )
    expected = MftEntry(0, SI_MODIFIED_DT, FN_MODIFIED_DT)

    assert index.available is True
    assert index.lookup(r"C:\TASKS\evil") == expected
    assert index.lookup("Tasks/Evil") == expected
    assert index.lookup(r'"C:\Tasks\Evil"') == expected
    assert index.lookup(r"\??\C:\Tasks\Evil") == expected
    assert index.lookup(r"Tasks\Missing") is None


def test_path_spelled_with_8_3_aliases_finds_the_record_windows_opens(
    tmp_path: Path,
) -> None:
    """Each folder answers for the 8.3 aliases it lists, in any mix with long names."""
    index = _index(
        tmp_path,
        build_file_record(
            0,
            parent=ROOT_RECORD,
            name="",
            attributes=(
                file_name(ROOT_RECORD, "Program Files"),
                file_name(ROOT_RECORD, "PROGRA~1", namespace=DOS_NAMESPACE),
            ),
        )
        + build_file_record(1, parent=0, name="evil.exe")
        + build_file_record(
            2,
            parent=0,
            name="",
            attributes=(
                file_name(0, "evil payload.exe"),
                file_name(0, "EVILPA~1.EXE", namespace=DOS_NAMESPACE),
            ),
        ),
    )
    payload = MftEntry(2, None, FN_MODIFIED_DT)

    assert index.lookup(r"C:\PROGRA~1\evil.exe") == MftEntry(
        1, SI_MODIFIED_DT, FN_MODIFIED_DT
    )
    assert index.lookup(r"C:\Program Files\EVILPA~1.EXE") == payload
    assert index.lookup(r"C:\progra~1\evilpa~1.exe") == payload
    assert index.lookup(r"C:\EVILPA~1.EXE") is None


def test_alias_finds_the_win32_name_it_pairs_with(tmp_path: Path) -> None:
    """An 8.3 alias answers for its Win32 name though a hard link shares its folder."""
    index = _index(
        tmp_path,
        build_file_record(
            0,
            parent=ROOT_RECORD,
            name="",
            attributes=(
                file_name(ROOT_RECORD, "Long Name.txt"),
                file_name(ROOT_RECORD, "LONGNA~1.TXT", namespace=DOS_NAMESPACE),
                file_name(ROOT_RECORD, "other.txt", namespace=POSIX_NAMESPACE),
            ),
        ),
    )

    assert index.lookup(r"C:\LONGNA~1.TXT") == MftEntry(0, None, FN_MODIFIED_DT)
    assert index.lookup(r"C:\other.txt") == MftEntry(0, None, FN_MODIFIED_DT)


def test_share_path_finds_no_record_of_the_local_volume(tmp_path: Path) -> None:
    """A share path names a remote file, whatever the volume holds under that name."""
    index = _index(
        tmp_path,
        build_file_record(0, parent=ROOT_RECORD, name="server")
        + build_file_record(1, parent=0, name="share")
        + build_file_record(2, parent=1, name="evil.exe"),
    )

    assert index.lookup(r"C:\server\share\evil.exe") is not None
    assert index.lookup(r"\\server\share\evil.exe") is None
    assert index.lookup(r"\\?\UNC\server\share\evil.exe") is None


def test_every_link_of_a_hard_linked_file_is_found(tmp_path: Path) -> None:
    """A file reached through any of its hard links answers with its own record."""
    index = _index(
        tmp_path,
        build_file_record(0, parent=ROOT_RECORD, name="Windows")
        + build_file_record(1, parent=0, name="System32")
        + build_file_record(2, parent=0, name="WinSxS")
        + build_file_record(
            3,
            parent=ROOT_RECORD,
            name="",
            attributes=(file_name(1, "kernel32.dll"), file_name(2, "kernel32.dll")),
        ),
    )

    assert index.lookup(r"C:\Windows\System32\kernel32.dll") == MftEntry(
        3, None, FN_MODIFIED_DT
    )
    assert index.lookup(r"C:\Windows\WinSxS\kernel32.dll") == MftEntry(
        3, None, FN_MODIFIED_DT
    )


@pytest.mark.parametrize(
    ("first", "second"),
    [
        pytest.param("keylog.exe", "\u212aeylog.exe", id="kelvin_sign"),
        pytest.param("Strasse.dll", "Straße.dll", id="sharp_s"),
        pytest.param("svchost.exe", "\u017fvchost.exe", id="long_s"),
        pytest.param("\u0252.txt", "\u2c70.txt", id="pair_added_in_unicode_5_2"),
    ],
)
def test_names_ntfs_keeps_apart_each_find_their_own_record(
    tmp_path: Path, first: str, second: str
) -> None:
    """Names NTFS stores side by side in one folder each answer with their record."""
    index = _index(tmp_path, _mft(first, second))

    assert index.lookup(f"C:\\{first}") == MftEntry(0, SI_MODIFIED_DT, FN_MODIFIED_DT)
    assert index.lookup(f"C:\\{second}") == MftEntry(1, SI_MODIFIED_DT, FN_MODIFIED_DT)


def test_accented_capital_finds_the_lowercase_name(tmp_path: Path) -> None:
    """NTFS compares É and é as one letter, so either spelling finds the file."""
    index = _index(tmp_path, _mft("é.txt"))

    assert index.lookup(r"C:\É.TXT") == MftEntry(0, SI_MODIFIED_DT, FN_MODIFIED_DT)


@pytest.mark.parametrize(
    ("stored", "capital"),
    [
        pytest.param("\u2c30.txt", "\u2c00.txt", id="glagolitic_from_unicode_4_1"),
        pytest.param("\u1f80.txt", "\u1f88.txt", id="greek_with_ypogegrammeni"),
        pytest.param("\u04cf.txt", "\u04c0.txt", id="palochka_from_unicode_5_0"),
    ],
)
def test_capital_the_upcase_table_pairs_finds_the_stored_lowercase(
    tmp_path: Path, stored: str, capital: str
) -> None:
    """Both spellings of a case pair a Windows 11 volume folds find the one record."""
    index = _index(tmp_path, _mft(stored))

    assert index.lookup(f"C:\\{capital}") == MftEntry(0, SI_MODIFIED_DT, FN_MODIFIED_DT)
    assert index.lookup(f"C:\\{stored}") == index.lookup(f"C:\\{capital}")


def test_links_below_the_longest_paths_are_indexed_in_bounded_memory(
    tmp_path: Path,
) -> None:
    """Indexing links below 32,000-unit folder paths keeps no path text per link."""
    mft = nested_chain(["d" * NTFS_NAME_UNITS] * _DEEP_FOLDERS)
    first_file = CHAIN_START_RECORD + _DEEP_FOLDERS
    for file_index in range(_DEEP_FILES):
        names = (
            f"{file_index * _LINKS_PER_FILE + link:04x}"
            for link in range(_LINKS_PER_FILE)
        )
        mft += build_file_record(
            first_file + file_index,
            parent=CHAIN_START_RECORD,
            name="",
            attributes=tuple(file_name(CHAIN_START_RECORD, name) for name in names),
        )
    index = _index(tmp_path, mft)

    tracemalloc.start()
    try:
        assert index.available is True
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()

    assert peak < _INDEXING_PEAK_LIMIT
    deep_key = "\\".join(["d" * NTFS_NAME_UNITS] * _DEEP_FOLDERS + ["0000"])
    assert index.lookup(deep_key) == MftEntry(first_file, None, FN_MODIFIED_DT)


def test_lookup_retries_a_path_with_its_percent_escapes_decoded(tmp_path: Path) -> None:
    """A collected name that escapes a character still finds the record it names."""
    root = _image(tmp_path)
    _write_mft(root / "$MFT", "Evil Task", "100%25.exe")
    index = MftIndex(WindowsImage(root))

    assert index.lookup("Evil Task") == MftEntry(0, SI_MODIFIED_DT, FN_MODIFIED_DT)
    assert index.lookup("Evil%20Task") == index.lookup("Evil Task")
    assert index.lookup("100%25.exe") == MftEntry(1, SI_MODIFIED_DT, FN_MODIFIED_DT)
    assert index.lookup("Other%20Task") is None


def test_explicit_path_wins_over_a_discovered_mft(tmp_path: Path) -> None:
    """The $MFT an operator names is the one read, wherever another one lies."""
    root = _image(tmp_path)
    _write_mft(root / "$MFT", "discovered.exe")
    explicit = _write_mft(tmp_path / "external.mft", "explicit.exe")
    index = MftIndex(WindowsImage(root), explicit_path=explicit)

    assert index.lookup("explicit.exe") == MftEntry(0, SI_MODIFIED_DT, FN_MODIFIED_DT)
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
    """Collection tools put the $MFT and $LogFile beside the hives or close to them."""
    root = _image(tmp_path)
    mft = _write_mft(root.parent.joinpath(*location), "evil.exe")
    mft.with_name(mft.name.replace("MFT", "LogFile")).write_bytes(b"")
    index = MftIndex(WindowsImage(root))

    assert index.available is True
    assert index.lookup("evil.exe") == MftEntry(0, SI_MODIFIED_DT, FN_MODIFIED_DT)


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


def test_mft_three_folders_down_is_left_out(tmp_path: Path) -> None:
    """Discovery stops at two folders down, the rest of a collection left unwalked."""
    root = _image(tmp_path)
    _write_mft(root.parent / "a" / "b" / "c" / "$MFT", "evil.exe")
    index = MftIndex(WindowsImage(root))

    assert index.available is False
    assert index.lookup("evil.exe") is None


def test_mft_behind_a_link_is_left_out(tmp_path: Path) -> None:
    """A folder link beside the image is left unwalked, wherever it points."""
    root = _image(tmp_path)
    _write_mft(tmp_path / "elsewhere" / "$MFT", "evil.exe")
    link_directory(root.parent / "linked", tmp_path / "elsewhere")
    index = MftIndex(WindowsImage(root))

    assert index.available is False
    assert index.lookup("evil.exe") is None


def test_index_is_built_once(tmp_path: Path) -> None:
    """A multi-gigabyte $MFT is parsed once, on the first lookup."""
    root = _image(tmp_path)
    mft = _write_mft(root / "$MFT", "a.exe", "b.exe")
    index = MftIndex(WindowsImage(root))

    assert index.lookup("a.exe") is not None
    mft.unlink()

    assert index.lookup("b.exe") == MftEntry(1, SI_MODIFIED_DT, FN_MODIFIED_DT)
    assert index.available is True


@pytest.mark.parametrize(
    "content",
    [
        pytest.param(None, id="file_that_is_missing"),
        pytest.param(b"", id="empty_file"),
        pytest.param(b"an unrelated file" * 500, id="file_with_no_file_record"),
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
    """An image with no $MFT nearby has an unavailable index that finds no entry."""
    index = MftIndex(WindowsImage(_image(tmp_path)))

    assert index.available is False
    assert index.lookup(r"Windows\evil.exe") is None
