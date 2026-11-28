"""Tests for posix/filesystem.py: name decoding, in-image links, tri-state presence."""

from __future__ import annotations

import errno
import hashlib
import os
import tracemalloc
from collections.abc import Iterator
from pathlib import Path
from typing import NoReturn

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.filesystem import io_path
from pyrsistencesniper.posix import filesystem as posix_filesystem
from pyrsistencesniper.posix.filesystem import (
    PosixImage,
    decode_component,
    encode_component,
)
from pyrsistencesniper.posix.paths import join_path

from ..conftest import link_directory, remove_over_length_tree
from .conftest import body_line, make_bodyfile, make_tree

_TAIL_OVER_PATH_MAX = "/a" * 2100
_TAIL_UNDER_PATH_MAX = ("/" + "p" * 49) * 80
_CACHE_BUDGET_BYTES = 1 << 19
_SMALL_PATH_MAX = 16
_CHAIN_DEPTH = 300
_MAX_PROBE_PASSES = 4


class _ProbeCountingEntries(dict[str, posix_filesystem._HostEntry | None]):
    """An entry cache that sums the key characters of its membership checks."""

    def __init__(self) -> None:
        """Start with no key character counted."""
        super().__init__()
        self.probed_characters = 0

    def __contains__(self, key: object) -> bool:
        """Add the characters of one checked key, then answer the check."""
        if isinstance(key, str):
            self.probed_characters += len(key)
        return super().__contains__(key)


def _can_symlink(directory: Path) -> bool:
    """Report whether this host lets the test user create symbolic links."""
    try:
        (directory / "probe").symlink_to("target")
    except OSError:
        return False
    (directory / "probe").unlink()
    return True


def _refuse(path: Path) -> NoReturn:
    """Fail as the host fails a read it refuses."""
    raise PermissionError(f"refused: {path}")


def _make_folder_chain(root: Path) -> list[str]:
    """Create _CHAIN_DEPTH nested folders below root and return their names."""
    names = ["a"] * _CHAIN_DEPTH
    io_path(root.joinpath(*names)).mkdir(parents=True)
    return names


@pytest.fixture
def directory_checks(monkeypatch: pytest.MonkeyPatch) -> list[os.stat_result]:
    """Record the status of every folder a lookup checks before it descends."""
    checked: list[os.stat_result] = []
    is_directory = posix_filesystem._is_directory

    def counted(status: os.stat_result) -> bool:
        """Record one directory check, then answer it."""
        checked.append(status)
        return is_directory(status)

    monkeypatch.setattr(posix_filesystem, "_is_directory", counted)
    return checked


@pytest.mark.parametrize(
    ("real", "stored"),
    [
        (".bashrc", "%2Ebashrc"),
        ("libc6:amd64.list", "libc6%3Aamd64.list"),
        ("dev-disk-by\\x2duuid.device", "dev-disk-by%5Cx2duuid.device"),
        ("trailing.", "trailing%2E"),
        ("plain.conf", "plain.conf"),
        ("50%off", "50%25off"),
    ],
)
def test_zip_safe_names_round_trip(real: str, stored: str) -> None:
    """Every name a zip-based collector escapes decodes back to the real one."""
    assert encode_component(real) == stored
    assert decode_component(stored) == real


def test_percent_sequence_the_escaping_leaves_keeps_its_name() -> None:
    """A name holding %41 keeps it, since the escaping leaves the letter A unescaped."""
    assert decode_component("report%41.txt") == "report%41.txt"


@pytest.mark.parametrize("stored", ["job%2Fx", "%2E", "%2E%2E"])
def test_escape_of_path_syntax_keeps_its_stored_name(stored: str) -> None:
    """A name that would unescape into a slash, a dot or two dots keeps its spelling."""
    assert decode_component(stored) == stored


@pytest.mark.parametrize(
    "windows_host", [False, True], ids=["posix_host", "windows_host"]
)
def test_every_listed_name_reads_back_its_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, windows_host: bool
) -> None:
    """Each name a directory lists reads the file stored for it, on either host."""
    monkeypatch.setattr(posix_filesystem, "on_windows", lambda: windows_host)
    listed_as = {
        "plain": "plain",
        "job%": "job%",
        "job%2Fx": "job%2Fx",
        "%2Ebashrc": ".bashrc",
        "job%3A1": "job:1",
    }
    make_tree(tmp_path, {f"etc/cron.d/{stored}": f"{stored}\n" for stored in listed_as})
    image = PosixImage(tmp_path)

    contents_by_name = {
        name: image.read_text(f"/etc/cron.d/{name}", 100)
        for name in image.list_names("/etc/cron.d")
    }

    assert contents_by_name == {
        listed: f"{stored}\n" for stored, listed in listed_as.items()
    }


def test_files_stored_under_escaped_names_are_read_by_real_path(
    tmp_path: Path,
) -> None:
    """A dotfile a collector stored as %2E... is found under its real path."""
    make_tree(tmp_path, {"home/alice/%2Ebashrc": "alias ll=ls\n"})
    image = PosixImage(tmp_path)

    assert image.read_text("/home/alice/.bashrc", 100) == "alias ll=ls\n"
    assert image.list_names("/home/alice") == [".bashrc"]


def test_absolute_recorded_link_stays_inside_the_image(tmp_path: Path) -> None:
    """A link to an absolute path leads to the file inside the image."""
    make_tree(tmp_path, {"usr/lib/systemd/system/evil.service": "unit\n"})
    bodyfile = make_bodyfile(
        tmp_path,
        [
            body_line(
                "/etc/systemd/system/evil.service",
                "lrwxrwxrwx",
                target="/usr/lib/systemd/system/evil.service",
            )
        ],
    )
    image = PosixImage(tmp_path, bodyfile)

    assert image.resolve("/etc/systemd/system/evil.service") == (
        "/usr/lib/systemd/system/evil.service"
    )
    assert image.read_text("/etc/systemd/system/evil.service", 100) == "unit\n"
    assert image.link_target("/etc/systemd/system/evil.service") == (
        "/usr/lib/systemd/system/evil.service"
    )


def test_parent_references_stop_at_the_image_root(tmp_path: Path) -> None:
    """Dot-dot at the root stays at the root, as it does on a real system."""
    make_tree(tmp_path / "image", {"etc/hostname": "lab\n"})
    (tmp_path / "secret").write_text("host file", encoding="utf-8")
    image = PosixImage(tmp_path / "image")

    assert image.resolve("/../../etc/hostname") == "/etc/hostname"
    assert image.read_text("/../secret", 100) is None


def test_image_root_has_no_link_target(tmp_path: Path) -> None:
    """The image root names no link, so its link target is empty."""
    make_tree(tmp_path, {"etc/hostname": "lab\n"})
    image = PosixImage(tmp_path)

    assert image.link_target("/") == ""


@pytest.mark.parametrize(
    "image_path",
    [
        "/etc/..\\..\\secret",
        "/etc/{drive_path}",
        "/etc/{drive_path}:stream",
        "/etc/secret.",
        "/etc/secret ",
    ],
)
def test_name_the_host_would_reinterpret_stays_inside_the_image(
    tmp_path: Path, image_path: str
) -> None:
    """A component holding a backslash, a drive or a trailing dot stays in the image."""
    make_tree(tmp_path / "image", {"etc/hostname": "lab\n", "etc/secret": "inside\n"})
    outside = tmp_path / "secret"
    outside.write_text("host file", encoding="utf-8")
    image = PosixImage(tmp_path / "image")
    hostile = image_path.replace("{drive_path}", str(outside))

    assert image.read_text(hostile, 100) is None
    assert image.sha256(hostile) == ""
    assert image.is_file(hostile) is not True


def test_recorded_link_to_a_host_spelled_target_stays_in_the_image(
    tmp_path: Path,
) -> None:
    """A link the bodyfile records to a host path leads a read inside the image."""
    make_tree(tmp_path / "image", {"etc/hostname": "lab\n"})
    outside = tmp_path / "notes.txt"
    outside.write_text("* * * * * root /host/file\n", encoding="utf-8")
    bodyfile = make_bodyfile(
        tmp_path,
        [body_line("/etc/crontab", "lrwxrwxrwx", target=f"/etc/{outside}")],
    )
    image = PosixImage(tmp_path / "image", bodyfile)

    assert image.read_text("/etc/crontab", 1000) is None
    assert image.sha256("/etc/crontab") == ""


def test_name_with_reserved_characters_is_found_under_its_escaped_spelling(
    tmp_path: Path,
) -> None:
    """A name a collector escaped is still read by its real name."""
    make_tree(tmp_path, {"etc/cron.d/job%3A1": "@reboot root /opt/x\n"})
    image = PosixImage(tmp_path)

    assert image.read_text("/etc/cron.d/job:1", 100) == "@reboot root /opt/x\n"
    assert image.list_names("/etc/cron.d") == ["job:1"]


@pytest.mark.parametrize(
    "image_path", ["/ETC/HOSTNAME", "/etc/HOSTNAME", "/Etc/hostname"]
)
def test_name_in_another_letter_case_finds_no_file(
    tmp_path: Path, image_path: str
) -> None:
    """A path spelled in another letter case finds no file, as on Linux."""
    make_tree(tmp_path, {"etc/hostname": "lab\n", "bin/sh": "elf"})
    image = PosixImage(tmp_path)

    assert image.is_file(image_path) is False
    assert image.read_text(image_path, 100) is None


def test_device_name_the_bodyfile_records_is_a_file(tmp_path: Path) -> None:
    """A file named NUL, which a Windows host opens as its null device, is a file."""
    make_tree(tmp_path / "image", {"usr/bin/curl": "elf", "bin/sh": "elf"})
    bodyfile = make_bodyfile(tmp_path, [body_line("/usr/bin/NUL", "r/rrwxr-xr-x")])
    image = PosixImage(tmp_path / "image", bodyfile)

    assert image.is_file("/usr/bin/NUL") is True
    assert image.read_bytes("/usr/bin/NUL", 100) is None


def test_name_holding_a_nul_byte_names_no_file(tmp_path: Path) -> None:
    """A component holding a NUL byte, which no listing holds, names no file."""
    make_tree(tmp_path, {"etc/hostname": "lab\n", "bin/sh": "elf"})
    image = PosixImage(tmp_path)

    assert image.is_file("/etc/host\x00name") is False
    assert image.read_text("/etc/host\x00name", 100) is None


def test_path_longer_than_any_system_accepts_names_nothing(tmp_path: Path) -> None:
    """An oversized path is refused before it is walked component by component."""
    make_tree(tmp_path, {"etc/hostname": "lab\n"})
    image = PosixImage(tmp_path)
    long_path = "/etc" + _TAIL_OVER_PATH_MAX

    assert image.is_file(long_path) is not True
    assert image.read_text(long_path, 100) is None


@pytest.mark.parametrize(
    ("longest", "too_long"),
    [
        pytest.param(
            "a" * (_SMALL_PATH_MAX - 2), "a" * (_SMALL_PATH_MAX - 1), id="ascii"
        ),
        pytest.param(
            "é" * ((_SMALL_PATH_MAX - 2) // 2),
            "a" + "é" * ((_SMALL_PATH_MAX - 2) // 2),
            id="two_byte_letters",
        ),
    ],
)
def test_path_of_path_max_bytes_names_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, longest: str, too_long: str
) -> None:
    """A path of PATH_MAX bytes names nothing, and one byte less names its file."""
    make_tree(tmp_path, {longest: "read\n", too_long: "unread\n"})
    monkeypatch.setattr(posix_filesystem, "PATH_MAX", _SMALL_PATH_MAX)
    image = PosixImage(tmp_path)

    assert image.read_text(f"/{longest}", 100) == "read\n"
    assert image.read_text(f"/{too_long}", 100) is None


@pytest.mark.parametrize(
    ("name", "resolved"),
    [
        pytest.param("\udcff" * 10, "/usr/lib/" + "\udcff" * 10, id="raw_bytes"),
        pytest.param("\ud800" * 4, "/lib/" + "\ud800" * 4, id="lone_surrogates"),
    ],
)
def test_path_max_counts_a_raw_byte_once_and_a_lone_surrogate_three_times(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, resolved: str
) -> None:
    """PATH_MAX counts a raw byte as one byte and a lone surrogate as three."""
    make_tree(tmp_path / "image", {"etc/hostname": "lab\n"})
    bodyfile = make_bodyfile(
        tmp_path, [body_line("/lib", "lrwxrwxrwx", target="usr/lib")]
    )
    monkeypatch.setattr(posix_filesystem, "PATH_MAX", _SMALL_PATH_MAX)
    image = PosixImage(tmp_path / "image", bodyfile)

    assert image.resolve(f"/lib/{name}") == resolved


def test_overlong_path_keeps_its_spelling_past_recorded_links(tmp_path: Path) -> None:
    """An overlong path is left as written, though the bodyfile records a link on it."""
    make_tree(tmp_path / "image", {"etc/hostname": "lab\n"})
    bodyfile = make_bodyfile(
        tmp_path, [body_line("/lib", "lrwxrwxrwx", target="usr/lib")]
    )
    image = PosixImage(tmp_path / "image", bodyfile)
    overlong = "/lib" + _TAIL_OVER_PATH_MAX

    assert image.real_path(overlong) == overlong
    assert image.metadata(overlong) is None


@pytest.mark.parametrize(
    ("link", "target"),
    [
        pytest.param("/" + "a" * (_SMALL_PATH_MAX - 2), "etc", id="under_path_max"),
        pytest.param("/" + "a" * (_SMALL_PATH_MAX - 1), "", id="at_path_max"),
    ],
)
def test_recorded_link_at_path_max_bytes_has_no_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, link: str, target: str
) -> None:
    """A recorded link of PATH_MAX bytes has no target, and one byte shorter has one."""
    make_tree(tmp_path / "image", {"etc/hostname": "lab\n"})
    bodyfile = make_bodyfile(tmp_path, [body_line(link, "lrwxrwxrwx", target="etc")])
    monkeypatch.setattr(posix_filesystem, "PATH_MAX", _SMALL_PATH_MAX)
    image = PosixImage(tmp_path / "image", bodyfile)

    assert image.link_target(link) == target


def test_recorded_file_at_path_max_bytes_stays_unconfirmed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A file recorded at PATH_MAX bytes stays unconfirmed and has no metadata."""
    overlong = "/" + "a" * (_SMALL_PATH_MAX - 1)
    make_tree(tmp_path / "image", {"etc/hostname": "lab\n"})
    bodyfile = make_bodyfile(tmp_path, [body_line(overlong, "-rwxr-xr-x")])
    monkeypatch.setattr(posix_filesystem, "PATH_MAX", _SMALL_PATH_MAX)
    image = PosixImage(tmp_path / "image", bodyfile)

    assert image.is_file(overlong) is not True
    assert image.metadata(overlong) is None


def test_recorded_folder_at_path_max_bytes_lists_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A folder the bodyfile records at PATH_MAX bytes lists none of its names."""
    overlong = "/" + "d" * (_SMALL_PATH_MAX - 1)
    make_tree(tmp_path / "image", {"etc/hostname": "lab\n"})
    bodyfile = make_bodyfile(
        tmp_path,
        [body_line(overlong, "drwxr-xr-x"), body_line(f"{overlong}/x")],
    )
    monkeypatch.setattr(posix_filesystem, "PATH_MAX", _SMALL_PATH_MAX)
    image = PosixImage(tmp_path / "image", bodyfile)

    assert image.list_names(overlong) == []


def test_file_copy_of_a_recorded_link_resolves_to_the_link_target(
    tmp_path: Path,
) -> None:
    """A tree file the bodyfile records as a link resolves to the recorded target."""
    make_tree(
        tmp_path / "image",
        {"etc/rc.local": "copy\n", "etc/rc.d/rc.local": "copy\n"},
    )
    bodyfile = make_bodyfile(
        tmp_path,
        [
            body_line("/etc/rc.local", "lrwxrwxrwx", target="rc.d/rc.local"),
            body_line("/etc/rc.d/rc.local", "-rwxr-xr-x"),
        ],
    )
    image = PosixImage(tmp_path / "image", bodyfile)

    assert image.resolve("/etc/rc.local") == "/etc/rc.d/rc.local"
    assert image.link_target("/etc/rc.local") == "rc.d/rc.local"


def test_tree_file_the_bodyfile_records_as_a_file_stays_unresolved(
    tmp_path: Path,
) -> None:
    """A tree file the bodyfile records as a file resolves to its own path."""
    make_tree(tmp_path / "image", {"etc/hostname": "lab\n"})
    bodyfile = make_bodyfile(tmp_path, [body_line("/etc/hostname")])
    image = PosixImage(tmp_path / "image", bodyfile)

    assert image.resolve("/etc/hostname") == "/etc/hostname"
    assert image.link_target("/etc/hostname") == ""


def test_long_paths_below_a_missing_folder_keep_the_cache_small(tmp_path: Path) -> None:
    """Paths below a folder the tree lacks cache that folder, whatever their length."""
    make_tree(tmp_path, {"etc/hostname": "lab\n"})
    image = PosixImage(tmp_path)

    tracemalloc.start()
    try:
        for count in range(10):
            image.is_file(f"/etc/missing{count}{_TAIL_UNDER_PATH_MAX}")
        retained, _peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert retained < _CACHE_BUDGET_BYTES


def test_lookup_through_nested_folders_checks_each_folder_once(
    tmp_path: Path, directory_checks: list[os.stat_result]
) -> None:
    """A file below hundreds of nested folders is read with one check per folder."""
    parts = [*_make_folder_chain(tmp_path), "x"]
    leaf = tmp_path.joinpath(*parts)
    io_path(leaf).write_bytes(b"deep\n")
    image = PosixImage(tmp_path)

    try:
        assert image.read_bytes(join_path(parts), 100) == b"deep\n"
        assert len(directory_checks) <= len(parts)
    finally:
        remove_over_length_tree(leaf, tmp_path)


def test_lookup_below_a_missing_folder_checks_only_the_folders_above_it(
    tmp_path: Path, directory_checks: list[os.stat_result]
) -> None:
    """A lookup checks the folders above a missing one once, and none below it."""
    chain = _make_folder_chain(tmp_path)
    missing = tmp_path.joinpath(*chain, "missing")
    image = PosixImage(tmp_path)

    try:
        assert image.read_text(join_path([*chain, "missing", *chain]), 100) is None
        assert len(directory_checks) <= len(chain) + 1
    finally:
        remove_over_length_tree(missing, tmp_path)


def test_lookup_of_a_path_stretched_past_path_max_by_links_stays_linear(
    tmp_path: Path,
) -> None:
    """A path stretched past PATH_MAX by links is looked up linearly after a miss."""
    make_tree(tmp_path / "image", {"bin/sh": "elf"})
    bodyfile = make_bodyfile(
        tmp_path,
        [
            body_line("/l1", "lrwxrwxrwx", target=f"l2{_TAIL_UNDER_PATH_MAX}"),
            body_line("/l2", "lrwxrwxrwx", target=f"l3{_TAIL_UNDER_PATH_MAX}"),
        ],
    )
    image = PosixImage(tmp_path / "image", bodyfile)
    entries = _ProbeCountingEntries()
    image._entries = entries
    stretched = image.resolve("/l1")
    image.is_file("/etc/missing/x")
    entries.probed_characters = 0

    assert image.is_file("/l1") is False
    assert entries.probed_characters <= _MAX_PROBE_PASSES * len(stretched)


def test_tree_symlinks_are_followed_inside_the_image(tmp_path: Path) -> None:
    """A real link in the tree is resolved inside the image from its link text."""
    if not _can_symlink(tmp_path):
        pytest.skip("this host refuses symbolic links to the test user")
    make_tree(tmp_path, {"usr/bin/dash": "elf"})
    (tmp_path / "bin").symlink_to("usr/bin")
    (tmp_path / "usr" / "bin" / "sh").symlink_to("dash")
    image = PosixImage(tmp_path)

    assert image.resolve("/bin/sh") == "/usr/bin/dash"
    assert image.is_file("/bin/sh") is True
    assert image.holds_programs is True


def test_tree_link_to_a_host_path_is_followed_inside_the_image(tmp_path: Path) -> None:
    """A link the tree holds to an absolute host path leads inside the image."""
    outside = make_tree(tmp_path / "outside", {"secret.txt": "host\n"})
    make_tree(tmp_path / "image", {"etc/hostname": "lab\n"})
    link_directory(tmp_path / "image" / "etc" / "linked", outside)
    image = PosixImage(tmp_path / "image")

    assert image.link_target("/etc/linked") != ""
    assert image.read_text("/etc/linked/secret.txt", 100) is None


def test_link_whose_target_is_unreadable_lists_nothing_of_the_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A tree link whose target text is unreadable keeps its host target unlisted."""
    outside = make_tree(tmp_path / "outside", {"secret.txt": "host\n"})
    make_tree(tmp_path / "image", {"etc/hostname": "lab\n"})
    link_directory(tmp_path / "image" / "etc" / "linked", outside)
    monkeypatch.setattr(Path, "readlink", _refuse)
    image = PosixImage(tmp_path / "image")

    assert image.list_names("/etc/linked") == []


def test_a_stored_directory_wins_over_a_recorded_link(tmp_path: Path) -> None:
    """Files a collector kept under /lib are read there though /lib was a link."""
    make_tree(tmp_path, {"lib/systemd/system/cron.service": "[Service]\n"})
    bodyfile = make_bodyfile(
        tmp_path,
        [
            body_line("/lib", "lrwxrwxrwx", target="usr/lib"),
            body_line("/usr/lib/systemd/system/cron.service", modified=1_700_000_000),
        ],
    )
    image = PosixImage(tmp_path, bodyfile)

    assert image.read_text("/lib/systemd/system/cron.service", 100) == "[Service]\n"
    recorded = image.metadata("/lib/systemd/system/cron.service")
    assert recorded is not None
    assert recorded.modified == 1_700_000_000


def test_missing_target_in_a_triage_tree_is_unknown(tmp_path: Path) -> None:
    """A tree without programs or a bodyfile leaves a missing binary unknown."""
    make_tree(tmp_path, {"etc/crontab": "\n"})
    image = PosixImage(tmp_path)

    assert image.holds_programs is False
    assert image.is_file("/usr/bin/curl") is None


def test_bodyfile_settles_presence_for_uncollected_paths(tmp_path: Path) -> None:
    """A bodyfile says a binary exists, and that a listed directory lacks another."""
    make_tree(tmp_path, {"etc/crontab": "\n"})
    bodyfile = make_bodyfile(
        tmp_path,
        [
            body_line("/usr/bin", "drwxr-xr-x"),
            body_line("/usr/bin/curl", "-rwxr-xr-x"),
        ],
    )
    image = PosixImage(tmp_path, bodyfile)

    assert image.is_file("/usr/bin/curl") is True
    assert image.is_file("/usr/bin/absent") is False
    assert image.is_file("/opt/unlisted/tool") is None


def test_shell_the_bodyfile_alone_records_counts_no_programs(tmp_path: Path) -> None:
    """A /bin/sh the bodyfile alone lists leaves the tree counted without programs."""
    make_tree(tmp_path / "image", {"etc/crontab": "\n"})
    bodyfile = make_bodyfile(
        tmp_path,
        [
            body_line("/bin", "lrwxrwxrwx", target="usr/bin"),
            body_line("/usr/bin/sh", "-rwxr-xr-x"),
        ],
    )
    image = PosixImage(tmp_path / "image", bodyfile)

    assert image.holds_programs is False


def test_file_and_folder_fls_records_are_typed_like_find_ones(tmp_path: Path) -> None:
    """fls types a regular file r where find writes a dash, and both mean a file."""
    make_tree(tmp_path / "image", {"etc/crontab": "\n"})
    bodyfile = make_bodyfile(
        tmp_path,
        [
            body_line("/usr/bin", "d/drwxr-xr-x"),
            body_line("/usr/bin/curl", "r/rrwxr-xr-x"),
        ],
    )
    image = PosixImage(tmp_path / "image", bodyfile)

    assert image.is_file("/usr/bin/curl") is True
    assert image.is_dir("/usr/bin/curl") is False
    assert image.is_dir("/usr/bin") is True
    assert image.is_file("/usr/bin/absent") is False


def test_missing_target_in_a_whole_filesystem_is_absent(tmp_path: Path) -> None:
    """Where the tree holds the system's programs, a missing one is really missing."""
    make_tree(tmp_path, {"bin/sh": "elf"})
    image = PosixImage(tmp_path)

    assert image.holds_programs is True
    assert image.is_file("/usr/bin/absent") is False


def test_only_regular_files_are_opened(tmp_path: Path) -> None:
    """A directory under a file's name is left unread, unhashed and unsized."""
    make_tree(tmp_path, {"etc/cron.d/job/inner": "x"})
    image = PosixImage(tmp_path)

    assert image.read_bytes("/etc/cron.d/job", 100) is None
    assert image.sha256("/etc/cron.d/job") == ""
    assert image.size("/etc/cron.d/job") is None


def test_collected_file_is_typed_sized_and_hashed(tmp_path: Path) -> None:
    """A collected file has its size and SHA-256, and a path below it names nothing."""
    make_tree(tmp_path, {"etc/hostname": "lab\n"})
    image = PosixImage(tmp_path)

    assert (image.is_file("/etc/hostname"), image.is_dir("/etc")) == (True, True)
    assert image.size("/etc/hostname") == len("lab\n")
    assert image.sha256("/etc/hostname") == hashlib.sha256(b"lab\n").hexdigest()
    assert image.read_text("/etc/hostname/inner", 100) is None


def test_hash_of_a_file_the_host_refuses_is_empty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A regular file whose read the host refuses yields an empty digest."""
    make_tree(tmp_path, {"etc/hostname": "lab\n"})
    monkeypatch.setattr(posix_filesystem, "sha256_of", _refuse)
    image = PosixImage(tmp_path)

    assert image.sha256("/etc/hostname") == ""


def test_folder_the_host_refuses_to_list_is_skipped_with_its_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A folder the host refuses to list is a skipped path, and its files go unread."""
    make_tree(tmp_path, {"root/.bashrc": "alias ll=ls\n"})
    refused = tmp_path / "root"
    scandir = os.scandir

    def refusing(path: Path) -> Iterator[os.DirEntry[str]]:
        """Refuse to list the folder under test, and list any other."""
        if Path(path) == refused:
            raise PermissionError(errno.EACCES, "listing refused", str(path))
        return scandir(path)

    monkeypatch.setattr(os, "scandir", refusing)
    image = PosixImage(tmp_path)

    assert image.read_text("/root/.bashrc", 100) is None
    assert list(ledger.skipped_paths()) == [str(refused)]


def test_listed_file_whose_status_the_host_refuses_is_left_unread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A file its folder lists is left unread when the host refuses its status."""
    make_tree(tmp_path, {"etc/hostname": "lab\n"})
    lstat = Path.lstat

    def refusing(path: Path) -> os.stat_result:
        """Refuse the status of the file under test, and give any other."""
        if path.name == "hostname":
            raise PermissionError(errno.EACCES, "status refused", str(path))
        return lstat(path)

    monkeypatch.setattr(Path, "lstat", refusing)
    image = PosixImage(tmp_path)

    assert image.read_text("/etc/hostname", 100) is None


def test_file_root_stays_a_file_after_a_lookup_below_it(tmp_path: Path) -> None:
    """A file root stays a file after a lookup below it, which finds nothing."""
    root = tmp_path / "image"
    root.write_text("not a tree\n", encoding="utf-8")
    image = PosixImage(root)

    assert image.read_text("/etc/hostname", 100) is None
    assert image.is_file("/") is True


def test_image_root_the_host_lacks_holds_nothing(tmp_path: Path) -> None:
    """An image whose root is missing reads no file and holds no programs."""
    image = PosixImage(tmp_path / "absent")

    assert image.read_text("/etc/hostname", 100) is None
    assert image.holds_programs is False


def test_names_of_a_directory_join_the_tree_and_the_bodyfile(tmp_path: Path) -> None:
    """A directory lists what the tree stores and what the bodyfile recorded in it."""
    make_tree(tmp_path / "image", {"etc/cron.d/collected": "\n"})
    bodyfile = make_bodyfile(tmp_path, [body_line("/etc/cron.d/recorded")])
    image = PosixImage(tmp_path / "image", bodyfile)

    assert image.list_names("/etc/cron.d") == ["collected", "recorded"]


def test_file_past_the_limit_raises_and_an_absent_one_reads_none(
    tmp_path: Path,
) -> None:
    """A file past the read limit raises ValueError and an absent one answers None."""
    make_tree(tmp_path, {"etc/big": "x" * 200})
    image = PosixImage(tmp_path)

    with pytest.raises(ValueError, match="exceeds 100 bytes"):
        image.read_bytes("/etc/big", 100)
    assert image.read_bytes("/etc/big", 200) == b"x" * 200
    assert image.read_bytes("/etc/absent", 200) is None
