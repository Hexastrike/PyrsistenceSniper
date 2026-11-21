"""Tests for posix/filesystem.py: name decoding, in-image links, tri-state presence."""

from __future__ import annotations

from pathlib import Path

import pytest
from pyrsistencesniper.posix.filesystem import (
    PosixImage,
    decode_component,
    encode_component,
)

from .conftest import body_line, make_bodyfile, make_tree


def _can_symlink(directory: Path) -> bool:
    """Report whether this host lets the test user create symbolic links."""
    try:
        (directory / "probe").symlink_to("target")
    except OSError:
        return False
    (directory / "probe").unlink()
    return True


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


def test_a_genuine_percent_name_is_not_decoded() -> None:
    """A native file whose name looks escaped keeps its name."""
    # The escaping never emits %41, so this is a real name.
    assert decode_component("report%41.txt") == "report%41.txt"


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


def test_parent_references_cannot_climb_out_of_the_image(tmp_path: Path) -> None:
    """Dot-dot at the root stays at the root, as it does on a real system."""
    make_tree(tmp_path / "image", {"etc/hostname": "lab\n"})
    (tmp_path / "secret").write_text("host file", encoding="utf-8")
    image = PosixImage(tmp_path / "image")

    assert image.resolve("/../../etc/hostname") == "/etc/hostname"
    assert image.read_text("/../secret", 100) is None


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
def test_name_the_host_would_reinterpret_never_reaches_a_host_file(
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
    """A link the bodyfile records cannot point a read at the analyst's own disk."""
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
    """A collector that escaped a name is still read by the name the host used."""
    make_tree(tmp_path, {"etc/cron.d/job%3A1": "@reboot root /opt/x\n"})
    image = PosixImage(tmp_path)

    assert image.read_text("/etc/cron.d/job:1", 100) == "@reboot root /opt/x\n"
    assert image.list_names("/etc/cron.d") == ["job:1"]


def test_path_longer_than_any_system_accepts_names_nothing(tmp_path: Path) -> None:
    """An oversized path is refused before it is walked component by component."""
    make_tree(tmp_path, {"etc/hostname": "lab\n"})
    image = PosixImage(tmp_path)
    long_path = "/etc" + "/a" * 5000

    assert image.is_file(long_path) is not True
    assert image.read_text(long_path, 100) is None


def test_tree_symlinks_are_followed_inside_the_image(tmp_path: Path) -> None:
    """A real link in the tree is resolved inside the image from its link text."""
    if not _can_symlink(tmp_path):
        pytest.skip("this host does not allow creating symbolic links")
    make_tree(tmp_path, {"usr/bin/dash": "elf"})
    (tmp_path / "bin").symlink_to("usr/bin")
    (tmp_path / "usr" / "bin" / "sh").symlink_to("dash")
    image = PosixImage(tmp_path)

    assert image.resolve("/bin/sh") == "/usr/bin/dash"
    assert image.is_file("/bin/sh") is True
    assert image.holds_programs is True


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
    """Without programs or a bodyfile, a missing binary was simply not collected."""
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
            body_line("/bin", "lrwxrwxrwx", target="usr/bin"),
            body_line("/usr/bin/sh", "-rwxr-xr-x"),
        ],
    )
    image = PosixImage(tmp_path, bodyfile)

    assert image.is_file("/usr/bin/curl") is True
    assert image.is_file("/usr/bin/absent") is False
    assert image.is_file("/opt/unlisted/tool") is None
    # The bodyfile lists a shell on every host, which says nothing about the tree.
    assert image.holds_programs is False


def test_missing_target_in_a_whole_filesystem_is_absent(tmp_path: Path) -> None:
    """Where the tree holds the system's programs, a missing one is really missing."""
    make_tree(tmp_path, {"bin/sh": "elf"})
    image = PosixImage(tmp_path)

    assert image.holds_programs is True
    assert image.is_file("/usr/bin/absent") is False


def test_only_regular_files_are_opened(tmp_path: Path) -> None:
    """A directory under a file's name is never read or hashed."""
    make_tree(tmp_path, {"etc/cron.d/job/inner": "x"})
    image = PosixImage(tmp_path)

    assert image.read_bytes("/etc/cron.d/job", 100) is None
    assert image.sha256("/etc/cron.d/job") == ""


def test_file_past_the_limit_raises_and_is_never_taken_for_empty(
    tmp_path: Path,
) -> None:
    """A file past the read limit raises ValueError and an absent one answers None."""
    make_tree(tmp_path, {"etc/big": "x" * 200})
    image = PosixImage(tmp_path)

    with pytest.raises(ValueError, match="exceeds 100 bytes"):
        image.read_bytes("/etc/big", 100)
    assert image.read_bytes("/etc/big", 200) == b"x" * 200
    assert image.read_bytes("/etc/absent", 200) is None
