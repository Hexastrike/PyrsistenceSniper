"""Tests for linux/engine.py: the files a declared target selects, and who runs them."""

from __future__ import annotations

from pathlib import Path

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.linux.context import build_context
from pyrsistencesniper.linux.engine import FileHit, FileTarget, read_targets

from ..posix.conftest import body_line, make_tree

_ACCOUNTS = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
    "bin:x:2:2:bin:/:/usr/sbin/nologin\n"
)


def _hits(
    tmp_path: Path, files: dict[str, str], target: FileTarget, bodyfile: str = ""
) -> list[FileHit]:
    """Read one target over a tree with the accounts, the files and a bodyfile."""
    root = make_tree(tmp_path / "image", {"etc/passwd": _ACCOUNTS, **files})
    recorded = None
    if bodyfile:
        recorded = make_tree(tmp_path / "recorded", {"body.txt": bodyfile}) / "body.txt"
    return list(read_targets((target,), build_context(root, metadata_file=recorded)))


def test_directory_counts_for_the_files_directly_inside_it(tmp_path: Path) -> None:
    """A listed directory yields its files in name order and leaves subfolders out."""
    files = {
        "etc/profile.d/b.sh": "",
        "etc/profile.d/a.sh": "",
        "etc/profile.d/nested/c.sh": "",
    }

    hits = _hits(tmp_path, files, FileTarget(paths=("/etc/profile.d",)))

    assert hits == [
        FileHit("/etc/profile.d/a.sh", "/etc/profile.d/a.sh", AccessLevel.ROOT),
        FileHit("/etc/profile.d/b.sh", "/etc/profile.d/b.sh", AccessLevel.ROOT),
    ]


def test_listed_file_counts_where_the_tree_holds_it(tmp_path: Path) -> None:
    """A listed file yields itself, and a listed file the tree lacks yields nothing."""
    target = FileTarget(paths=("/etc/rc.local", "/etc/rc.d/rc.local"))

    hits = _hits(tmp_path, {"etc/rc.local": ""}, target)

    assert hits == [FileHit("/etc/rc.local", "/etc/rc.local", AccessLevel.ROOT)]


def test_hit_carries_the_path_its_links_lead_to(tmp_path: Path) -> None:
    """A file reached through a recorded link resolves to the file the link names."""
    link = body_line("/etc/rc.local", "lrwxrwxrwx", target="rc.d/rc.local")

    hits = _hits(
        tmp_path,
        {"etc/rc.d/rc.local": ""},
        FileTarget(paths=("/etc/rc.local",)),
        bodyfile=f"{link}\n",
    )

    assert hits == [FileHit("/etc/rc.local", "/etc/rc.d/rc.local", AccessLevel.ROOT)]


def test_per_user_path_is_read_below_every_home_as_its_account(tmp_path: Path) -> None:
    """Root's home runs as root and every other home as a user, / included."""
    files = {"root/.bashrc": "", "home/alice/.bashrc": "", ".bashrc": ""}

    hits = _hits(tmp_path, files, FileTarget(paths=(".bashrc",), per_user=True))

    assert hits == [
        FileHit("/root/.bashrc", "/root/.bashrc", AccessLevel.ROOT),
        FileHit("/home/alice/.bashrc", "/home/alice/.bashrc", AccessLevel.USER),
        FileHit("/.bashrc", "/.bashrc", AccessLevel.USER),
    ]
