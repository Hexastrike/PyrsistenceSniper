"""Tests for linux/context.py: detection, accounts, hostname and source inventory."""

from __future__ import annotations

from pathlib import Path

from pyrsistencesniper.core.models import SourceStatus
from pyrsistencesniper.linux.context import build_context, detects
from pyrsistencesniper.posix.passwd import parse_passwd

from ..posix.conftest import body_line, make_tree

_ACCOUNTS = """\
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
alice:x:1000:1000:Alice,,,:/home/alice:/bin/bash
broken line
"""


def _image(tmp_path: Path, files: dict[str, str]) -> Path:
    """Build a tree under its own folder, so nothing beside it is discovered."""
    return make_tree(tmp_path / "image", files)


def test_detects_a_linux_root_and_nothing_else(tmp_path: Path) -> None:
    """A directory with an account list is a Linux root; an empty one is not."""
    root = _image(tmp_path, {"etc/passwd": _ACCOUNTS})

    assert detects(root) is True
    assert detects(tmp_path) is False
    assert detects(root / "etc" / "passwd") is False


def test_passwd_lines_become_accounts() -> None:
    """Seven-field lines are accounts; anything else is skipped."""
    accounts = parse_passwd(_ACCOUNTS)

    assert [account.name for account in accounts] == ["root", "daemon", "alice"]
    assert accounts[0].is_superuser
    assert accounts[2].home == "/home/alice"


def test_home_without_an_account_is_still_walked(tmp_path: Path) -> None:
    """A directory-service or deleted user's home keeps its startup files."""
    root = _image(
        tmp_path,
        {
            "etc/passwd": _ACCOUNTS,
            "root/.bashrc": "",
            "home/alice/.bashrc": "",
            "home/ghost/.bashrc": "",
        },
    )

    context = build_context(root)

    homes = {account.home: account for account in context.user_homes}
    assert set(homes) == {"/root", "/home/alice", "/home/ghost"}
    assert homes["/home/ghost"].uid == -1
    assert homes["/home/alice"].uid == 1000


def test_hostname_comes_from_the_image_unless_overridden(tmp_path: Path) -> None:
    """The image names its host; the analyst's override wins when given."""
    root = _image(tmp_path, {"etc/passwd": _ACCOUNTS, "etc/hostname": "web01\n"})

    assert build_context(root).hostname == "web01"
    assert build_context(root, hostname="CASE-7").hostname == "CASE-7"


def test_triage_tree_is_caveated_not_failed(tmp_path: Path) -> None:
    """A collection without programs is reported as such and costs no checks."""
    root = _image(tmp_path, {"etc/passwd": _ACCOUNTS})

    records = {record.name: record for record in build_context(root).inventory()}

    assert records["accounts"].status is SourceStatus.OPENED
    assert records["filesystem"].caveat == "Programs were not collected"
    assert not any(record.loses_coverage for record in records.values())


def test_missing_account_list_costs_coverage(tmp_path: Path) -> None:
    """Without /etc/passwd the per-user checks saw nothing, and the scan says so."""
    root = _image(tmp_path, {"etc/os-release": "ID=debian\n"})

    records = {record.name: record for record in build_context(root).inventory()}

    assert records["accounts"].status is SourceStatus.NOT_COLLECTED
    assert records["accounts"].loses_coverage


def test_bodyfile_beside_the_root_is_used_when_it_matches(tmp_path: Path) -> None:
    """A sibling bodyfile describing this tree is picked up without being named."""
    root = _image(tmp_path, {"etc/passwd": _ACCOUNTS})
    make_tree(
        tmp_path,
        {
            "bodyfile/bodyfile.txt": body_line("/etc/passwd").replace(
                "|10|", f"|{len(_ACCOUNTS)}|"
            )
            + "\n"
        },
    )

    assert build_context(root).filesystem.bodyfile is not None


def test_bodyfile_of_another_host_is_ignored(tmp_path: Path) -> None:
    """A neighbour's bodyfile would date findings from the wrong machine."""
    root = _image(tmp_path, {"etc/passwd": _ACCOUNTS})
    make_tree(tmp_path, {"other/bodyfile.txt": body_line("/etc/passwd") + "\n"})

    assert build_context(root).filesystem.bodyfile is None


def test_named_bodyfile_is_used_as_given(tmp_path: Path) -> None:
    """The analyst's explicit choice is not second-guessed."""
    root = _image(tmp_path, {"etc/passwd": _ACCOUNTS})
    make_tree(tmp_path, {"elsewhere/body.txt": body_line("/etc/shadow") + "\n"})

    context = build_context(root, metadata_file=tmp_path / "elsewhere" / "body.txt")

    assert context.filesystem.bodyfile is not None
    assert "bodyfile" in {record.name for record in context.inventory()}
