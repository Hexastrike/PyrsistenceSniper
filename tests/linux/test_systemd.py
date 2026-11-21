"""Tests for linux/systemd.py: unit syntax, search order, drop-ins, enablement."""

from __future__ import annotations

from pathlib import Path

import pytest
from pyrsistencesniper.linux.systemd import (
    SYSTEM_UNIT_DIRECTORIES,
    Directive,
    UnitSearch,
    command_of,
    parse_unit,
)
from pyrsistencesniper.posix.bodyfile import Bodyfile
from pyrsistencesniper.posix.filesystem import PosixImage

from ..posix.conftest import body_line, make_bodyfile, make_tree

_VENDOR = "usr/lib/systemd/system"
_LOCAL = "etc/systemd/system"
_DROP_IN = "[Service]\nExecStartPost=/opt/hook\n"

_UNIT = """\
# comment
[Unit]
Description=Demo

[Service]
ExecStart=/usr/bin/demo --one \\
    --two
; another comment
Environment=A=1
"""


def _service(command: str) -> str:
    """Return a minimal service unit running one command."""
    return f"[Service]\nExecStart={command}\n"


def _search(root: Path, bodyfile: Bodyfile | None = None) -> UnitSearch:
    """Return the system unit search of a tree, reading files with no size limit."""
    image = PosixImage(root, bodyfile)
    return UnitSearch(
        image,
        SYSTEM_UNIT_DIRECTORIES,
        lambda path, limit: image.read_text(path, limit) or "",
    )


def test_unit_settings_keep_section_and_join_continuations() -> None:
    """A trailing backslash continues a value; comments and blanks are dropped."""
    assert parse_unit(_UNIT, "/etc/demo.service") == [
        Directive("/etc/demo.service", "Unit", "Description", "Demo"),
        Directive(
            "/etc/demo.service", "Service", "ExecStart", "/usr/bin/demo --one --two"
        ),
        Directive("/etc/demo.service", "Service", "Environment", "A=1"),
    ]


@pytest.mark.parametrize(
    ("setting", "command"),
    [
        ("/usr/bin/demo --run", "/usr/bin/demo --run"),
        ("-/usr/bin/demo --run", "/usr/bin/demo --run"),
        ("+!/usr/bin/demo", "/usr/bin/demo"),
        ("@/usr/bin/demo fake-name --run", "/usr/bin/demo --run"),
        ("-@/usr/bin/demo fake-name", "/usr/bin/demo"),
    ],
)
def test_exec_prefixes_are_not_part_of_the_command(setting: str, command: str) -> None:
    """systemd's prefix characters and the argv[0] word of '@' never run."""
    assert command_of(setting) == command


def test_earlier_directory_hides_the_same_unit_name(tmp_path: Path) -> None:
    """A unit in /etc replaces the vendor unit of that name, as systemd does."""
    make_tree(
        tmp_path,
        {
            f"{_LOCAL}/demo.service": _service("/opt/override"),
            f"{_VENDOR}/demo.service": _service("/usr/bin/demo"),
            f"{_VENDOR}/other.service": _service("/usr/bin/other"),
            f"{_VENDOR}/demo.socket": "[Socket]\n",
        },
    )

    assert _search(tmp_path).unit_files(".service") == {
        "demo.service": "/etc/systemd/system/demo.service",
        "other.service": "/usr/lib/systemd/system/other.service",
    }


def test_masked_unit_and_alias_are_not_units_of_their_own(tmp_path: Path) -> None:
    """A link to /dev/null masks a unit; a link to another unit only renames it."""
    root = make_tree(
        tmp_path / "image",
        {
            f"{_VENDOR}/masked.service": _service("/usr/bin/masked"),
            f"{_VENDOR}/real.service": _service("/usr/bin/real"),
        },
    )
    bodyfile = make_bodyfile(
        tmp_path,
        [
            body_line("/etc/systemd/system", "drwxr-xr-x"),
            body_line(
                "/etc/systemd/system/masked.service", "lrwxrwxrwx", target="/dev/null"
            ),
            body_line(
                "/etc/systemd/system/alias.service",
                "lrwxrwxrwx",
                target="/usr/lib/systemd/system/real.service",
            ),
        ],
    )

    assert _search(root, bodyfile).unit_files(".service") == {
        "masked.service": "",
        "real.service": "/usr/lib/systemd/system/real.service",
    }


def test_drop_in_settings_are_attributed_to_their_own_file(tmp_path: Path) -> None:
    """A drop-in's command is reported with the drop-in's own path."""
    make_tree(
        tmp_path,
        {
            f"{_VENDOR}/cron.service": _service("/usr/sbin/cron -f"),
            f"{_LOCAL}/cron.service.d/extra.conf": _DROP_IN,
            f"{_LOCAL}/cron.service.d/readme.txt": "not a drop-in",
        },
    )

    directives = _search(tmp_path).directives("/usr/lib/systemd/system/cron.service")

    assert [(d.path, d.key, d.value) for d in directives] == [
        ("/usr/lib/systemd/system/cron.service", "ExecStart", "/usr/sbin/cron -f"),
        ("/etc/systemd/system/cron.service.d/extra.conf", "ExecStartPost", "/opt/hook"),
    ]


def test_drop_in_without_its_unit_is_still_a_unit(tmp_path: Path) -> None:
    """A collection that kept /etc but not the vendor directory keeps the drop-in."""
    make_tree(
        tmp_path,
        {f"{_LOCAL}/cron.service.d/extra.conf": _DROP_IN},
    )
    search = _search(tmp_path)

    units = search.unit_files(".service")

    assert units == {"cron.service": "/etc/systemd/system/cron.service"}
    assert [d.value for d in search.directives(units["cron.service"])] == ["/opt/hook"]


def test_each_unit_directory_is_listed_once(tmp_path: Path) -> None:
    """Reading many units asks the tree for each search directory a single time."""
    make_tree(
        tmp_path,
        {
            f"{_VENDOR}/unit{number}.service": _service("/bin/true")
            for number in range(5)
        },
    )
    image = PosixImage(tmp_path)
    listed: list[str] = []
    list_names = image.list_names
    image.list_names = lambda path: listed.append(path) or list_names(path)  # type: ignore[method-assign]
    search = UnitSearch(image, SYSTEM_UNIT_DIRECTORIES, lambda path, limit: "")

    for unit in search.unit_files(".service").values():
        search.directives(unit)

    assert sorted(listed) == sorted(SYSTEM_UNIT_DIRECTORIES)


def test_enablement_is_unknown_when_the_tree_kept_no_links(tmp_path: Path) -> None:
    """Regular files in a .wants directory mean lost links, so enablement is unknown."""
    make_tree(
        tmp_path, {f"{_LOCAL}/multi-user.target.wants/demo.service": "[Service]\n"}
    )

    assert _search(tmp_path).dependency_links() is None


def test_enablement_names_the_directory_that_links_the_unit(tmp_path: Path) -> None:
    """A recorded link in a .wants directory enables the unit it is named after."""
    wants = "/etc/systemd/system/multi-user.target.wants"
    bodyfile = make_bodyfile(
        tmp_path,
        [
            body_line("/etc/systemd/system", "drwxr-xr-x"),
            body_line(wants, "drwxr-xr-x"),
            body_line(
                f"{wants}/demo.service",
                "lrwxrwxrwx",
                target="/usr/lib/systemd/system/demo.service",
            ),
        ],
    )

    links = _search(tmp_path / "image", bodyfile).dependency_links()

    assert links == {"demo.service": "multi-user.target.wants"}
