"""Tests for the systemd generator check (T1543.002)."""

from __future__ import annotations

import hashlib
from pathlib import Path, PurePosixPath

import pytest
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.linux.context import LinuxContext, build_context
from pyrsistencesniper.plugins.linux.T1543.systemd_generators import SystemdGenerator

from ...posix.conftest import make_tree
from .conftest import ACCOUNTS, linux_context

_LOCAL = "etc/systemd/system-generators"
_VENDOR = "usr/lib/systemd/system-generators"
_PARENTS_BY_PRIORITY = (
    "run/systemd",
    "etc/systemd",
    "usr/local/lib/systemd",
    "usr/lib/systemd",
    "lib/systemd",
)
_NAME = "zz-update"
_NETPLAN = "netplan"
_PLANTED = "planted"
_BINARY = "elf"
_SCRIPT = "#!/bin/sh\n"
_EXECUTABLE = "-rwxr-xr-x"
_PLAIN = "-rw-r--r--"
_FLS_EXECUTABLE = "r/rrwxr-xr-x"
_FLS_PLAIN = "r/rrw-r--r--"
_LIBEXEC_LINK = "../../../libexec/netplan/generate"
_LIBEXEC_GENERATOR = "/usr/libexec/netplan/generate"


def _line(path: str, mode: str, size: int, target: str = "") -> str:
    """Return one bodyfile line with a mode, a size and a link target."""
    name = f"{path} -> {target}" if target else path
    times = "|".join(["1750000000"] * 4)
    return f"0|{name}|7|{mode}|0|0|{size}|{times}"


def _recorded_context(
    tmp_path: Path,
    files: dict[str, str],
    links: dict[str, str] | None = None,
    *,
    modes: dict[str, str] | None = None,
    sizes: dict[str, int] | None = None,
) -> LinuxContext:
    """Build a context with a bodyfile; entries default to non-empty executables."""
    links = links or {}
    modes = modes or {}
    sizes = sizes or {}
    root = make_tree(tmp_path / "image", {"etc/passwd": ACCOUNTS, **files})
    stored = {f"/{relative}": len(text.encode()) for relative, text in files.items()}
    entries = [path for path in dict.fromkeys((*stored, *modes)) if path not in links]
    directories = sorted(
        {
            str(parent)
            for path in (*entries, *links)
            for parent in PurePosixPath(path).parents[:-1]
        }
    )
    lines = [
        *(
            _line(
                path,
                modes.get(path, _EXECUTABLE),
                sizes.get(path, stored.get(path, len(_SCRIPT))),
            )
            for path in entries
        ),
        *(_line(directory, "drwxr-xr-x", 4096) for directory in directories),
        *(
            _line(link, "lrwxrwxrwx", len(target), target)
            for link, target in links.items()
        ),
    ]
    make_tree(tmp_path, {"body.txt": "\n".join(lines) + "\n"})
    return build_context(root, hostname="LAB", metadata_file=tmp_path / "body.txt")


@pytest.mark.parametrize(
    "kind",
    [
        "system-generators",
        "user-generators",
        "system-environment-generators",
        "user-environment-generators",
    ],
)
def test_generator_of_each_kind_is_reported_as_root(tmp_path: Path, kind: str) -> None:
    """A file in a generator directory of any kind is one row with root access."""
    planted = f"usr/lib/systemd/{kind}/{_PLANTED}"
    context = linux_context(tmp_path, {planted: _BINARY})

    (finding,) = SystemdGenerator(context).run()

    path = f"/{planted}"
    assert (finding.path, finding.value, finding.resolve_target) == (path,) * 3
    assert finding.access_gained is AccessLevel.ROOT


def test_description_states_how_systemd_runs_the_generator(tmp_path: Path) -> None:
    """The row says when systemd runs the generator and with which access."""
    context = linux_context(tmp_path, {f"{_VENDOR}/{_PLANTED}": _BINARY})

    (finding,) = SystemdGenerator(context).run()

    assert finding.description == (
        "systemd runs this generator early at boot and at each reload, as "
        "root for the system manager and as the account for a user manager."
    )


@pytest.mark.parametrize("first", range(len(_PARENTS_BY_PRIORITY)))
def test_earlier_directory_hides_the_same_name_in_a_later_one(
    tmp_path: Path, first: int
) -> None:
    """Of the directories holding one name, the earliest in search order is in force."""
    holding = _PARENTS_BY_PRIORITY[first:]
    files = {f"{parent}/system-generators/{_NETPLAN}": _BINARY for parent in holding}
    context = linux_context(tmp_path, files)

    paths = [finding.path for finding in SystemdGenerator(context).run()]

    assert paths == [f"/{holding[0]}/system-generators/{_NETPLAN}"]


def test_same_name_of_another_kind_is_reported_too(tmp_path: Path) -> None:
    """A system generator leaves the user generator of the same name in force."""
    context = linux_context(
        tmp_path,
        {
            f"{_LOCAL}/{_NETPLAN}": _SCRIPT,
            f"usr/lib/systemd/user-generators/{_NETPLAN}": _BINARY,
        },
    )

    paths = [finding.path for finding in SystemdGenerator(context).run()]

    assert paths == [
        f"/{_LOCAL}/{_NETPLAN}",
        f"/usr/lib/systemd/user-generators/{_NETPLAN}",
    ]


def test_masked_generator_is_left_out(tmp_path: Path) -> None:
    """A generator linked to /dev/null is left out with the vendor file of its name."""
    context = _recorded_context(
        tmp_path,
        {
            f"{_VENDOR}/systemd-gpt-auto-generator": _BINARY,
            f"{_VENDOR}/systemd-fstab-generator": _BINARY,
        },
        {f"/{_LOCAL}/systemd-gpt-auto-generator": "/dev/null"},
    )

    paths = [finding.path for finding in SystemdGenerator(context).run()]

    assert paths == [f"/{_VENDOR}/systemd-fstab-generator"]


def test_linked_generator_is_reported_as_the_file_it_leads_to(tmp_path: Path) -> None:
    """The value and the file that resolution inspects are the target of the link."""
    context = _recorded_context(
        tmp_path,
        {"usr/lib/netplan/generate": _BINARY},
        {f"/{_VENDOR}/{_NETPLAN}": "../../netplan/generate"},
    )

    (finding,) = SystemdGenerator(context).run()
    resolved = context.resolve(finding)

    assert finding.path == f"/{_VENDOR}/{_NETPLAN}"
    assert finding.value == finding.resolve_target == "/usr/lib/netplan/generate"
    assert (resolved.exists, resolved.sha256) == (
        True,
        hashlib.sha256(_BINARY.encode()).hexdigest(),
    )


def test_host_without_generators_yields_no_findings(tmp_path: Path) -> None:
    """A host without generator directories yields no findings."""
    assert SystemdGenerator(linux_context(tmp_path, {})).run() == []


def test_empty_file_switches_the_generator_of_its_name_off(tmp_path: Path) -> None:
    """An empty file masks a generator the way a link to /dev/null does."""
    context = linux_context(
        tmp_path,
        {
            f"{_LOCAL}/off": "",
            f"{_VENDOR}/off": _SCRIPT,
            f"{_VENDOR}/keep": _SCRIPT,
        },
    )

    paths = [finding.path for finding in SystemdGenerator(context).run()]

    assert paths == [f"/{_VENDOR}/keep"]


def test_empty_file_without_an_execute_bit_still_masks(tmp_path: Path) -> None:
    """systemd takes an empty file for a mask before it looks at its mode."""
    context = _recorded_context(
        tmp_path,
        {f"{_LOCAL}/off": "", f"{_VENDOR}/off": _SCRIPT},
        modes={f"/{_LOCAL}/off": _PLAIN},
    )

    assert SystemdGenerator(context).run() == []


def test_recorded_mask_counts_where_the_tree_stores_a_file(tmp_path: Path) -> None:
    """A recorded link to /dev/null masks although the tree holds a file there."""
    context = _recorded_context(
        tmp_path,
        {f"{_LOCAL}/off": "!<symlink>", f"{_VENDOR}/off": _SCRIPT},
        {f"/{_LOCAL}/off": "/dev/null"},
    )

    assert SystemdGenerator(context).run() == []


@pytest.mark.parametrize("mode", [_PLAIN, _FLS_PLAIN])
def test_empty_file_the_bodyfile_alone_records_masks(tmp_path: Path, mode: str) -> None:
    """An empty file the tree lacks masks by the size the bodyfile records."""
    context = _recorded_context(
        tmp_path,
        {},
        modes={f"/{_LOCAL}/{_NAME}": mode, f"/{_VENDOR}/{_NAME}": _EXECUTABLE},
        sizes={f"/{_LOCAL}/{_NAME}": 0},
    )

    assert SystemdGenerator(context).run() == []


def test_recorded_link_counts_where_the_tree_stores_an_empty_file(
    tmp_path: Path,
) -> None:
    """An empty file standing in for a recorded link to a generator masks nothing."""
    context = _recorded_context(
        tmp_path,
        {f"{_VENDOR}/{_NETPLAN}": ""},
        {f"/{_VENDOR}/{_NETPLAN}": _LIBEXEC_LINK},
        modes={_LIBEXEC_GENERATOR: _EXECUTABLE},
    )

    paths = [finding.path for finding in SystemdGenerator(context).run()]

    assert paths == [f"/{_VENDOR}/{_NETPLAN}"]


@pytest.mark.parametrize(
    ("links", "modes"),
    [
        pytest.param({}, {f"/{_LOCAL}/{_NAME}": "crw-rw-rw-"}, id="device_node"),
        pytest.param({}, {f"/{_LOCAL}/{_NAME}": "c/crw-rw-rw-"}, id="fls_device"),
        pytest.param(
            {f"/{_LOCAL}/{_NAME}": "/dev/zero"},
            {"/dev/zero": "crw-rw-rw-"},
            id="link_to_dev_zero",
        ),
    ],
)
def test_character_device_masks_the_generator_below(
    tmp_path: Path, links: dict[str, str], modes: dict[str, str]
) -> None:
    """systemd takes any character device for a mask, as it takes /dev/null."""
    context = _recorded_context(
        tmp_path, {f"{_VENDOR}/{_NAME}": _SCRIPT}, links, modes=modes
    )

    assert SystemdGenerator(context).run() == []


def test_link_to_an_absent_file_leaves_the_generator_below_in_force(
    tmp_path: Path,
) -> None:
    """With the programs collected, a dangling link leaves its name to the one below."""
    context = _recorded_context(
        tmp_path,
        {"bin/sh": _BINARY, f"{_VENDOR}/{_NAME}": _SCRIPT},
        {f"/{_LOCAL}/{_NAME}": "/nonexistent/gone"},
    )

    findings = SystemdGenerator(context).run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (f"/{_VENDOR}/{_NAME}", f"/{_VENDOR}/{_NAME}")
    ]


def test_link_with_an_unknown_target_stays_in_force(tmp_path: Path) -> None:
    """A triage collection leaves a target outside it unknown, so the link counts."""
    context = _recorded_context(
        tmp_path,
        {f"{_VENDOR}/{_NAME}": _SCRIPT},
        {f"/{_LOCAL}/{_NAME}": "/opt/tools/generate"},
    )

    findings = SystemdGenerator(context).run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (f"/{_LOCAL}/{_NAME}", "/opt/tools/generate")
    ]


def test_file_without_an_execute_bit_leaves_the_generator_below_in_force(
    tmp_path: Path,
) -> None:
    """systemd passes over a file recorded without an execute bit."""
    context = _recorded_context(
        tmp_path,
        {f"{_LOCAL}/{_NAME}": "# notes\n", f"{_VENDOR}/{_NAME}": _SCRIPT},
        modes={f"/{_LOCAL}/{_NAME}": _PLAIN},
    )

    paths = [finding.path for finding in SystemdGenerator(context).run()]

    assert paths == [f"/{_VENDOR}/{_NAME}"]


def test_link_to_a_file_without_an_execute_bit_is_passed_over(tmp_path: Path) -> None:
    """The mode that counts for a link is the one of the file it leads to."""
    context = _recorded_context(
        tmp_path,
        {"opt/notes.txt": "# notes\n", f"{_VENDOR}/{_NAME}": _SCRIPT},
        {f"/{_LOCAL}/{_NAME}": "/opt/notes.txt"},
        modes={"/opt/notes.txt": _PLAIN},
    )

    paths = [finding.path for finding in SystemdGenerator(context).run()]

    assert paths == [f"/{_VENDOR}/{_NAME}"]


@pytest.mark.parametrize(
    ("mode", "is_run"),
    [
        ("-rwx------", True),
        ("-rw-r-xr--", True),
        ("-rw-r--r-x", True),
        ("-rwsr-sr-t", True),
        (_FLS_EXECUTABLE, True),
        (_PLAIN, False),
        ("-rwSr-Sr-T", False),
        (_FLS_PLAIN, False),
        ("", True),
        ("100644", True),
    ],
)
def test_recorded_mode_decides_whether_a_generator_is_run(
    tmp_path: Path, mode: str, is_run: bool
) -> None:
    """Any execute bit makes a generator run, and a mode in another form stays open."""
    context = _recorded_context(
        tmp_path,
        {f"{_VENDOR}/{_PLANTED}": _SCRIPT},
        modes={f"/{_VENDOR}/{_PLANTED}": mode},
    )

    paths = [finding.path for finding in SystemdGenerator(context).run()]

    assert paths == ([f"/{_VENDOR}/{_PLANTED}"] if is_run else [])


@pytest.mark.parametrize(
    "mode", ["prwxr-xr-x", "srwxr-xr-x", "p/prwxr-xr-x", "brw-rw----"]
)
def test_entry_of_another_type_leaves_the_generator_below_in_force(
    tmp_path: Path, mode: str
) -> None:
    """A recorded FIFO, socket or block device leaves the generator below in force."""
    context = _recorded_context(
        tmp_path,
        {f"{_VENDOR}/{_NAME}": _SCRIPT},
        modes={f"/{_LOCAL}/{_NAME}": mode},
    )

    paths = [finding.path for finding in SystemdGenerator(context).run()]

    assert paths == [f"/{_VENDOR}/{_NAME}"]


@pytest.mark.parametrize("mode", [_EXECUTABLE, _FLS_EXECUTABLE])
def test_link_to_a_target_the_bodyfile_alone_records_is_run(
    tmp_path: Path, mode: str
) -> None:
    """A target recorded with an execute bit counts although the tree lacks the file."""
    context = _recorded_context(
        tmp_path,
        {},
        {f"/{_VENDOR}/{_NETPLAN}": _LIBEXEC_LINK},
        modes={_LIBEXEC_GENERATOR: mode},
    )

    findings = SystemdGenerator(context).run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (f"/{_VENDOR}/{_NETPLAN}", _LIBEXEC_GENERATOR)
    ]


@pytest.mark.parametrize(
    "name",
    [
        f".{_PLANTED}",
        f"{_PLANTED}~",
        f"{_PLANTED}.bak",
        f"{_PLANTED}.old",
        f"{_PLANTED}.new",
        f"{_PLANTED}.swp",
        f"{_PLANTED}.dpkg-old",
        f"{_PLANTED}.dpkg-dist",
        f"{_PLANTED}.rpmnew",
        f"{_PLANTED}.rpmsave",
        f"{_PLANTED}.ucf-dist",
        "lost+found",
        "aquota.user",
    ],
)
def test_hidden_or_backup_name_is_skipped_in_every_directory(
    tmp_path: Path, name: str
) -> None:
    """systemd skips a hidden or backup name, so neither entry of that name runs."""
    context = linux_context(
        tmp_path, {f"{_LOCAL}/{name}": _SCRIPT, f"{_VENDOR}/{name}": _BINARY}
    )

    assert SystemdGenerator(context).run() == []


@pytest.mark.parametrize(
    "name", ["new", f"{_PLANTED}.NEW", f"{_PLANTED}.bak2", f"{_PLANTED}.conf"]
)
def test_name_close_to_a_backup_name_is_reported(tmp_path: Path, name: str) -> None:
    """Only the whole text after the last dot, in lower case, is a backup extension."""
    context = linux_context(tmp_path, {f"{_VENDOR}/{name}": _BINARY})

    paths = [finding.path for finding in SystemdGenerator(context).run()]

    assert paths == [f"/{_VENDOR}/{name}"]


def test_file_in_place_of_a_generator_directory_yields_no_row(tmp_path: Path) -> None:
    """A regular file at the path of a generator directory holds no generator."""
    context = linux_context(tmp_path, {_LOCAL: _SCRIPT})

    assert SystemdGenerator(context).run() == []
