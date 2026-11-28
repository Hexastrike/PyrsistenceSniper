"""Tests for the kernel module checks (T1547.006): boot loads and modprobe commands."""

from __future__ import annotations

from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.linux.T1547.kernel_modules import (
    KernelModuleLoad,
    ModprobeCommand,
)

from .conftest import linux_context
from .trees import linked_context

_MODULES_FILE = "etc/modules"
_MODULE_LIST_FOLDER = "etc/modules-load.d"
_VENDOR_MODULE_LIST_FOLDER = "usr/lib/modules-load.d"
_MODULE_LIST_FILE = f"{_MODULE_LIST_FOLDER}/planted.conf"
_MODPROBE_FOLDER = "etc/modprobe.d"
_MODPROBE_FILE = f"{_MODPROBE_FOLDER}/planted.conf"
_INSTALL_LABEL = f"/{_MODPROBE_FILE} [install usb-storage]"
_REMOVE_LABEL = f"/{_MODPROBE_FILE} [remove nfs]"
_LINKED_SOFTDEP_FILE = "lib/modules/6.8.0-31-generic/modules.softdep"
_SOFTDEP_FILE = f"usr/{_LINKED_SOFTDEP_FILE}"
_MODPROBE = """\
install usb-storage /opt/implant --load
remove nfs /opt/cleanup
"""


def test_each_module_line_is_a_row_that_runs_no_command(tmp_path: Path) -> None:
    """Lines of /etc/modules and of a modules-load.d file are rows, command empty."""
    context = linux_context(
        tmp_path,
        {
            _MODULES_FILE: "loop\nnf_conntrack hashsize=1024\n",
            _MODULE_LIST_FILE: "rootkit\n",
        },
    )

    findings = KernelModuleLoad(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_MODULES_FILE}", "loop"),
        (f"/{_MODULES_FILE}", "nf_conntrack hashsize=1024"),
        (f"/{_MODULE_LIST_FILE}", "rootkit"),
    ]
    assert all(f.command == "" for f in findings)
    assert all(f.access_gained is AccessLevel.ROOT for f in findings)


def test_module_list_comment_lines_are_skipped(tmp_path: Path) -> None:
    """A line that starts with # or ; is a comment and yields no finding."""
    context = linux_context(tmp_path, {_MODULE_LIST_FILE: "# note\n; note\nrootkit\n"})

    values = [finding.value for finding in KernelModuleLoad(context).run()]

    assert values == ["rootkit"]


def test_blanks_inside_a_line_are_collapsed(tmp_path: Path) -> None:
    """Blanks around a line are dropped and a run of them inside it becomes one."""
    context = linux_context(
        tmp_path, {_MODULES_FILE: "  nf_conntrack \t hashsize=1024  \n"}
    )

    (finding,) = KernelModuleLoad(context).run()

    assert finding.value == "nf_conntrack hashsize=1024"


def test_module_named_on_several_lines_of_a_file_is_one_row(tmp_path: Path) -> None:
    """A module is loaded once, so a line that comes again in a file is the same row."""
    context = linux_context(
        tmp_path,
        {
            _MODULE_LIST_FILE: "rootkit\nloop\n rootkit\t\nrootkit\n",
            f"{_MODULE_LIST_FOLDER}/second.conf": "rootkit\n",
        },
    )

    findings = KernelModuleLoad(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_MODULE_LIST_FILE}", "rootkit"),
        (f"/{_MODULE_LIST_FILE}", "loop"),
        (f"/{_MODULE_LIST_FOLDER}/second.conf", "rootkit"),
    ]


def test_module_list_line_counts_alone_with_its_backslash(tmp_path: Path) -> None:
    """A module list has no continuation, so a line after a backslash counts alone."""
    text = "# note \\\nrootkit\nloop\\\nnbd\n"
    context = linux_context(tmp_path, {_MODULE_LIST_FILE: text})

    values = [finding.value for finding in KernelModuleLoad(context).run()]

    assert values == ["rootkit", "loop\\", "nbd"]


def test_module_list_line_ends_at_a_nul_byte_or_a_carriage_return(
    tmp_path: Path,
) -> None:
    """systemd-modules-load ends a line at a NUL byte and at a carriage return too."""
    context = linux_context(tmp_path, {_MODULE_LIST_FILE: "# note\x00rootkit\rloop\n"})

    values = [finding.value for finding in KernelModuleLoad(context).run()]

    assert values == ["rootkit", "loop"]


def test_form_feed_before_a_comment_sign_makes_a_module_name(tmp_path: Path) -> None:
    """systemd strips blanks and tabs alone, so a form feed opens a module name."""
    context = linux_context(tmp_path, {_MODULE_LIST_FILE: "\x0c#rootkit\n"})

    (finding,) = KernelModuleLoad(context).run()

    assert finding.value == "\x0c#rootkit"


def test_file_name_in_etc_hides_the_vendor_file_of_that_name(tmp_path: Path) -> None:
    """A name found in /etc/modules-load.d hides the same name in /usr/lib."""
    context = linux_context(
        tmp_path,
        {
            f"{_MODULE_LIST_FOLDER}/virtio.conf": "rootkit\n",
            f"{_VENDOR_MODULE_LIST_FOLDER}/virtio.conf": "virtio_net\n",
            f"{_VENDOR_MODULE_LIST_FOLDER}/vendor.conf": "virtio_blk\n",
        },
    )

    findings = KernelModuleLoad(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_MODULE_LIST_FOLDER}/virtio.conf", "rootkit"),
        (f"/{_VENDOR_MODULE_LIST_FOLDER}/vendor.conf", "virtio_blk"),
    ]


def test_file_without_the_conf_suffix_is_skipped(tmp_path: Path) -> None:
    """A drop-in folder counts names ending in .conf, so a backup copy is skipped."""
    context = linux_context(tmp_path, {f"{_MODULE_LIST_FILE}.bak": "rootkit\n"})

    assert KernelModuleLoad(context).run() == []


def test_modules_file_linked_as_a_drop_in_is_read_once(tmp_path: Path) -> None:
    """Debian links modules.conf to /etc/modules, and its lines are reported once."""
    context = linked_context(
        tmp_path,
        {_MODULES_FILE: "loop\n"},
        {f"/{_MODULE_LIST_FOLDER}/modules.conf": "../modules"},
    )

    findings = KernelModuleLoad(context).run()

    assert [(f.path, f.value) for f in findings] == [(f"/{_MODULES_FILE}", "loop")]


def test_module_named_like_a_program_is_left_unresolved(tmp_path: Path) -> None:
    """A module line starts no program, so resolution fills no file columns for it."""
    context = linux_context(tmp_path, {_MODULES_FILE: "lp\n", "usr/bin/lp": "elf"})

    (finding,) = KernelModuleLoad(context).run()
    resolved = context.resolve(finding)

    assert (resolved.exists, resolved.is_in_os_directory) == (None, None)
    assert (resolved.sha256, resolved.launcher, resolved.triage_notes) == ("", "", "")


def test_install_and_remove_lines_report_their_command(tmp_path: Path) -> None:
    """The command is the value, and the label names the action and its module."""
    context = linux_context(tmp_path, {_MODPROBE_FILE: _MODPROBE})

    findings = ModprobeCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (_INSTALL_LABEL, "/opt/implant --load"),
        (_REMOVE_LABEL, "/opt/cleanup"),
    ]
    assert all(f.access_gained is AccessLevel.ROOT for f in findings)


def test_backslash_continues_a_command_on_the_next_line(tmp_path: Path) -> None:
    """A line ending in a backslash and the line after it are read as one command."""
    text = (
        "install usb-storage /bin/sh -c \\\n"
        "    '/opt/implant; /sbin/modprobe --ignore-install usb-storage'\n"
    )
    context = linux_context(tmp_path, {_MODPROBE_FILE: text})

    (finding,) = ModprobeCommand(context).run()

    assert finding.path == _INSTALL_LABEL
    assert finding.value == (
        "/bin/sh -c '/opt/implant; /sbin/modprobe --ignore-install usb-storage'"
    )


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("\\install usb-storage /opt/implant\n", id="before_the_keyword"),
        pytest.param("inst\\all usb-storage /opt/implant\n", id="inside_the_keyword"),
        pytest.param(
            "ins\\\ntall usb-storage /opt/implant\n", id="keyword_on_two_lines"
        ),
        pytest.param(
            "install usb-storage /opt/imp\\\nlant\n", id="command_on_two_lines"
        ),
    ],
)
def test_modprobe_line_is_read_without_its_backslashes(
    tmp_path: Path, text: str
) -> None:
    """kmod drops each backslash, and a newline right after one, before it reads on."""
    context = linux_context(tmp_path, {_MODPROBE_FILE: text})

    findings = ModprobeCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [(_INSTALL_LABEL, "/opt/implant")]


def test_backslash_the_file_ends_with_is_a_row_for_each_kmod_reading(
    tmp_path: Path,
) -> None:
    """kmod 34 drops a final backslash, and kmod 31 and older read it as byte 0xFF."""
    text = "install usb-storage /opt/implant\\"
    context = linux_context(tmp_path, {_MODPROBE_FILE: text})

    findings = ModprobeCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (_INSTALL_LABEL, "/opt/implant"),
        (_INSTALL_LABEL, "/opt/implant\\xff"),
    ]


@pytest.mark.parametrize(
    ("text", "command"),
    [
        pytest.param(
            "install usb-storage /opt/implant\\\\", "/opt/implant\\", id="paired"
        ),
        pytest.param(
            "install usb-storage /opt/implant\x00\\", "/opt/implant", id="after_a_nul"
        ),
    ],
)
def test_file_end_every_kmod_reads_alike_is_one_row(
    tmp_path: Path, text: str, command: str
) -> None:
    """A paired final backslash, or one behind a NUL byte, gives one row."""
    context = linux_context(tmp_path, {_MODPROBE_FILE: text})

    findings = ModprobeCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [(_INSTALL_LABEL, command)]


def test_two_backslashes_before_a_newline_continue_nothing(tmp_path: Path) -> None:
    """Two backslashes give one, and the newline after them still ends the line."""
    text = "install usb-storage /opt/implant \\\\\nremove nfs /opt/cleanup\n"
    context = linux_context(tmp_path, {_MODPROBE_FILE: text})

    findings = ModprobeCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (_INSTALL_LABEL, "/opt/implant \\"),
        (_REMOVE_LABEL, "/opt/cleanup"),
    ]


@pytest.mark.parametrize(
    "line",
    [
        pytest.param("install\rusb-storage /opt/implant", id="carriage_return"),
        pytest.param("install usb-storage\x0c/opt/implant", id="form_feed"),
        pytest.param("install\x0busb-storage /opt/implant", id="vertical_tab"),
        pytest.param("remove\x0cusb-storage /opt/implant", id="form_feed_after_remove"),
        pytest.param("install\x1cusb-storage /opt/implant", id="file_separator"),
        pytest.param("install\u0085usb-storage /opt/implant", id="next_line"),
        pytest.param(
            "install\N{LINE SEPARATOR}usb-storage /opt/implant", id="line_separator"
        ),
    ],
)
def test_modprobe_line_split_by_other_characters_yields_no_row(
    tmp_path: Path, line: str
) -> None:
    """kmod splits words at blanks and tabs alone, so these lines name no command."""
    context = linux_context(tmp_path, {_MODPROBE_FILE: line + "\n"})

    assert ModprobeCommand(context).run() == []


def test_carriage_return_stays_inside_the_module_name(tmp_path: Path) -> None:
    """kmod keeps a carriage return inside a word, so it is part of the module name."""
    text = "install usb-storage\r/opt/implant --load\n"
    context = linux_context(tmp_path, {_MODPROBE_FILE: text})

    findings = ModprobeCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_MODPROBE_FILE} [install usb-storage\r/opt/implant]", "--load")
    ]


def test_blanks_and_tabs_in_a_command_show_as_one_blank(tmp_path: Path) -> None:
    """The command shows each run of blanks and tabs between its words as one blank."""
    text = "\tinstall \t usb-storage\t/opt/implant \t --load \t\n"
    context = linux_context(tmp_path, {_MODPROBE_FILE: text})

    (finding,) = ModprobeCommand(context).run()

    assert (finding.path, finding.value) == (_INSTALL_LABEL, "/opt/implant --load")


@pytest.mark.parametrize(
    ("text", "label", "command"),
    [
        pytest.param(
            b"install usb-storage /opt/\xffimplant\n",
            "install usb-storage",
            "/opt/\\xffimplant",
            id="byte_in_the_command",
        ),
        pytest.param(
            b"install \xffmod /opt/implant\n",
            "install \\xffmod",
            "/opt/implant",
            id="byte_in_the_module",
        ),
        pytest.param(
            b"install usb-storage /opt/\\xffimplant\n",
            "install usb-storage",
            "/opt/xffimplant",
            id="backslash_before_the_letters",
        ),
    ],
)
def test_invalid_utf8_byte_shows_escaped_and_kmod_drops_each_backslash(
    tmp_path: Path, text: bytes, label: str, command: str
) -> None:
    """kmod drops each backslash of the file; an invalid UTF-8 byte shows escaped."""
    context = linux_context(tmp_path, {_MODPROBE_FILE: ""})
    (tmp_path / "image" / _MODPROBE_FILE).write_bytes(text)

    findings = ModprobeCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_MODPROBE_FILE} [{label}]", command)
    ]


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(
            "# note \\\ninstall usb-storage /opt/implant\n",
            id="backslash_joins_the_next_line",
        ),
        pytest.param(
            "# note\rinstall usb-storage /opt/implant\n", id="carriage_return"
        ),
    ],
)
def test_modprobe_comment_runs_to_the_newline_that_ends_its_line(
    tmp_path: Path, text: str
) -> None:
    """kmod ends a line at a newline alone and joins lines before it finds a comment."""
    context = linux_context(tmp_path, {_MODPROBE_FILE: text})

    assert ModprobeCommand(context).run() == []


@pytest.mark.parametrize(
    ("text", "command"),
    [
        pytest.param(
            "install usb-storage /opt/implant\x00 --load\n",
            "/opt/implant",
            id="inside_the_command",
        ),
        pytest.param(
            "install usb-storage /opt/imp\x00\\\nlant\n",
            "/opt/imp",
            id="before_a_joined_line",
        ),
    ],
)
def test_nul_byte_ends_the_modprobe_line(
    tmp_path: Path, text: str, command: str
) -> None:
    """kmod reads each joined line as a C string, so a NUL byte ends the command."""
    context = linux_context(tmp_path, {_MODPROBE_FILE: text})

    findings = ModprobeCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [(_INSTALL_LABEL, command)]


def test_nul_byte_behind_the_module_leaves_the_line_without_a_command(
    tmp_path: Path,
) -> None:
    """A NUL byte right after the module name ends the line before its command."""
    text = "install usb-storage\x00 /opt/implant\n"
    context = linux_context(tmp_path, {_MODPROBE_FILE: text})

    assert ModprobeCommand(context).run() == []


@pytest.mark.parametrize(
    "line",
    [
        pytest.param("install usb]storage /opt/implant", id="closing_alone"),
        pytest.param("install usb[storage /opt/implant", id="opening_left_open"),
        pytest.param("install usb[-]]storage /opt/implant", id="closing_after_a_pair"),
        pytest.param("remove nfs]x /opt/cleanup", id="remove_line"),
    ],
)
def test_module_with_an_unmatched_bracket_yields_no_row(
    tmp_path: Path, line: str
) -> None:
    """kmod rejects a module name whose brackets fail to pair up, so it runs nothing."""
    context = linux_context(tmp_path, {_MODPROBE_FILE: line + "\n"})

    assert ModprobeCommand(context).run() == []


@pytest.mark.parametrize("module", ["usb[-_]storage", "usb[[]storage", "snd*"])
def test_module_pattern_with_a_star_or_paired_brackets_is_reported(
    tmp_path: Path, module: str
) -> None:
    """kmod matches the module name as a glob, a star and paired brackets included."""
    context = linux_context(
        tmp_path, {_MODPROBE_FILE: f"install {module} /opt/implant\n"}
    )

    findings = ModprobeCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_MODPROBE_FILE} [install {module}]", "/opt/implant")
    ]


def test_drop_in_named_with_a_leading_dot_is_skipped(tmp_path: Path) -> None:
    """kmod and systemd pass over a name that starts with a dot, so it yields no row."""
    context = linux_context(
        tmp_path,
        {
            f"{_MODULE_LIST_FOLDER}/.planted.conf": "rootkit\n",
            f"{_MODPROBE_FOLDER}/.planted.conf": _MODPROBE,
        },
    )

    assert KernelModuleLoad(context).run() == []
    assert ModprobeCommand(context).run() == []


def test_modprobe_file_ending_in_alias_is_read(tmp_path: Path) -> None:
    """kmod up to version 31 reads a name ending in .alias; systemd passes over it."""
    context = linux_context(
        tmp_path,
        {
            f"{_MODPROBE_FOLDER}/planted.alias": _MODPROBE,
            f"{_MODULE_LIST_FOLDER}/planted.alias": "rootkit\n",
        },
    )

    findings = ModprobeCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (
            f"/{_MODPROBE_FOLDER}/planted.alias [install usb-storage]",
            "/opt/implant --load",
        ),
        (f"/{_MODPROBE_FOLDER}/planted.alias [remove nfs]", "/opt/cleanup"),
    ]
    assert KernelModuleLoad(context).run() == []


@pytest.mark.parametrize(
    "path",
    [
        "lib/modules/6.1.0-13-amd64/modules.softdep",
        "lib/modules/6.1.0-13-amd64/modules.weakdep",
        _SOFTDEP_FILE,
        "usr/lib/modules/6.8.0-31-generic/modules.weakdep",
    ],
)
def test_install_line_of_a_kernel_dependency_file_is_reported(
    tmp_path: Path, path: str
) -> None:
    """kmod reads the modules.softdep and modules.weakdep files of a kernel too."""
    context = linux_context(tmp_path, {path: _MODPROBE})

    findings = ModprobeCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{path} [install usb-storage]", "/opt/implant --load"),
        (f"/{path} [remove nfs]", "/opt/cleanup"),
    ]


def test_kernel_dependency_file_reached_through_a_linked_lib_is_read_once(
    tmp_path: Path,
) -> None:
    """On a merged /usr, a file reached through /lib and /usr/lib counts once."""
    context = linked_context(
        tmp_path,
        {_SOFTDEP_FILE: "install usb-storage /opt/implant\n"},
        {"/lib": "usr/lib"},
    )

    findings = ModprobeCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_LINKED_SOFTDEP_FILE} [install usb-storage]", "/opt/implant")
    ]


def test_regular_file_at_a_module_list_folder_path_yields_no_row(
    tmp_path: Path,
) -> None:
    """systemd-modules-load ignores a file standing where a modules-load.d belongs."""
    context = linux_context(
        tmp_path,
        {_MODULE_LIST_FOLDER: "rootkit\n", "run/modules-load.d": "rootkit\n"},
    )

    assert KernelModuleLoad(context).run() == []


def test_regular_file_at_a_modprobe_folder_path_is_read(tmp_path: Path) -> None:
    """kmod reads a file standing where a modprobe.d folder belongs."""
    context = linux_context(tmp_path, {_MODPROBE_FOLDER: _MODPROBE})

    findings = ModprobeCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{_MODPROBE_FOLDER} [install usb-storage]", "/opt/implant --load"),
        (f"/{_MODPROBE_FOLDER} [remove nfs]", "/opt/cleanup"),
    ]


def test_dependency_file_of_a_kernel_named_with_a_d_suffix_is_read(
    tmp_path: Path,
) -> None:
    """A kernel folder whose name ends in .d holds a dependency file kmod reads."""
    path = "lib/modules/6.1.d/modules.softdep"
    context = linux_context(tmp_path, {path: "install usb-storage /opt/implant\n"})

    findings = ModprobeCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"/{path} [install usb-storage]", "/opt/implant")
    ]


def test_modprobe_conf_in_etc_is_skipped(tmp_path: Path) -> None:
    """kmod has no default path for /etc/modprobe.conf, so its lines yield no row."""
    context = linux_context(tmp_path, {"etc/modprobe.conf": _MODPROBE})

    assert ModprobeCommand(context).run() == []


def test_lines_that_name_no_command_yield_nothing(tmp_path: Path) -> None:
    """blacklist, options and alias lines configure a module and run no command."""
    text = "blacklist nouveau\noptions snd-hda-intel index=1\nalias eth0 e1000\n"
    context = linux_context(tmp_path, {f"{_MODPROBE_FOLDER}/vendor.conf": text})

    assert ModprobeCommand(context).run() == []


def test_file_padded_past_the_size_limit_is_recorded_as_lost(tmp_path: Path) -> None:
    """A file padded past the limit yields no finding and is named in the ledger."""
    padded = _MODPROBE + "#" * (1 << 20)
    context = linux_context(tmp_path, {_MODPROBE_FILE: padded})

    assert ModprobeCommand(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "modprobe_command",
        f"/{_MODPROBE_FILE}",
    )
    assert "exceeds 1048576 bytes" in failure.error


def test_host_without_module_configuration_yields_no_findings(tmp_path: Path) -> None:
    """A host without module load lists and modprobe files yields no findings."""
    context = linux_context(tmp_path, {})

    assert KernelModuleLoad(context).run() == []
    assert ModprobeCommand(context).run() == []
