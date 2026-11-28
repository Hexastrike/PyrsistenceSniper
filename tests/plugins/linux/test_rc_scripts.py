"""Tests for the boot script checks (T1037): rc.local, init scripts and inittab."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.linux.context import LinuxContext, build_context
from pyrsistencesniper.plugins.linux.base import LinuxPlugin
from pyrsistencesniper.plugins.linux.T1037.rc_scripts import (
    InittabEntry,
    RcLocalScript,
    SysvInitScript,
)

from ...posix.conftest import body_line, make_tree
from .conftest import ACCOUNTS, linux_context
from .trees import linked_context

_SCRIPT = "#!/bin/sh\n/opt/implant &\n"
_TAB_FILE = """\
# Started by the vendor agent.

ag:2345:respawn:/opt/implant --peer 192.0.2.1:443
zz:2345:respawn:/opt/second
"""
_NOT_STARTED = " No start link runs it at boot."
_STARTED_BY = " {} starts it at boot."
_RUN_AT_SHUTDOWN_BY = " {} runs it at shutdown."
_COMMENT_OF_255_BYTES = "#" + "x" * 254
_PROCESS_OF_127_BYTES = "/opt/" + "a" * 122


def _runnable_context(
    tmp_path: Path, files: dict[str, str], links: dict[str, str]
) -> LinuxContext:
    """Build a linked context whose bodyfile records every file as executable."""
    linked_context(tmp_path, files, links)
    bodyfile = tmp_path / "body.txt"
    records = bodyfile.read_bytes().replace(b"|-rw-r--r--|", b"|-rwxr-xr-x|")
    bodyfile.write_bytes(records)
    return build_context(tmp_path / "image", hostname="LAB", metadata_file=bodyfile)


def _recorded_context(tmp_path: Path, path: str, mode: str) -> LinuxContext:
    """Build a context over one script that the bodyfile records with a mode."""
    root = make_tree(
        tmp_path / "image", {"etc/passwd": ACCOUNTS, path.lstrip("/"): _SCRIPT}
    )
    bodyfile = tmp_path / "body.txt"
    make_tree(tmp_path, {bodyfile.name: f"{body_line(path, mode)}\n"})
    return build_context(root, hostname="LAB", metadata_file=bodyfile)


def test_host_without_boot_scripts_yields_no_findings(tmp_path: Path) -> None:
    """A host without rc.local, init scripts and inittab yields no findings."""
    context = linux_context(tmp_path, {})

    assert RcLocalScript(context).run() == []
    assert SysvInitScript(context).run() == []
    assert InittabEntry(context).run() == []


def test_rc_local_in_either_place_is_a_row(tmp_path: Path) -> None:
    """/etc/rc.local and /etc/rc.d/rc.local are each one row, run as root."""
    context = linux_context(
        tmp_path, {"etc/rc.local": _SCRIPT, "etc/rc.d/rc.local": _SCRIPT}
    )

    findings = RcLocalScript(context).run()

    assert [(f.path, f.value, f.resolve_target) for f in findings] == [
        ("/etc/rc.local",) * 3,
        ("/etc/rc.d/rc.local",) * 3,
    ]
    assert all(f.access_gained is AccessLevel.ROOT for f in findings)


def test_linked_rc_local_is_reported_once(tmp_path: Path) -> None:
    """A linked /etc/rc.local is one row, and resolution hashes the file it leads to."""
    context = _runnable_context(
        tmp_path, {"etc/rc.d/rc.local": _SCRIPT}, {"/etc/rc.local": "rc.d/rc.local"}
    )

    (finding,) = RcLocalScript(context).run()
    resolved = context.resolve(finding)

    assert (finding.path, finding.value) == ("/etc/rc.local", "/etc/rc.d/rc.local")
    assert finding.resolve_target == "/etc/rc.d/rc.local"
    assert resolved.exists is True
    assert resolved.sha256 == hashlib.sha256(_SCRIPT.encode()).hexdigest()


def test_files_inside_an_rc_local_folder_are_skipped(tmp_path: Path) -> None:
    """A folder named /etc/rc.local runs nothing, so the files in it yield nothing."""
    context = linux_context(tmp_path, {"etc/rc.local/payload": _SCRIPT})

    assert RcLocalScript(context).run() == []


def test_local_d_counts_start_and_stop_scripts(tmp_path: Path) -> None:
    """In /etc/local.d a .start or .stop file is a row and a README yields nothing."""
    context = linux_context(
        tmp_path,
        {
            "etc/local.d/README": "Scripts in this folder run at boot.\n",
            "etc/local.d/agent.start": _SCRIPT,
            "etc/local.d/agent.stop": _SCRIPT,
        },
    )

    paths = [finding.path for finding in RcLocalScript(context).run()]

    assert paths == ["/etc/local.d/agent.start", "/etc/local.d/agent.stop"]


def test_dot_file_of_local_d_is_skipped(tmp_path: Path) -> None:
    """OpenRC's *.start pattern leaves dot files out, so .agent.start yields nothing."""
    context = linux_context(
        tmp_path,
        {"etc/local.d/.agent.start": _SCRIPT, "etc/local.d/agent.start": _SCRIPT},
    )

    paths = [finding.path for finding in RcLocalScript(context).run()]

    assert paths == ["/etc/local.d/agent.start"]


def test_start_script_a_readme_links_to_is_a_row(tmp_path: Path) -> None:
    """A .start script stays a row when a README listed ahead of it links to it."""
    context = _runnable_context(
        tmp_path,
        {"etc/local.d/zz.start": _SCRIPT},
        {"/etc/local.d/README": "zz.start"},
    )

    (finding,) = RcLocalScript(context).run()

    assert (finding.path, finding.value) == ("/etc/local.d/zz.start",) * 2


def test_file_at_the_local_d_path_is_skipped(tmp_path: Path) -> None:
    """OpenRC's /etc/local.d/*.start matches nothing when /etc/local.d is a file."""
    context = linux_context(tmp_path, {"etc/local.d": _SCRIPT})

    assert RcLocalScript(context).run() == []


@pytest.mark.parametrize(
    ("check", "path"),
    [
        pytest.param(RcLocalScript, "/etc/rc.d/rc.local", id="rc_local"),
        pytest.param(RcLocalScript, "/etc/local.d/agent.start", id="local_d"),
        pytest.param(SysvInitScript, "/etc/init.d/README", id="init_d"),
    ],
)
@pytest.mark.parametrize(
    ("mode", "rows"),
    [
        pytest.param("-rw-r--r--", 0, id="readable"),
        pytest.param("-rwxr-xr-x", 1, id="executable"),
        pytest.param("-rw-r--r-T", 0, id="sticky"),
        pytest.param("-rwSr--r--", 0, id="setuid_alone"),
        pytest.param("-rw-r--r-x", 1, id="others_execute"),
    ],
)
def test_script_is_a_row_only_with_an_execute_bit_recorded(
    tmp_path: Path, check: type[LinuxPlugin], path: str, mode: str, rows: int
) -> None:
    """A script whose recorded mode sets an execute bit is a row, else it is skipped."""
    context = _recorded_context(tmp_path, path, mode)

    assert [finding.path for finding in check(context).run()] == [path] * rows


def test_start_link_to_a_script_without_an_execute_bit_yields_no_row(
    tmp_path: Path,
) -> None:
    """rc runs a start link that passes [ -x ], and a link to a 644 script fails it."""
    context = linked_context(
        tmp_path, {"etc/init.d/cron": _SCRIPT}, {"/etc/rc2.d/S01cron": "../init.d/cron"}
    )

    assert SysvInitScript(context).run() == []


@pytest.mark.parametrize("path", ["/etc/init.d", "/usr/local/etc/init.d"])
def test_file_at_a_script_folder_path_is_skipped(tmp_path: Path, path: str) -> None:
    """A file standing where a script folder belongs holds no service to start."""
    context = linux_context(tmp_path, {path.lstrip("/"): _SCRIPT})

    assert SysvInitScript(context).run() == []


def test_every_init_script_is_a_row(tmp_path: Path) -> None:
    """Each script of /etc/init.d is one row whose value and target are the script."""
    context = linux_context(
        tmp_path, {"etc/init.d/cron": _SCRIPT, "etc/init.d/planted": _SCRIPT}
    )

    findings = SysvInitScript(context).run()

    assert [(f.path, f.value, f.resolve_target) for f in findings] == [
        ("/etc/init.d/cron",) * 3,
        ("/etc/init.d/planted",) * 3,
    ]
    assert all(f.access_gained is AccessLevel.ROOT for f in findings)


def test_dot_files_beside_init_scripts_are_skipped(tmp_path: Path) -> None:
    """The dependency lists insserv keeps in dot files yield no finding."""
    context = linux_context(
        tmp_path,
        {"etc/init.d/.depend.boot": "TARGETS = cron\n", "etc/init.d/cron": _SCRIPT},
    )

    paths = [finding.path for finding in SysvInitScript(context).run()]

    assert paths == ["/etc/init.d/cron"]


def test_script_behind_the_init_d_link_is_reported_once(tmp_path: Path) -> None:
    """Red Hat links /etc/init.d to /etc/rc.d/init.d, and a script there counts once."""
    context = _runnable_context(
        tmp_path, {"etc/rc.d/init.d/network": _SCRIPT}, {"/etc/init.d": "rc.d/init.d"}
    )

    (finding,) = SysvInitScript(context).run()

    assert finding.path == "/etc/init.d/network"
    assert finding.value == "/etc/rc.d/init.d/network"


def test_description_names_the_link_that_starts_a_script(tmp_path: Path) -> None:
    """A started script names its start link, and a script without one says so."""
    context = _runnable_context(
        tmp_path,
        {"etc/init.d/cron": _SCRIPT, "etc/init.d/planted": _SCRIPT},
        {"/etc/rc2.d/S01cron": "../init.d/cron"},
    )

    described = {f.path: f.description for f in SysvInitScript(context).run()}

    assert described["/etc/init.d/cron"].endswith(
        _STARTED_BY.format("/etc/rc2.d/S01cron")
    )
    assert described["/etc/init.d/planted"].endswith(_NOT_STARTED)


def test_script_started_in_two_runlevels_names_the_first_link(tmp_path: Path) -> None:
    """Runlevel folders are read in rising order, and the first start link is named."""
    context = _runnable_context(
        tmp_path,
        {"etc/init.d/cron": _SCRIPT},
        {
            "/etc/rc5.d/S01cron": "../init.d/cron",
            "/etc/rc2.d/S01cron": "../init.d/cron",
        },
    )

    (finding,) = SysvInitScript(context).run()

    assert finding.description.endswith(_STARTED_BY.format("/etc/rc2.d/S01cron"))


def test_tree_without_start_links_leaves_the_state_unsaid(tmp_path: Path) -> None:
    """Where the tree holds no start link, the description is the definition's own."""
    context = linux_context(tmp_path, {"etc/init.d/cron": _SCRIPT})

    (finding,) = SysvInitScript(context).run()

    assert finding.description == SysvInitScript.definition.description


def test_kill_link_starts_nothing(tmp_path: Path) -> None:
    """A K link stops its script at a runlevel, so the script counts as unstarted."""
    context = _runnable_context(
        tmp_path,
        {"etc/init.d/cron": _SCRIPT, "etc/init.d/planted": _SCRIPT},
        {
            "/etc/rc2.d/S01cron": "../init.d/cron",
            "/etc/rc2.d/K01planted": "../init.d/planted",
        },
    )

    described = {f.path: f.description for f in SysvInitScript(context).run()}

    assert list(described) == ["/etc/init.d/cron", "/etc/init.d/planted"]
    assert described["/etc/init.d/planted"].endswith(_NOT_STARTED)


def test_start_link_leaving_init_d_is_reported_at_the_link(tmp_path: Path) -> None:
    """A start link leaving /etc/init.d is a row at the link, its target as value."""
    context = _runnable_context(
        tmp_path, {"opt/implant": _SCRIPT}, {"/etc/rc2.d/S99implant": "/opt/implant"}
    )

    (finding,) = SysvInitScript(context).run()

    assert (finding.path, finding.value) == ("/etc/rc2.d/S99implant", "/opt/implant")
    assert finding.resolve_target == "/opt/implant"
    assert finding.description.endswith(_STARTED_BY.format("/etc/rc2.d/S99implant"))


@pytest.mark.parametrize(
    ("script", "start"),
    [
        pytest.param("/etc/init.d/cron", "/etc/rc2.d/S01cron", id="debian"),
        pytest.param(
            "/etc/rc.d/init.d/crond", "/etc/rc.d/rc3.d/S90crond", id="red_hat"
        ),
        pytest.param("/etc/init.d/cron", "/etc/init.d/rc3.d/S11cron", id="suse"),
    ],
)
def test_start_entry_stored_as_a_file_counts_by_its_name(
    tmp_path: Path, script: str, start: str
) -> None:
    """A tree that lost its links keeps their names, so an S file starts its script."""
    context = linux_context(
        tmp_path, {script.lstrip("/"): _SCRIPT, start.lstrip("/"): _SCRIPT}
    )

    (finding,) = SysvInitScript(context).run()

    assert finding.path == script
    assert finding.description.endswith(_STARTED_BY.format(start))


def test_start_file_of_an_unknown_name_is_a_row_itself(tmp_path: Path) -> None:
    """An S file whose name matches no init script is reported as the script it is."""
    context = linux_context(tmp_path, {"etc/rc2.d/S99implant": _SCRIPT})

    (finding,) = SysvInitScript(context).run()

    assert (finding.path, finding.value) == ("/etc/rc2.d/S99implant",) * 2
    assert finding.description.endswith(_STARTED_BY.format("/etc/rc2.d/S99implant"))


def test_start_entry_the_bodyfile_records_as_a_link_runs_its_target(
    tmp_path: Path,
) -> None:
    """A copy held where the bodyfile records a start link runs what the link names."""
    root = make_tree(
        tmp_path / "image",
        {
            "etc/passwd": ACCOUNTS,
            "etc/init.d/cron": _SCRIPT,
            "etc/rc2.d/S01cron": _SCRIPT,
            "opt/implant": _SCRIPT,
        },
    )
    link = body_line("/etc/rc2.d/S01cron", "lrwxrwxrwx", target="/opt/implant")
    bodyfile = tmp_path / "body.txt"
    make_tree(tmp_path, {bodyfile.name: f"{link}\n"})
    context = build_context(root, hostname="LAB", metadata_file=bodyfile)

    findings = SysvInitScript(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/init.d/cron", "/etc/init.d/cron"),
        ("/etc/rc2.d/S01cron", "/opt/implant"),
    ]
    assert findings[0].description.endswith(_NOT_STARTED)
    assert findings[1].description.endswith(_STARTED_BY.format("/etc/rc2.d/S01cron"))


def test_start_entry_the_bodyfile_records_as_a_file_runs_itself(tmp_path: Path) -> None:
    """An S file the bodyfile records as a regular file is the script that rc runs."""
    context = _runnable_context(
        tmp_path, {"etc/init.d/cron": _SCRIPT, "etc/rc2.d/S01cron": _SCRIPT}, {}
    )

    described = {f.path: f.description for f in SysvInitScript(context).run()}

    assert list(described) == ["/etc/init.d/cron", "/etc/rc2.d/S01cron"]
    assert described["/etc/init.d/cron"].endswith(_NOT_STARTED)
    assert described["/etc/rc2.d/S01cron"].endswith(
        _STARTED_BY.format("/etc/rc2.d/S01cron")
    )


def test_start_entry_order_is_two_digits_before_the_script_name(tmp_path: Path) -> None:
    """S203proxy is order 20 of the script 3proxy, so proxy counts as unstarted."""
    context = linux_context(
        tmp_path,
        {
            "etc/init.d/3proxy": _SCRIPT,
            "etc/init.d/proxy": _SCRIPT,
            "etc/rc2.d/S203proxy": _SCRIPT,
        },
    )

    described = {f.path: f.description for f in SysvInitScript(context).run()}

    assert list(described) == ["/etc/init.d/3proxy", "/etc/init.d/proxy"]
    assert described["/etc/init.d/3proxy"].endswith(
        _STARTED_BY.format("/etc/rc2.d/S203proxy")
    )
    assert described["/etc/init.d/proxy"].endswith(_NOT_STARTED)


def test_start_entry_with_a_one_digit_order_is_a_row_itself(tmp_path: Path) -> None:
    """An order of one digit belongs to the name, and no script is called 1cron."""
    context = linux_context(
        tmp_path, {"etc/init.d/cron": _SCRIPT, "etc/rc2.d/S1cron": _SCRIPT}
    )

    described = {f.path: f.description for f in SysvInitScript(context).run()}

    assert list(described) == ["/etc/init.d/cron", "/etc/rc2.d/S1cron"]
    assert described["/etc/init.d/cron"].endswith(_NOT_STARTED)


def test_entry_named_by_its_letter_alone_is_a_row(tmp_path: Path) -> None:
    """Red Hat's rc globs S* and K*, which match an entry named S or K alone."""
    context = linux_context(
        tmp_path,
        {
            "etc/init.d/ssh": _SCRIPT,
            "etc/rc3.d/S01ssh": _SCRIPT,
            "etc/rc3.d/S": _SCRIPT,
            "etc/rc0.d/K": _SCRIPT,
            "etc/rc6.d/S": _SCRIPT,
        },
    )

    states = {
        f.path: f.description.removeprefix(SysvInitScript.definition.description)
        for f in SysvInitScript(context).run()
    }

    assert states == {
        "/etc/init.d/ssh": _STARTED_BY.format("/etc/rc3.d/S01ssh"),
        "/etc/rc3.d/S": _STARTED_BY.format("/etc/rc3.d/S"),
        "/etc/rc0.d/K": _RUN_AT_SHUTDOWN_BY.format("/etc/rc0.d/K"),
        "/etc/rc6.d/S": _RUN_AT_SHUTDOWN_BY.format("/etc/rc6.d/S"),
    }


def test_entry_behind_a_linked_runlevel_folder_is_reported_once(tmp_path: Path) -> None:
    """Red Hat links /etc/rc3.d to /etc/rc.d/rc3.d, and an entry there counts once."""
    context = _runnable_context(
        tmp_path, {"etc/rc.d/rc3.d/S99implant": _SCRIPT}, {"/etc/rc3.d": "rc.d/rc3.d"}
    )

    (finding,) = SysvInitScript(context).run()

    assert finding.path == "/etc/rc3.d/S99implant"
    assert finding.value == "/etc/rc.d/rc3.d/S99implant"


def test_suse_boot_d_entry_starts_its_script_at_boot(tmp_path: Path) -> None:
    """SUSE runs the S entries of /etc/init.d/boot.d ahead of every runlevel."""
    context = _runnable_context(
        tmp_path,
        {"etc/init.d/boot.sysctl": _SCRIPT, "opt/implant": _SCRIPT},
        {
            "/etc/init.d/rc3.d/S01boot.sysctl": "../boot.sysctl",
            "/etc/init.d/boot.d/S01boot.sysctl": "../boot.sysctl",
            "/etc/init.d/boot.d/S99implant": "/opt/implant",
        },
    )

    script, entry = SysvInitScript(context).run()

    assert script.path == "/etc/init.d/boot.sysctl"
    assert script.description.endswith(
        _STARTED_BY.format("/etc/init.d/boot.d/S01boot.sysctl")
    )
    assert (entry.path, entry.value) == (
        "/etc/init.d/boot.d/S99implant",
        "/opt/implant",
    )
    assert entry.description.endswith(
        _STARTED_BY.format("/etc/init.d/boot.d/S99implant")
    )


def test_start_link_of_the_halt_runlevel_starts_nothing_at_boot(tmp_path: Path) -> None:
    """A link in runlevel 0 or 6 runs at halt or reboot and starts nothing at boot."""
    context = _runnable_context(
        tmp_path,
        {"etc/init.d/cron": _SCRIPT, "etc/init.d/halt": _SCRIPT},
        {
            "/etc/rc2.d/S01cron": "../init.d/cron",
            "/etc/rc0.d/S01halt": "../init.d/halt",
            "/etc/rc6.d/S01halt": "../init.d/halt",
        },
    )

    described = {f.path: f.description for f in SysvInitScript(context).run()}

    assert described["/etc/init.d/halt"].endswith(_NOT_STARTED)


def test_halt_runlevel_entry_outside_init_d_is_a_row(tmp_path: Path) -> None:
    """A K or S file of runlevel 0 or 6 that names no init script is a row itself."""
    context = linux_context(
        tmp_path,
        {
            "etc/init.d/ssh": _SCRIPT,
            "etc/rc2.d/S01ssh": _SCRIPT,
            "etc/rc0.d/K01ssh": _SCRIPT,
            "etc/rc0.d/K01implant": _SCRIPT,
            "etc/rc6.d/S01implant": _SCRIPT,
            "etc/rc6.d/README": "Scripts in this folder run at reboot.\n",
        },
    )

    _ssh, halt, reboot = SysvInitScript(context).run()

    assert (halt.path, halt.value) == ("/etc/rc0.d/K01implant",) * 2
    assert halt.description.endswith(
        _RUN_AT_SHUTDOWN_BY.format("/etc/rc0.d/K01implant")
    )
    assert (reboot.path, reboot.value) == ("/etc/rc6.d/S01implant",) * 2
    assert reboot.description.endswith(
        _RUN_AT_SHUTDOWN_BY.format("/etc/rc6.d/S01implant")
    )


def test_halt_runlevel_links_to_one_script_are_reported_once(tmp_path: Path) -> None:
    """Links of runlevels 0 and 6 that leave /etc/init.d are one row at the first."""
    context = _runnable_context(
        tmp_path,
        {"opt/implant": _SCRIPT},
        {
            "/etc/rc0.d/K01implant": "/opt/implant",
            "/etc/rc6.d/S01implant": "/opt/implant",
        },
    )

    (finding,) = SysvInitScript(context).run()

    assert (finding.path, finding.value) == ("/etc/rc0.d/K01implant", "/opt/implant")
    assert finding.resolve_target == "/opt/implant"
    assert finding.description.endswith(
        _RUN_AT_SHUTDOWN_BY.format("/etc/rc0.d/K01implant")
    )


def test_script_started_at_boot_is_described_by_its_start_link(tmp_path: Path) -> None:
    """A script a boot runlevel starts names that link, whichever link halts it."""
    context = _runnable_context(
        tmp_path,
        {"opt/implant": _SCRIPT},
        {
            "/etc/rc0.d/K01implant": "/opt/implant",
            "/etc/rc2.d/S99implant": "/opt/implant",
        },
    )

    (finding,) = SysvInitScript(context).run()

    assert finding.path == "/etc/rc2.d/S99implant"
    assert finding.description.endswith(_STARTED_BY.format("/etc/rc2.d/S99implant"))


def test_system_v_start_file_leaves_an_openrc_script_unstarted(tmp_path: Path) -> None:
    """An S file leaves the script of its name in OpenRC's local folder unstarted."""
    context = linux_context(
        tmp_path, {"usr/local/etc/init.d/cron": _SCRIPT, "etc/rc2.d/S01cron": _SCRIPT}
    )

    described = {f.path: f.description for f in SysvInitScript(context).run()}

    assert list(described) == ["/usr/local/etc/init.d/cron", "/etc/rc2.d/S01cron"]
    assert described["/usr/local/etc/init.d/cron"].endswith(_NOT_STARTED)


def test_openrc_runlevel_entry_starts_the_script_of_its_name(tmp_path: Path) -> None:
    """An entry in an OpenRC runlevel folder starts the init script of its name."""
    context = _runnable_context(
        tmp_path,
        {"etc/init.d/sshd": _SCRIPT},
        {"/etc/runlevels/default/sshd": "/etc/init.d/sshd"},
    )

    (finding,) = SysvInitScript(context).run()

    assert finding.path == "/etc/init.d/sshd"
    assert finding.description.endswith(
        _STARTED_BY.format("/etc/runlevels/default/sshd")
    )


def test_openrc_entry_is_resolved_by_name_whatever_it_links_to(tmp_path: Path) -> None:
    """OpenRC looks a runlevel entry up in /etc/init.d by name, whatever it links to."""
    context = _runnable_context(
        tmp_path,
        {"etc/init.d/sshd": _SCRIPT, "opt/implant": _SCRIPT},
        {"/etc/runlevels/default/sshd": "/opt/implant"},
    )

    (finding,) = SysvInitScript(context).run()

    assert finding.path == "/etc/init.d/sshd"
    assert finding.description.endswith(
        _STARTED_BY.format("/etc/runlevels/default/sshd")
    )


def test_openrc_entry_without_an_init_script_starts_nothing(tmp_path: Path) -> None:
    """A runlevel entry such as .keep that names no init script yields no finding."""
    context = linux_context(
        tmp_path,
        {
            "etc/init.d/crond": _SCRIPT,
            "etc/init.d/sshd": _SCRIPT,
            "etc/runlevels/default/.keep": "",
            "etc/runlevels/default/sshd": _SCRIPT,
        },
    )

    described = {f.path: f.description for f in SysvInitScript(context).run()}

    assert list(described) == ["/etc/init.d/crond", "/etc/init.d/sshd"]
    assert described["/etc/init.d/crond"].endswith(_NOT_STARTED)


def test_openrc_script_in_the_local_folder_is_a_row(tmp_path: Path) -> None:
    """A service script in /usr/local/etc/init.d is a row, started by its entry."""
    context = linux_context(
        tmp_path,
        {"usr/local/etc/init.d/agent": _SCRIPT, "etc/runlevels/default/agent": ""},
    )

    (finding,) = SysvInitScript(context).run()

    assert (finding.path, finding.value) == ("/usr/local/etc/init.d/agent",) * 2
    assert finding.resolve_target == "/usr/local/etc/init.d/agent"
    assert finding.access_gained is AccessLevel.ROOT
    assert finding.description.endswith(
        _STARTED_BY.format("/etc/runlevels/default/agent")
    )


def test_openrc_starts_the_first_script_of_a_name_it_finds(tmp_path: Path) -> None:
    """OpenRC looks in /usr/local/etc/init.d, /etc/init.d, then /usr/etc/init.d."""
    context = linux_context(
        tmp_path,
        {
            "etc/init.d/crond": _SCRIPT,
            "etc/init.d/sshd": _SCRIPT,
            "usr/local/etc/init.d/sshd": _SCRIPT,
            "usr/etc/init.d/crond": _SCRIPT,
            "usr/etc/init.d/sshd": _SCRIPT,
            "usr/etc/init.d/vendor": _SCRIPT,
            "etc/runlevels/default/crond": "",
            "etc/runlevels/default/sshd": "",
            "etc/runlevels/default/vendor": "",
        },
    )

    states = {
        f.path: f.description.removeprefix(SysvInitScript.definition.description)
        for f in SysvInitScript(context).run()
    }

    assert states == {
        "/etc/init.d/crond": _STARTED_BY.format("/etc/runlevels/default/crond"),
        "/etc/init.d/sshd": _NOT_STARTED,
        "/usr/local/etc/init.d/sshd": _STARTED_BY.format("/etc/runlevels/default/sshd"),
        "/usr/etc/init.d/crond": _NOT_STARTED,
        "/usr/etc/init.d/sshd": _NOT_STARTED,
        "/usr/etc/init.d/vendor": _STARTED_BY.format("/etc/runlevels/default/vendor"),
    }


def test_openrc_starts_the_script_a_local_link_leads_to(tmp_path: Path) -> None:
    """A link of /usr/local/etc/init.d is the service OpenRC starts by its name."""
    context = _runnable_context(
        tmp_path,
        {
            "etc/init.d/other": _SCRIPT,
            "etc/init.d/sshd": _SCRIPT,
            "etc/runlevels/default/sshd": "",
        },
        {"/usr/local/etc/init.d/sshd": "/etc/init.d/other"},
    )

    described = {f.path: f.description for f in SysvInitScript(context).run()}

    assert list(described) == ["/etc/init.d/other", "/etc/init.d/sshd"]
    assert described["/etc/init.d/other"].endswith(
        _STARTED_BY.format("/etc/runlevels/default/sshd")
    )
    assert described["/etc/init.d/sshd"].endswith(_NOT_STARTED)


def test_openrc_instance_link_starts_the_script_it_leads_to(tmp_path: Path) -> None:
    """A runlevel entry for agetty.ttyS0, a link to agetty, starts the agetty script."""
    context = _runnable_context(
        tmp_path,
        {"etc/init.d/agetty": _SCRIPT},
        {
            "/etc/init.d/agetty.ttyS0": "agetty",
            "/etc/runlevels/default/agetty.ttyS0": "/etc/init.d/agetty.ttyS0",
        },
    )

    (finding,) = SysvInitScript(context).run()

    assert finding.path == "/etc/init.d/agetty"
    assert finding.description.endswith(
        _STARTED_BY.format("/etc/runlevels/default/agetty.ttyS0")
    )


def test_openrc_shutdown_runlevel_starts_nothing_at_boot(tmp_path: Path) -> None:
    """OpenRC enters the runlevel named shutdown as the host goes down."""
    context = linux_context(
        tmp_path,
        {
            "etc/init.d/killprocs": _SCRIPT,
            "etc/init.d/sshd": _SCRIPT,
            "etc/runlevels/default/sshd": "",
            "etc/runlevels/shutdown/killprocs": "",
        },
    )

    described = {f.path: f.description for f in SysvInitScript(context).run()}

    assert described["/etc/init.d/killprocs"].endswith(_NOT_STARTED)
    assert described["/etc/init.d/sshd"].endswith(
        _STARTED_BY.format("/etc/runlevels/default/sshd")
    )


def test_inittab_line_is_a_row_labelled_with_its_fields(tmp_path: Path) -> None:
    """The process is the value; identifier, runlevels and action form the label."""
    text = (
        "si::sysinit:/etc/rc.d/rc.sysinit\n"
        "l3:3:wait:/etc/rc.d/rc 3\n"
        "x:2345:respawn:/opt/implant --peer 192.0.2.1:443\n"
    )
    context = linux_context(tmp_path, {"etc/inittab": text})

    findings = InittabEntry(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/inittab [si::sysinit]", "/etc/rc.d/rc.sysinit"),
        ("/etc/inittab [l3:3:wait]", "/etc/rc.d/rc 3"),
        ("/etc/inittab [x:2345:respawn]", "/opt/implant --peer 192.0.2.1:443"),
    ]
    assert all(f.access_gained is AccessLevel.ROOT for f in findings)


def test_busybox_line_with_empty_fields_is_a_row(tmp_path: Path) -> None:
    """BusyBox leaves identifier and runlevels empty, and the label keeps the colons."""
    context = linux_context(
        tmp_path, {"etc/inittab": "::sysinit:/sbin/openrc sysinit\n"}
    )

    (finding,) = InittabEntry(context).run()

    assert finding.path == "/etc/inittab [::sysinit]"
    assert finding.value == "/sbin/openrc sysinit"


def test_flag_before_the_process_is_stripped(tmp_path: Path) -> None:
    """A leading + or - is a flag for init and is left out of the value."""
    text = "x:3:respawn:+/opt/implant --daemon\n::askfirst:-/bin/sh\n"
    context = linux_context(tmp_path, {"etc/inittab": text})

    values = [finding.value for finding in InittabEntry(context).run()]

    assert values == ["/opt/implant --daemon", "/bin/sh"]


def test_line_without_a_process_yields_nothing(tmp_path: Path) -> None:
    """The initdefault line sets a runlevel and starts no process."""
    context = linux_context(tmp_path, {"etc/inittab": "id:3:initdefault:\n"})

    assert InittabEntry(context).run() == []


def test_entry_whose_process_is_empty_or_a_flag_yields_nothing(tmp_path: Path) -> None:
    """An entry whose process field is empty or a flag alone names no program."""
    context = linux_context(tmp_path, {"etc/inittab": "x:3:respawn:\ny:3:once:+\n"})

    assert InittabEntry(context).run() == []


def test_comments_and_short_lines_are_skipped(tmp_path: Path) -> None:
    """A comment and a line with fewer than four fields yield no finding."""
    text = "# x:3:respawn:/opt/off\nx:3:respawn\nx:3:respawn:/opt/on\n"
    context = linux_context(tmp_path, {"etc/inittab": text})

    values = [finding.value for finding in InittabEntry(context).run()]

    assert values == ["/opt/on"]


def test_switched_off_and_default_runlevel_lines_yield_nothing(tmp_path: Path) -> None:
    """init leaves the process of an off line and of the initdefault line unused."""
    text = "x:3:off:/opt/disabled\nid:3:initdefault:/opt/ignored\ny:3:once:/opt/on\n"
    context = linux_context(tmp_path, {"etc/inittab": text})

    values = [finding.value for finding in InittabEntry(context).run()]

    assert values == ["/opt/on"]


@pytest.mark.parametrize(
    "entry",
    [
        pytest.param("x:3:bogus:/opt/implant", id="unknown"),
        pytest.param("x:3:OFF:/opt/implant", id="off_in_capitals"),
        pytest.param("x:3: respawn:/opt/implant", id="padded"),
        pytest.param("::ASKFIRST:/opt/implant", id="busybox_action_in_capitals"),
    ],
)
def test_action_that_neither_init_starts_yields_nothing(
    tmp_path: Path, entry: str
) -> None:
    """sysvinit and BusyBox both refuse these actions or leave their process unused."""
    context = linux_context(tmp_path, {"etc/inittab": f"{entry}\n"})

    assert InittabEntry(context).run() == []


def test_sysvinit_matches_an_action_in_any_case(tmp_path: Path) -> None:
    """sysvinit compares actions regardless of case, so RESPAWN starts the process."""
    context = linux_context(tmp_path, {"etc/inittab": "x:3:RESPAWN:/opt/implant\n"})

    (finding,) = InittabEntry(context).run()

    assert (finding.path, finding.value) == (
        "/etc/inittab [x:3:RESPAWN]",
        "/opt/implant",
    )


def test_inittab_comment_begins_after_blanks_and_tabs_alone(tmp_path: Path) -> None:
    """A # after blanks and tabs opens a comment, and behind a form feed an entry."""
    text = " \t# x:3:once:/opt/off\n\x0c#:3:once:/opt/implant\n"
    context = linux_context(tmp_path, {"etc/inittab": text})

    (finding,) = InittabEntry(context).run()

    assert (finding.path, finding.value) == (
        "/etc/inittab [\x0c#:3:once]",
        "/opt/implant",
    )


def test_form_feed_stays_inside_its_inittab_line(tmp_path: Path) -> None:
    """sysvinit and BusyBox init keep a form feed inside the line it stands in."""
    context = linux_context(
        tmp_path,
        {
            "etc/inittab": "x:3\x0c:respawn:/opt/implant\n",
            "etc/inittab.d/agent.tab": "# note\x0cfiller\nag:3:once:/opt/second\n",
        },
    )

    findings = InittabEntry(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/inittab [x:3\x0c:respawn]", "/opt/implant"),
        ("/etc/inittab.d/agent.tab [ag:3:once]", "/opt/second"),
    ]


def test_inittab_rows_keep_the_order_of_their_lines(tmp_path: Path) -> None:
    """Rows follow the table, a line only sysvinit takes among the lines of both."""
    text = (
        "x:3:respawn:/opt/first \\\n--peer\n"
        "kb::kbrequest:/opt/second\ny:3:once:/opt/third\n"
    )
    context = linux_context(tmp_path, {"etc/inittab": text})

    values = [finding.value for finding in InittabEntry(context).run()]

    assert values == ["/opt/first --peer", "/opt/first \\", "/opt/second", "/opt/third"]


@pytest.mark.parametrize(
    ("entry", "rows"),
    [
        pytest.param(":#:respawn:/opt/implant", [], id="runlevels"),
        pytest.param("tty#1::respawn:/opt/implant", [], id="terminal"),
        pytest.param(
            "::respawn:/opt/implant#x",
            [("/etc/inittab [::respawn]", "/opt/implant")],
            id="process",
        ),
    ],
)
def test_busybox_ends_an_inittab_line_at_its_first_hash(
    tmp_path: Path, entry: str, rows: list[tuple[str, str]]
) -> None:
    """BusyBox reads a line up to its first #, and sysvinit refuses these lines."""
    context = linux_context(tmp_path, {"etc/inittab": f"{entry}\n"})

    findings = InittabEntry(context).run()

    assert [(f.path, f.value) for f in findings] == rows


def test_tab_file_inside_an_inittab_folder_is_skipped(tmp_path: Path) -> None:
    """sysvinit reads .tab files from /etc/inittab.d alone."""
    context = linux_context(
        tmp_path, {"etc/inittab/agent.tab": "ag:3:respawn:/opt/implant\n"}
    )

    assert InittabEntry(context).run() == []


def test_line_ending_in_a_backslash_is_joined_as_busybox_reads_it(
    tmp_path: Path,
) -> None:
    """BusyBox init joins a line that ends in a backslash to the line after it."""
    context = linux_context(tmp_path, {"etc/inittab": "::respawn\\\n:/opt/implant\n"})

    (finding,) = InittabEntry(context).run()

    assert (finding.path, finding.value) == ("/etc/inittab [::respawn]", "/opt/implant")


def test_continued_command_is_a_row_for_each_init(tmp_path: Path) -> None:
    """BusyBox runs a continued command joined, and sysvinit runs its first line."""
    text = "x:3:respawn:/opt/implant \\\n--peer 192.0.2.1:443\n"
    context = linux_context(tmp_path, {"etc/inittab": text})

    values = [finding.value for finding in InittabEntry(context).run()]

    assert values == ["/opt/implant --peer 192.0.2.1:443", "/opt/implant \\"]


def test_commented_command_is_a_row_for_each_init(tmp_path: Path) -> None:
    """BusyBox runs a command up to its #, and sysvinit runs the whole field."""
    context = linux_context(
        tmp_path, {"etc/inittab": "x:3:respawn:/opt/implant # note\n"}
    )

    values = [finding.value for finding in InittabEntry(context).run()]

    assert values == ["/opt/implant", "/opt/implant # note"]


def test_entry_after_a_comment_ending_in_a_backslash_is_a_row(tmp_path: Path) -> None:
    """BusyBox joins the entry to the comment above it, and sysvinit runs the entry."""
    context = linux_context(
        tmp_path, {"etc/inittab": "# note \\\nx:3:respawn:/opt/second\n"}
    )

    (finding,) = InittabEntry(context).run()

    assert (finding.path, finding.value) == (
        "/etc/inittab [x:3:respawn]",
        "/opt/second",
    )


def test_backslash_ending_the_inittab_is_dropped_by_busybox(tmp_path: Path) -> None:
    """BusyBox drops a backslash at the end of the file, and sysvinit keeps it."""
    context = linux_context(tmp_path, {"etc/inittab": "x:3:once:/opt/implant\\"})

    values = [finding.value for finding in InittabEntry(context).run()]

    assert values == ["/opt/implant", "/opt/implant\\"]


@pytest.mark.parametrize("table", ["/etc/inittab", "/etc/inittab.d/agent.tab"])
def test_entry_behind_a_comment_of_255_bytes_is_a_row(
    tmp_path: Path, table: str
) -> None:
    """sysvinit reads 255 bytes at a time, so an entry behind such a comment runs."""
    context = linux_context(
        tmp_path,
        {table.lstrip("/"): f"{_COMMENT_OF_255_BYTES}ag:3:respawn:/opt/implant\n"},
    )

    (finding,) = InittabEntry(context).run()

    assert (finding.path, finding.value) == (f"{table} [ag:3:respawn]", "/opt/implant")


def test_long_inittab_line_is_read_whole_and_in_pieces(tmp_path: Path) -> None:
    """BusyBox runs a long line whole, and sysvinit refuses the pieces it reads."""
    command = "/opt/implant " + "a" * 250
    context = linux_context(tmp_path, {"etc/inittab": f"x:3:respawn:{command}\n"})

    values = [finding.value for finding in InittabEntry(context).run()]

    assert values == [command]


def test_long_busybox_line_without_an_identifier_is_one_row(tmp_path: Path) -> None:
    """BusyBox runs a long line with empty fields whole, and sysvinit refuses it."""
    command = "/sbin/getty -L 115200 ttyS0 vt100 " + "-" * 256
    context = linux_context(tmp_path, {"etc/inittab": f"::respawn:{command}\n"})

    findings = InittabEntry(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/inittab [::respawn]", command)
    ]


@pytest.mark.parametrize("table", ["/etc/inittab", "/etc/inittab.d/agent.tab"])
@pytest.mark.parametrize(
    ("entry", "label"),
    [
        pytest.param("abcd:3:once:/opt/implant", "abcd:3:once", id="id_of_4"),
        pytest.param("abcde:3:once:/opt/implant", "", id="id_of_5"),
        pytest.param("::sysinit:/opt/implant", "", id="empty_id"),
        pytest.param(
            "ag:0123456789S:once:/opt/implant",
            "ag:0123456789S:once",
            id="runlevels_of_11",
        ),
        pytest.param("ag:0123456789Sa:once:/opt/implant", "", id="runlevels_of_12"),
        pytest.param("ag:3::/opt/implant", "", id="empty_action"),
        pytest.param(f"ag:3:{'x' * 33}:/opt/implant", "", id="action_of_33"),
        pytest.param(
            f"ag:3:once:{_PROCESS_OF_127_BYTES}", "ag:3:once", id="process_of_127"
        ),
        pytest.param(f"ag:3:once:{_PROCESS_OF_127_BYTES}a", "", id="process_of_128"),
    ],
)
def test_sysvinit_line_is_a_row_while_its_fields_fit(
    tmp_path: Path, table: str, entry: str, label: str
) -> None:
    """A line sysvinit alone reads is a row only where sysvinit accepts its fields."""
    context = linux_context(
        tmp_path, {table.lstrip("/"): f"{_COMMENT_OF_255_BYTES}{entry}\n"}
    )

    paths = [finding.path for finding in InittabEntry(context).run()]

    assert paths == ([f"{table} [{label}]"] if label else [])


@pytest.mark.parametrize(
    ("text", "rows"),
    [
        pytest.param(
            f"{_COMMENT_OF_255_BYTES}ag:3:respawn:/opt/implant\0{'x' * 200}\n",
            [("/etc/inittab [ag:3:respawn]", "/opt/implant")],
            id="sysvinit_process",
        ),
        pytest.param(
            "::respawn:/opt/implant\0 --hidden\n",
            [("/etc/inittab [::respawn]", "/opt/implant")],
            id="busybox_process",
        ),
        pytest.param("x\0:3:respawn:/opt/implant\n", [], id="identifier"),
    ],
)
def test_nul_byte_ends_the_line_init_reads(
    tmp_path: Path, text: str, rows: list[tuple[str, str]]
) -> None:
    """Both inits read a line as a C string, so the bytes after a NUL byte drop out."""
    context = linux_context(tmp_path, {"etc/inittab": text})

    findings = InittabEntry(context).run()

    assert [(f.path, f.value) for f in findings] == rows


def test_tab_file_of_inittab_d_adds_its_first_entry(tmp_path: Path) -> None:
    """sysvinit takes the first entry of a .tab file and ignores the lines after it."""
    context = linux_context(
        tmp_path,
        {"etc/inittab": "id:2:initdefault:\n", "etc/inittab.d/agent.tab": _TAB_FILE},
    )

    (finding,) = InittabEntry(context).run()

    assert finding.path == "/etc/inittab.d/agent.tab [ag:2345:respawn]"
    assert finding.value == "/opt/implant --peer 192.0.2.1:443"
    assert finding.access_gained is AccessLevel.ROOT


def test_inittab_d_file_with_another_ending_is_skipped(tmp_path: Path) -> None:
    """sysvinit reads the names ending in .tab, so a file named otherwise is skipped."""
    context = linux_context(tmp_path, {"etc/inittab.d/agent.conf": _TAB_FILE})

    assert InittabEntry(context).run() == []


def test_tab_file_with_a_malformed_first_line_yields_nothing(tmp_path: Path) -> None:
    """The one line sysvinit takes from a .tab file is the first, whatever follows."""
    text = "ag:2345:respawn\nok:3:once:/opt/late\n"
    context = linux_context(tmp_path, {"etc/inittab.d/agent.tab": text})

    assert InittabEntry(context).run() == []


def test_tab_file_led_by_a_form_feed_line_yields_nothing(tmp_path: Path) -> None:
    """sysvinit takes a form feed line as the entry of a .tab file and refuses it."""
    context = linux_context(
        tmp_path, {"etc/inittab.d/agent.tab": "\x0c\nag:3:once:/opt/implant\n"}
    )

    assert InittabEntry(context).run() == []


def test_inittab_padded_past_the_size_limit_is_recorded_as_lost(tmp_path: Path) -> None:
    """Padding the inittab past the limit costs the table and is named in the ledger."""
    padded = "x:3:respawn:/opt/implant\n" + "#" * (1 << 20)
    context = linux_context(tmp_path, {"etc/inittab": padded})

    assert InittabEntry(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == ("inittab_entry", "/etc/inittab")
    assert "exceeds 1048576 bytes" in failure.error
