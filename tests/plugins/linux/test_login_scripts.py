"""Tests for the login script checks (T1037): MOTD scripts and SSH rc files."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.linux.context import LinuxContext, build_context
from pyrsistencesniper.plugins.linux.T1037.login_scripts import (
    MotdScript,
    SshLoginScript,
)

from ...posix.conftest import body_line, make_tree
from .conftest import ACCOUNTS, linux_context

_SCRIPT = "#!/bin/sh\n/opt/implant &\n"
_MOTD = "etc/update-motd.d"
_PLANTED = f"{_MOTD}/99-planted"
_IMPLANT = "opt/implant.sh"
_DIRECTORY = "drwxr-xr-x"
_LINK = "lrwxrwxrwx"
_READ_LIMIT = 1 << 20
_PAST_THE_READ_LIMIT = "#" * _READ_LIMIT + "\n"
_ROOM_FOR_THE_OTHER_LINES = 128

_SSHD_CONFIG = "etc/ssh/sshd_config"
_SSHRC = "etc/ssh/sshrc"
_ROOT_RC = "root/.ssh/rc"
_ALICE_RC = "home/alice/.ssh/rc"
_RC_FILES = {_SSHRC: _SCRIPT, _ROOT_RC: _SCRIPT, _ALICE_RC: _SCRIPT}
_SYSTEM_RC = [f"/{_SSHRC}"]
_EVERY_RC = [f"/{_SSHRC}", f"/{_ROOT_RC}", f"/{_ALICE_RC}"]


def _recorded_context(
    tmp_path: Path, files: dict[str, str], lines: list[str]
) -> LinuxContext:
    """Build a context over a tree with two accounts and a bodyfile of these lines."""
    root = make_tree(tmp_path / "image", {"etc/passwd": ACCOUNTS, **files})
    bodyfile = make_tree(tmp_path, {"body.txt": "\n".join(lines) + "\n"}) / "body.txt"
    return build_context(root, hostname="LAB", metadata_file=bodyfile)


def _linked_motd_context(tmp_path: Path, target_mode: str) -> LinuxContext:
    """Build a context whose bodyfile records a MOTD link to a script of this mode."""
    return _recorded_context(
        tmp_path,
        {_IMPLANT: _SCRIPT},
        [
            body_line(f"/{_IMPLANT}", target_mode),
            body_line(f"/{_MOTD}", _DIRECTORY),
            body_line(f"/{_PLANTED}", _LINK, target=f"/{_IMPLANT}"),
        ],
    )


def test_each_motd_script_is_a_row_run_as_root(tmp_path: Path) -> None:
    """Each script of /etc/update-motd.d is one row with the file as value, as root."""
    context = linux_context(
        tmp_path, {f"{_MOTD}/00-header": _SCRIPT, _PLANTED: _SCRIPT}
    )

    findings = MotdScript(context).run()

    assert [(f.path, f.value, f.resolve_target) for f in findings] == [
        (f"/{_MOTD}/00-header",) * 3,
        (f"/{_PLANTED}",) * 3,
    ]
    assert all(f.access_gained is AccessLevel.ROOT for f in findings)


def test_linked_motd_script_reports_the_link_target(tmp_path: Path) -> None:
    """A link in /etc/update-motd.d is a row whose value and hash are its target's."""
    context = _linked_motd_context(tmp_path, "-rwxr-xr-x")

    (finding,) = MotdScript(context).run()
    resolved = context.resolve(finding)

    assert finding.path == f"/{_PLANTED}"
    assert (finding.value, finding.resolve_target) == (f"/{_IMPLANT}",) * 2
    assert resolved.exists is True
    assert resolved.sha256 == hashlib.sha256(_SCRIPT.encode()).hexdigest()


def test_motd_link_to_a_script_without_an_execute_bit_yields_nothing(
    tmp_path: Path,
) -> None:
    """A link whose target the bodyfile records without an execute bit yields no row."""
    context = _linked_motd_context(tmp_path, "-rw-r--r--")

    assert MotdScript(context).run() == []


@pytest.mark.parametrize(
    "mode",
    [
        "-rwxr-xr-x",
        "-rwxr--r--",
        "-rw-r-xr--",
        "-rw-r--r-x",
        "-rwsr--r--",
        "-rw-r--r-t",
        "r/rrwxr-xr-x",
        "0755",
    ],
)
def test_motd_script_recorded_with_an_execute_bit_is_a_row(
    tmp_path: Path, mode: str
) -> None:
    """A script recorded with an execute bit or a mode of another form is a row."""
    context = _recorded_context(
        tmp_path, {_PLANTED: _SCRIPT}, [body_line(f"/{_PLANTED}", mode)]
    )

    assert [finding.path for finding in MotdScript(context).run()] == [f"/{_PLANTED}"]


@pytest.mark.parametrize(
    "mode",
    [
        "-rw-r--r--",
        "-rwSr--r--",
        "-rw-r--r-T",
        "r/rrw-r--r--",
        "prwxr-xr-x",
        "srwxr-xr-x",
        "crwxrwxrwx",
        "brwxrwxrwx",
    ],
)
def test_motd_entry_with_a_mode_run_parts_skips_yields_nothing(
    tmp_path: Path, mode: str
) -> None:
    """run-parts skips an entry recorded with no execute bit or as no regular file."""
    context = _recorded_context(
        tmp_path, {_PLANTED: _SCRIPT}, [body_line(f"/{_PLANTED}", mode)]
    )

    assert MotdScript(context).run() == []


@pytest.mark.parametrize(
    "mode", [_LINK, f"l/{_LINK}"], ids=["mode_alone", "entry_type_and_mode"]
)
def test_motd_link_recorded_without_a_target_is_a_row(
    tmp_path: Path, mode: str
) -> None:
    """A link the bodyfile records with no target is a row, as run-parts follows it."""
    context = _recorded_context(
        tmp_path,
        {},
        [body_line(f"/{_MOTD}", _DIRECTORY), body_line(f"/{_PLANTED}", mode)],
    )

    assert [finding.path for finding in MotdScript(context).run()] == [f"/{_PLANTED}"]


def test_motd_link_to_a_link_recorded_without_a_target_is_a_row(
    tmp_path: Path,
) -> None:
    """A link to a link the bodyfile records with no target is a row."""
    context = _recorded_context(
        tmp_path,
        {},
        [
            body_line("/opt", _DIRECTORY),
            body_line(f"/{_IMPLANT}", _LINK),
            body_line(f"/{_MOTD}", _DIRECTORY),
            body_line(f"/{_PLANTED}", _LINK, target=f"/{_IMPLANT}"),
        ],
    )

    assert [finding.path for finding in MotdScript(context).run()] == [f"/{_PLANTED}"]


def test_motd_link_that_loops_yields_nothing(tmp_path: Path) -> None:
    """A link the bodyfile records as pointing at itself yields no row."""
    context = _recorded_context(
        tmp_path,
        {},
        [
            body_line(f"/{_MOTD}", _DIRECTORY),
            body_line(f"/{_PLANTED}", _LINK, target=f"/{_PLANTED}"),
        ],
    )

    assert MotdScript(context).run() == []


def test_motd_link_to_a_target_known_absent_yields_nothing(tmp_path: Path) -> None:
    """A link to a file missing from a folder the bodyfile records yields no row."""
    context = _recorded_context(
        tmp_path,
        {},
        [
            body_line("/opt", _DIRECTORY),
            body_line(f"/{_MOTD}", _DIRECTORY),
            body_line(f"/{_PLANTED}", _LINK, target=f"/{_IMPLANT}"),
        ],
    )

    assert MotdScript(context).run() == []


def test_motd_link_to_a_target_of_unknown_presence_is_a_row(tmp_path: Path) -> None:
    """A link into a folder the bodyfile leaves out is a row, its target unknown."""
    context = _recorded_context(
        tmp_path,
        {},
        [
            body_line(f"/{_MOTD}", _DIRECTORY),
            body_line(f"/{_PLANTED}", _LINK, target=f"/{_IMPLANT}"),
        ],
    )

    assert [finding.path for finding in MotdScript(context).run()] == [f"/{_PLANTED}"]


def test_motd_script_of_the_tree_the_bodyfile_lacks_is_a_row(tmp_path: Path) -> None:
    """A script in the tree that the bodyfile leaves out is a row."""
    context = _recorded_context(
        tmp_path, {_PLANTED: _SCRIPT}, [body_line(f"/{_MOTD}", _DIRECTORY)]
    )

    assert [finding.path for finding in MotdScript(context).run()] == [f"/{_PLANTED}"]


def test_motd_row_says_pam_motd_runs_the_executable_files(tmp_path: Path) -> None:
    """A MOTD row says that pam_motd runs the executable files run-parts takes."""
    context = linux_context(tmp_path, {f"{_MOTD}/10-help-text": _SCRIPT})

    (finding,) = MotdScript(context).run()

    assert "pam_motd runs as root the executable files of" in finding.description


def test_system_wide_sshrc_runs_as_root(tmp_path: Path) -> None:
    """/etc/ssh/sshrc is one row with root access; sshd_config beside it yields none."""
    context = linux_context(tmp_path, {_SSHRC: _SCRIPT, _SSHD_CONFIG: "Port 22\n"})

    (finding,) = SshLoginScript(context).run()

    assert (finding.path, finding.value, finding.resolve_target) == (f"/{_SSHRC}",) * 3
    assert finding.access_gained is AccessLevel.ROOT


def test_account_rc_file_runs_as_its_account(tmp_path: Path) -> None:
    """An rc file in root's .ssh is root access and one in a user's is user access."""
    context = linux_context(tmp_path, {_ROOT_RC: _SCRIPT, _ALICE_RC: _SCRIPT})

    findings = SshLoginScript(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (f"/{_ROOT_RC}", f"/{_ROOT_RC}", AccessLevel.ROOT),
        (f"/{_ALICE_RC}", f"/{_ALICE_RC}", AccessLevel.USER),
    ]


def test_host_without_login_scripts_yields_no_findings(tmp_path: Path) -> None:
    """A host without MOTD scripts and rc files yields no findings."""
    context = linux_context(
        tmp_path, {"home/alice/.ssh/authorized_keys": "ssh-ed25519 AAAA alice\n"}
    )

    assert MotdScript(context).run() == []
    assert SshLoginScript(context).run() == []


@pytest.mark.parametrize(
    "name",
    [
        "10-help",
        "plain",
        "99_under",
        "a.b-c",
        "a--b",
        "a-dpkg-old",
        "_foo.dpkg-old",
    ],
)
def test_motd_file_with_a_name_run_parts_accepts_is_a_row(
    tmp_path: Path, name: str
) -> None:
    """The run-parts of Ubuntu 24.04 runs each of these names with --lsbsysinit."""
    context = linux_context(tmp_path, {f"{_MOTD}/{name}": _SCRIPT})

    (finding,) = MotdScript(context).run()

    assert finding.path == f"/{_MOTD}/{name}"


@pytest.mark.parametrize(
    "name",
    [
        "50-news.dpkg-old",
        "10-help.dpkg-dist",
        "60-evil.sh",
        "README.txt",
        ".hidden",
        "Upper-Case",
        "_under",
        "a-b.c",
    ],
)
def test_motd_file_with_a_name_run_parts_skips_yields_nothing(
    tmp_path: Path, name: str
) -> None:
    """run-parts --lsbsysinit skips each of these names, so pam_motd runs none."""
    context = linux_context(tmp_path, {f"{_MOTD}/{name}": _SCRIPT})

    assert MotdScript(context).run() == []


def test_permit_user_rc_no_leaves_out_the_account_files(tmp_path: Path) -> None:
    """With PermitUserRC no sshd runs /etc/ssh/sshrc for every account."""
    context = linux_context(tmp_path, {**_RC_FILES, _SSHD_CONFIG: "PermitUserRC no\n"})

    paths = [finding.path for finding in SshLoginScript(context).run()]

    assert paths == _SYSTEM_RC


def test_sshrc_alone_leaves_sshd_config_unread(tmp_path: Path) -> None:
    """A host with sshrc alone leaves sshd_config unread, so nothing counts as lost."""
    config = "PermitUserRC no\n" + _PAST_THE_READ_LIMIT
    context = linux_context(tmp_path, {_SSHRC: _SCRIPT, _SSHD_CONFIG: config})

    paths = [finding.path for finding in SshLoginScript(context).run()]

    assert paths == _SYSTEM_RC
    assert ledger.failures() == ()


@pytest.mark.parametrize(
    ("config", "paths"),
    [
        pytest.param("PermitUserRC yes\nPermitUserRC no\n", _EVERY_RC, id="yes_first"),
        pytest.param("PermitUserRC no\nPermitUserRC yes\n", _SYSTEM_RC, id="no_first"),
        pytest.param('permituserrc "No" # hardening\n', _SYSTEM_RC, id="quoted"),
        pytest.param("PermitUserRC=no\n", _SYSTEM_RC, id="equals_sign"),
        pytest.param(
            "PermitUserRC no\nMatch User alice\n  PermitUserRC yes\n",
            _EVERY_RC,
            id="yes_in_a_match_block",
        ),
        pytest.param(
            "Match User alice\n  PermitUserRC no\n",
            _EVERY_RC,
            id="no_in_a_match_block",
        ),
        pytest.param(
            "PermitUserRC no\nMatch User alice\n  PermitUserRC no\n",
            _SYSTEM_RC,
            id="no_in_every_place",
        ),
        pytest.param("Match all\n  PermitUserRC no\n", _EVERY_RC, id="no_in_match_all"),
    ],
)
def test_first_value_above_every_block_and_a_yes_in_one_decide(
    tmp_path: Path, config: str, paths: list[str]
) -> None:
    """The first value above every block decides, and a yes in one keeps the files."""
    context = linux_context(tmp_path, {**_RC_FILES, _SSHD_CONFIG: config})

    assert [finding.path for finding in SshLoginScript(context).run()] == paths


def test_permit_user_rc_in_an_included_file_is_in_force(tmp_path: Path) -> None:
    """A PermitUserRC line of an included file read first outranks a later one."""
    context = linux_context(
        tmp_path,
        {
            **_RC_FILES,
            _SSHD_CONFIG: "Include sshd_config.d/*.conf\nPermitUserRC yes\n",
            "etc/ssh/sshd_config.d/10-hardening.conf": "PermitUserRC no\n",
        },
    )

    paths = [finding.path for finding in SshLoginScript(context).run()]

    assert paths == _SYSTEM_RC


@pytest.mark.parametrize("match", ["Match all", "Match Address 192.0.2.0/24"])
@pytest.mark.parametrize("users", [("bob", "alice"), ("alice", "bob")])
def test_one_match_line_in_the_files_of_two_blocks_holds_for_each(
    tmp_path: Path, match: str, users: tuple[str, str]
) -> None:
    """One Match text in the files of two blocks holds for the logins of each block."""
    config = "PermitUserRC no\n" + "".join(
        f"Match User {user}\n  Include /etc/ssh/{user}.conf\n" for user in users
    )
    context = linux_context(
        tmp_path,
        {
            **_RC_FILES,
            _SSHD_CONFIG: config,
            "etc/ssh/bob.conf": f"{match}\n  PermitUserRC no\n",
            "etc/ssh/alice.conf": f"{match}\n  PermitUserRC yes\n",
        },
    )

    assert [finding.path for finding in SshLoginScript(context).run()] == _EVERY_RC


def test_yes_of_a_file_read_twice_keeps_the_account_files(tmp_path: Path) -> None:
    """sshd 10.0p2 gives bob the yes of shared.conf, read twice, so the files stay."""
    context = linux_context(
        tmp_path,
        {
            **_RC_FILES,
            _SSHD_CONFIG: (
                "PermitUserRC no\n"
                "Include /etc/ssh/carol.conf\n"
                "Include /etc/ssh/shared.conf\n"
            ),
            "etc/ssh/carol.conf": "Match User carol\n  Include /etc/ssh/bob.conf\n",
            "etc/ssh/bob.conf": "Match User bob\n  Include /etc/ssh/shared.conf\n",
            "etc/ssh/shared.conf": (
                "PermitUserRC no\nMatch User bob\n  PermitUserRC yes\n"
            ),
        },
    )

    assert [finding.path for finding in SshLoginScript(context).run()] == _EVERY_RC


def test_configuration_file_left_unread_keeps_the_account_files(tmp_path: Path) -> None:
    """An included file padded past the read limit leaves the value unknown."""
    padded = "Match User alice\n  PermitUserRC yes\n" + _PAST_THE_READ_LIMIT
    context = linux_context(
        tmp_path,
        {
            **_RC_FILES,
            _SSHD_CONFIG: "PermitUserRC no\nInclude sshd_config.d/*.conf\n",
            "etc/ssh/sshd_config.d/50-padded.conf": padded,
        },
    )

    paths = [finding.path for finding in SshLoginScript(context).run()]

    assert paths == _EVERY_RC
    assert [failure.check_id for failure in ledger.failures()] == ["ssh_login_script"]


def test_included_file_the_bodyfile_lists_without_a_copy_keeps_the_account_files(
    tmp_path: Path,
) -> None:
    """A drop-in the collection lacks may hold a yes, so the account files stay."""
    config = "PermitUserRC no\nInclude /etc/ssh/sshd_config.d/*.conf\n"
    lines = [
        body_line("/etc/ssh/sshd_config.d", _DIRECTORY),
        body_line("/etc/ssh/sshd_config.d/50-alice.conf"),
    ]
    context = _recorded_context(tmp_path, {**_RC_FILES, _SSHD_CONFIG: config}, lines)

    assert [finding.path for finding in SshLoginScript(context).run()] == _EVERY_RC


def test_included_file_of_unknown_presence_keeps_the_account_files(
    tmp_path: Path,
) -> None:
    """An included file the tree leaves open may hold a yes, so the files stay."""
    config = "PermitUserRC no\nInclude /etc/ssh/extra.conf\n"
    context = linux_context(tmp_path, {**_RC_FILES, _SSHD_CONFIG: config})

    assert [finding.path for finding in SshLoginScript(context).run()] == _EVERY_RC


@pytest.mark.parametrize(
    ("argument", "paths"),
    [
        pytest.param('""""no', _SYSTEM_RC, id="empty_quotes_before"),
        pytest.param("'n''o'", _SYSTEM_RC, id="quoted_parts"),
        pytest.param('"NO"', _SYSTEM_RC, id="capitals"),
        pytest.param("no\t# tab comment", _SYSTEM_RC, id="tab_and_comment"),
        pytest.param('"n\'o"', _EVERY_RC, id="other_quote_inside"),
        pytest.param('"n o"', _EVERY_RC, id="quoted_blank"),
        pytest.param("noo", _EVERY_RC, id="third_letter"),
        pytest.param("on", _EVERY_RC, id="letters_reversed"),
        pytest.param("no#x", _EVERY_RC, id="hash_inside_the_word"),
        pytest.param('"no"x', _EVERY_RC, id="letter_after_the_quotes"),
        pytest.param("\\no", _EVERY_RC, id="backslash"),
        pytest.param('"no', _EVERY_RC, id="open_quote"),
    ],
)
def test_first_word_is_no_in_upper_or_lower_case_and_with_quoted_parts(
    tmp_path: Path, argument: str, paths: list[str]
) -> None:
    """sshd 10.0p2 takes the first word for no exactly where these rows drop out."""
    config = f"PermitUserRC {argument}\n"
    context = linux_context(tmp_path, {**_RC_FILES, _SSHD_CONFIG: config})

    assert [finding.path for finding in SshLoginScript(context).run()] == paths


def test_first_word_spelled_over_a_megabyte_is_read_whole(tmp_path: Path) -> None:
    """A no behind a megabyte of empty quotes inside a block counts as no."""
    spelled = '""' * ((_READ_LIMIT - _ROOM_FOR_THE_OTHER_LINES) // len('""')) + "no"
    config = f"PermitUserRC no\nMatch all\n  PermitUserRC {spelled}\n"
    context = linux_context(tmp_path, {**_RC_FILES, _SSHD_CONFIG: config})

    assert [finding.path for finding in SshLoginScript(context).run()] == _SYSTEM_RC
    assert ledger.failures() == ()
