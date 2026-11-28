"""Tests for linux/sudoers.py: statements, comments and the files a policy includes."""

from __future__ import annotations

import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.linux import sudoers
from pyrsistencesniper.linux.context import LinuxContext, build_context
from pyrsistencesniper.linux.sudoers import read_sudoers
from pyrsistencesniper.posix.filesystem import encode_component

from ..plugins.linux.conftest import ACCOUNTS, linux_context
from ..plugins.linux.trees import linked_context
from ..posix.conftest import make_tree

_CHECK_ID = "probe"
_ROOT = "root ALL=(ALL:ALL) ALL"
_EVE = "eve ALL=(ALL) NOPASSWD: ALL"
_MALLORY = "mallory ALL=(ALL) NOPASSWD: ALL"
_LOCAL = "/etc/sudoers.local"
_INCLUDE_LOCAL = f"@include {_LOCAL}"
_SITE = "/etc/sudoers.site"
_HIDDEN = "/etc/sudoers.hidden"
_HIDDEN_DROP_IN = "/etc/hidden.d/90-eve"
_STORED_BACKSLASH = encode_component("\\")
_STORED_QUOTE = encode_component('"')
_E_ACUTE = "\N{LATIN SMALL LETTER E WITH ACUTE}"
_RAW_BYTE = b"\xff".decode("utf-8", "surrogateescape")
_POLICY_PLUGIN = "Plugin sudoers_policy sudoers.so"
_AUDIT_PLUGIN = "Plugin sudoers_audit sudoers.so"
_RULE_JOINT = "root ALL=ALL \\"
_NEEDS_RAW_BYTE_NAMES = pytest.mark.skipif(
    sys.platform == "darwin", reason="APFS takes file names in UTF-8 alone"
)


def _policies(*names: str) -> dict[str, str]:
    """Return policy files below /etc, each with one rule for the user it names."""
    return {f"etc/policy.{name}": f"{name} ALL=(ALL) ALL\n" for name in names}


def _recorded(
    monkeypatch: pytest.MonkeyPatch, context: LinuxContext, method: str
) -> list[str]:
    """Record the path of every call to one method of the tree."""
    paths: list[str] = []
    original = getattr(context.filesystem, method)

    def recording(path: str) -> object:
        """Note the path and answer as the tree does."""
        paths.append(path)
        return original(path)

    monkeypatch.setattr(context.filesystem, method, recording)
    return paths


def _context_with_bytes(
    tmp_path: Path, file: str, data: bytes, files: dict[str, str]
) -> LinuxContext:
    """Build a tree from the given files and one more file that holds these bytes."""
    context = linux_context(tmp_path, {file: "", **files})
    (context.root / file).write_bytes(data)
    return context


def _path_of(length: int) -> str:
    """Return a path of the given byte length below a folder the tree lacks."""
    folders = "/etc/missing" + f"/{'c' * 200}" * 20
    return f"{folders}/{'c' * (length - len(folders) - 1)}"


def _reads_the_line_behind(tmp_path: Path, line: str) -> bool:
    """Report whether the include line behind a line ending in a backslash is read."""
    context = linux_context(
        tmp_path,
        {"etc/sudoers": f"{line} \\\n{_INCLUDE_LOCAL}\n", _LOCAL[1:]: _EVE},
    )
    return (_LOCAL, _EVE) in read_sudoers(context, _CHECK_ID)


def test_continued_lines_are_one_statement(tmp_path: Path) -> None:
    """Lines joined by a trailing backslash are one statement with single blanks."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": (
                "alice ALL=(ALL) \\\n"
                "    NOPASSWD:   /usr/bin/apt, \\\n"
                "    /usr/bin/systemctl\n"
            )
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers", "alice ALL=(ALL) NOPASSWD: /usr/bin/apt, /usr/bin/systemctl")
    ]


def test_comment_lines_are_skipped_and_a_numeric_user_rule_is_kept(
    tmp_path: Path,
) -> None:
    """A line opened by # is a comment, and one opened by # and a digit is a rule."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": (
                "# This file is edited with visudo.\n"
                "Defaults\tenv_reset\n"
                "    # The user with ID 1000 may run every command.\n"
                "#1000 ALL=(ALL) ALL\n"
            )
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers", "Defaults env_reset"),
        ("/etc/sudoers", "#1000 ALL=(ALL) ALL"),
    ]


def test_include_line_in_either_spelling_reads_the_named_file(tmp_path: Path) -> None:
    """@include and #include each read the file they name, quoted or bare."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f'{_INCLUDE_LOCAL}\n#include "{_SITE}"\n',
            _LOCAL[1:]: "alice ALL=(ALL) ALL\n",
            _SITE[1:]: "bob ALL=(ALL) ALL\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [
        (_LOCAL, "alice ALL=(ALL) ALL"),
        (_SITE, "bob ALL=(ALL) ALL"),
    ]


def test_included_directory_is_read_except_backup_names(tmp_path: Path) -> None:
    """@includedir and #includedir read the files named without a dot or a final ~."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": "@includedir /etc/sudoers.d\n#includedir /etc/site.d\n",
            "etc/sudoers.d/10-admins": "%admin ALL=(ALL) ALL\n",
            "etc/sudoers.d/10-admins~": "eve ALL=(ALL) ALL\n",
            "etc/sudoers.d/20-deploy.bak": "mallory ALL=(ALL) ALL\n",
            "etc/site.d/deploy": "deploy ALL=(ALL) NOPASSWD: ALL\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers.d/10-admins", "%admin ALL=(ALL) ALL"),
        ("/etc/site.d/deploy", "deploy ALL=(ALL) NOPASSWD: ALL"),
    ]


def test_relative_include_path_starts_at_the_including_file(tmp_path: Path) -> None:
    """A path without a leading slash is read from the folder of the including file."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": "@include /opt/policy/main\n",
            "opt/policy/main": "@include extra\n@includedir parts\n",
            "opt/policy/extra": "alice ALL=(ALL) ALL\n",
            "opt/policy/parts/one": "bob ALL=(ALL) ALL\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/opt/policy/extra", "alice ALL=(ALL) ALL"),
        ("/opt/policy/parts/one", "bob ALL=(ALL) ALL"),
    ]


def test_percent_h_in_an_include_path_is_the_hostname(tmp_path: Path) -> None:
    """%h in an include path stands for the name of the scanned host."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": "@include /etc/sudoers.d/%h\n",
            "etc/sudoers.d/LAB": "alice LAB=(ALL) ALL\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers.d/LAB", "alice LAB=(ALL) ALL")
    ]


def test_file_that_includes_itself_is_read_once(tmp_path: Path) -> None:
    """An include line that leads back to an opened file is passed over."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": (
                "root ALL=(ALL) ALL\n"
                "@include /etc/sudoers\n"
                "@include /etc/sudoers.local\n"
            ),
            _LOCAL[1:]: (
                "alice ALL=(ALL) ALL\n"
                "@include /etc/sudoers.local\n"
                "@include /etc/sudoers\n"
            ),
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers", "root ALL=(ALL) ALL"),
        (_LOCAL, "alice ALL=(ALL) ALL"),
    ]


def test_include_chain_is_followed_144_files_deep(tmp_path: Path) -> None:
    """sudo reads 144 nested files, and the include line of the last is unfollowed."""
    chain = {
        f"etc/chain/{number}": (
            f"user{number} ALL=(ALL) ALL\n@include /etc/chain/{number + 1}\n"
        )
        for number in range(1, 146)
    }
    context = linux_context(
        tmp_path, {"etc/sudoers": "@include /etc/chain/1\n", **chain}
    )

    files = [file for file, _statement in read_sudoers(context, _CHECK_ID)]

    assert files == [f"/etc/chain/{number}" for number in range(1, 145)]


def test_file_reached_again_nearer_the_top_follows_its_include_lines(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A file first entered at the depth limit is walked again when named higher up."""
    monkeypatch.setattr(sudoers, "_MAX_INCLUDE_DEPTH", 3)
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": "@include /etc/c1\n@include /etc/x\n",
            "etc/c1": "@include /etc/c2\n",
            "etc/c2": "@include /etc/x\n",
            "etc/x": f"@include {_HIDDEN}\n",
            _HIDDEN[1:]: f"{_EVE}\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [(_HIDDEN, _EVE)]


def test_file_named_through_a_link_in_another_folder_reads_its_relative_includes(
    tmp_path: Path,
) -> None:
    """A relative include path starts at the folder of each spelling of the file."""
    context = linked_context(
        tmp_path,
        {
            "etc/sudoers": "@include /etc/a/x\n@include /etc/link\n",
            "etc/a/x": "@include rel\n",
            "etc/a/rel": f"{_EVE}\n",
            "etc/rel": f"{_MALLORY}\n",
        },
        {"/etc/link": "/etc/a/x"},
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/a/rel", _EVE),
        ("/etc/rel", _MALLORY),
    ]


def test_tree_without_the_main_file_is_read_from_the_drop_in_directory(
    tmp_path: Path,
) -> None:
    """Without /etc/sudoers the files of /etc/sudoers.d are read, backups skipped."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers.d/90-cloud-init-users": "ubuntu ALL=(ALL) NOPASSWD:ALL\n",
            "etc/sudoers.d/90-cloud-init-users.bak": "eve ALL=(ALL) ALL\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers.d/90-cloud-init-users", "ubuntu ALL=(ALL) NOPASSWD:ALL")
    ]


def test_main_file_that_includes_nothing_leaves_the_directory_unread(
    tmp_path: Path,
) -> None:
    """A main file in the tree is the whole policy when it holds no include line."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": "# Managed by configuration management.\n",
            "etc/sudoers.d/deploy": "deploy ALL=(ALL) NOPASSWD: ALL\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == []


def test_file_padded_past_the_size_limit_is_recorded_under_the_check(
    tmp_path: Path,
) -> None:
    """An oversized file costs its statements and is recorded under the given check."""
    padded = "eve ALL=(ALL) NOPASSWD: ALL\n" + "#" * (1 << 20)
    context = linux_context(tmp_path, {"etc/sudoers": padded})

    assert read_sudoers(context, _CHECK_ID) == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (_CHECK_ID, "/etc/sudoers")
    assert "exceeds 1048576 bytes" in failure.error


def test_tree_without_sudoers_files_has_no_statements(tmp_path: Path) -> None:
    """A host without a sudoers policy yields no statements."""
    assert read_sudoers(linux_context(tmp_path, {}), _CHECK_ID) == []


def test_file_included_by_an_earlier_sibling_is_read_once(tmp_path: Path) -> None:
    """A drop-in that another drop-in includes is read once, at its first mention."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": "@includedir /etc/sudoers.d\n",
            "etc/sudoers.d/a": "@include /etc/sudoers.d/b\nfrom_a ALL=(ALL) ALL\n",
            "etc/sudoers.d/b": "from_b ALL=(ALL) ALL\n",
        },
    )

    statements = read_sudoers(context, _CHECK_ID)

    assert statements == [
        ("/etc/sudoers.d/b", "from_b ALL=(ALL) ALL"),
        ("/etc/sudoers.d/a", "from_a ALL=(ALL) ALL"),
    ]


def test_vendor_file_is_read_where_the_administrator_file_is_absent(
    tmp_path: Path,
) -> None:
    """sudo falls back to /usr/etc/sudoers on a host without /etc/sudoers."""
    context = linux_context(
        tmp_path,
        {
            "usr/etc/sudoers": "root ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n",
            "etc/sudoers.d/agent": "agent ALL=(ALL) NOPASSWD: ALL\n",
        },
    )

    statements = read_sudoers(context, _CHECK_ID)

    assert statements == [
        ("/usr/etc/sudoers", "root ALL=(ALL:ALL) ALL"),
        ("/etc/sudoers.d/agent", "agent ALL=(ALL) NOPASSWD: ALL"),
    ]


def test_administrator_file_comes_before_the_vendor_file(tmp_path: Path) -> None:
    """Where both files exist, sudo reads /etc/sudoers and leaves the other unread."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": "admin ALL=(ALL) ALL\n",
            "usr/etc/sudoers": "vendor ALL=(ALL) ALL\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [("/etc/sudoers", "admin ALL=(ALL) ALL")]


def test_comment_line_ending_in_a_backslash_ends_at_its_newline(tmp_path: Path) -> None:
    """A comment ends at its own newline, so the line behind its backslash counts."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": (
                "Defaults env_reset\n"
                "# maintenance window, see ticket 4711 \\\n"
                "eve ALL=(ALL) NOPASSWD: ALL\n"
                "# drop-ins of the site \\\n"
                "@includedir /etc/sudoers.d\n"
            ),
            "etc/sudoers.d/deploy": "deploy ALL=(ALL) NOPASSWD: ALL\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers", "Defaults env_reset"),
        ("/etc/sudoers", _EVE),
        ("/etc/sudoers.d/deploy", "deploy ALL=(ALL) NOPASSWD: ALL"),
    ]


def test_trailing_comment_ending_in_a_backslash_ends_its_statement(
    tmp_path: Path,
) -> None:
    """A comment behind a rule ends at the newline too, so the next line is a rule."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": (
                "root ALL=(ALL:ALL) ALL # the administrator \\\n%wheel ALL=(ALL) ALL\n"
            )
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers", "root ALL=(ALL:ALL) ALL # the administrator \\"),
        ("/etc/sudoers", "%wheel ALL=(ALL) ALL"),
    ]


def test_include_line_a_rule_runs_into_is_lost_with_the_line_after_it(
    tmp_path: Path,
) -> None:
    """sudo leaves that #include line unread, loses the next line and reads on."""
    text = f"{_RULE_JOINT}\n#include {_HIDDEN}\n{_INCLUDE_LOCAL}\n{_EVE}\n"
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": text,
            _HIDDEN[1:]: f"{_MALLORY}\n",
            _LOCAL[1:]: f"{_MALLORY}\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers", "root ALL=ALL"),
        ("/etc/sudoers", _EVE),
    ]


@pytest.mark.parametrize(
    "line",
    [
        pytest.param("", id="empty"),
        pytest.param(" \t", id="blanks"),
        pytest.param("\r", id="return"),
        pytest.param("# maintenance window", id="comment"),
    ],
)
def test_lost_line_behind_the_include_line_may_be_empty_or_a_comment(
    tmp_path: Path, line: str
) -> None:
    """An empty line or a comment is the line sudo loses, and the next one counts."""
    text = f"{_RULE_JOINT}\n#include {_HIDDEN}\n{line}\n{_INCLUDE_LOCAL}\n"
    context = linux_context(
        tmp_path,
        {"etc/sudoers": text, _HIDDEN[1:]: f"{_MALLORY}\n", _LOCAL[1:]: f"{_EVE}\n"},
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers", "root ALL=ALL"),
        (_LOCAL, _EVE),
    ]


def test_include_lines_right_behind_the_lost_one_are_lost_too(tmp_path: Path) -> None:
    """An #include line right behind is lost as well, and so is the line after them."""
    text = (
        f"{_RULE_JOINT}\n#include {_HIDDEN}\n#includedir /etc/hidden.d\n"
        f"{_MALLORY}\n{_EVE}\n"
    )
    context = linux_context(
        tmp_path,
        {"etc/sudoers": text, _HIDDEN[1:]: f"{_MALLORY}\n", _HIDDEN_DROP_IN[1:]: "x\n"},
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers", "root ALL=ALL"),
        ("/etc/sudoers", _EVE),
    ]


def test_lost_line_that_runs_into_an_include_line_loses_the_next_one(
    tmp_path: Path,
) -> None:
    """A lost line whose own joint runs into an #include line costs the next line."""
    text = (
        f"{_RULE_JOINT}\n#include {_HIDDEN}\n{_RULE_JOINT}\n#include {_HIDDEN}\n"
        f"{_MALLORY}\n{_EVE}\n"
    )
    context = linux_context(
        tmp_path, {"etc/sudoers": text, _HIDDEN[1:]: f"{_MALLORY}\n"}
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers", "root ALL=ALL"),
        ("/etc/sudoers", _EVE),
    ]


def test_include_line_whose_rest_runs_into_an_include_line_is_followed(
    tmp_path: Path,
) -> None:
    """An @include line keeps its file, and the line after the #include one is lost."""
    text = f"{_INCLUDE_LOCAL} \\\n#include {_HIDDEN}\n@include {_SITE}\n{_EVE}\n"
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": text,
            _LOCAL[1:]: f"{_ROOT}\n",
            _HIDDEN[1:]: f"{_MALLORY}\n",
            _SITE[1:]: f"{_MALLORY}\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [
        (_LOCAL, _ROOT),
        ("/etc/sudoers", _EVE),
    ]


@pytest.mark.parametrize(
    "lines",
    [
        pytest.param(f"alice ALL = /bin/ls \\\n#include {_HIDDEN}", id="command"),
        pytest.param(f"Defaults env_reset \\\n#include {_HIDDEN}", id="setting"),
        pytest.param(f"{_RULE_JOINT}\n  #include {_HIDDEN}", id="indented"),
        pytest.param(f"{_RULE_JOINT}\n#include", id="keyword alone"),
        pytest.param(f"{_RULE_JOINT}\n#includex {_HIDDEN}", id="longer word"),
        pytest.param(f"{_RULE_JOINT}\n#include\r{_HIDDEN}", id="return"),
    ],
)
def test_joint_into_a_line_sudo_takes_for_a_comment_loses_no_line(
    tmp_path: Path, lines: str
) -> None:
    """Only a joint in a rule into "#include" and a blank costs a line."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f"{lines}\n{_INCLUDE_LOCAL}\n",
            _HIDDEN[1:]: f"{_MALLORY}\n",
            _LOCAL[1:]: f"{_EVE}\n",
        },
    )

    assert (_LOCAL, _EVE) in read_sudoers(context, _CHECK_ID)


def test_rule_for_a_negative_user_id_is_a_statement(tmp_path: Path) -> None:
    """sudo reads # before a minus sign and a digit as a numeric user ID as well."""
    context = linux_context(
        tmp_path, {"etc/sudoers": "#-2 ALL=(ALL) NOPASSWD: ALL\n#-x a comment\n"}
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers", "#-2 ALL=(ALL) NOPASSWD: ALL")
    ]


def test_hash_line_opening_no_comment_in_sudo_is_a_statement(tmp_path: Path) -> None:
    """A line of "#-", or of "#" before a return in it, opens no comment and stays."""
    text = "#-\n#-\r\n   #-\n#\rx\n#\r\n#-x\n"
    context = linux_context(tmp_path, {"etc/sudoers": text})

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers", "#-"),
        ("/etc/sudoers", "#\rx"),
    ]


@pytest.mark.parametrize(
    "line",
    [
        "root ALL = ALL #\r",
        "#\r",
        "Defaults #\r",
        "Defaults env_keep=#\r",
        "alice ALL = /bin/ls #\r",
        "root ALL = ALL #-\r",
    ],
)
def test_hash_before_a_return_within_the_line_opens_no_comment(
    tmp_path: Path, line: str
) -> None:
    """Such a "#" is a stray character, so the backslash joins the next line."""
    assert not _reads_the_line_behind(tmp_path, line)


def test_even_run_of_backslashes_ends_a_line_and_an_odd_one_joins(
    tmp_path: Path,
) -> None:
    """Two backslashes are one escaped backslash, and a third joins the next line."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": (
                "alice ALL=(ALL) /bin/echo \\\\\n"
                "bob ALL=(ALL) /bin/echo \\\\\\\n"
                "    /bin/true\n"
            )
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers", "alice ALL=(ALL) /bin/echo \\\\"),
        ("/etc/sudoers", "bob ALL=(ALL) /bin/echo \\\\ /bin/true"),
    ]


def test_escaped_hash_and_numeric_ids_leave_a_line_continued(tmp_path: Path) -> None:
    """A # behind a backslash or before a digit opens no comment, so the line joins."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": (
                "alice ALL=(ALL) /bin/echo \\#x, \\\n"
                "    /bin/true\n"
                "%#27 ALL=(#0) \\\n"
                "    ALL\n"
            )
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers", "alice ALL=(ALL) /bin/echo \\#x, /bin/true"),
        ("/etc/sudoers", "%#27 ALL=(#0) ALL"),
    ]


def test_blanks_and_a_carriage_return_behind_the_backslash_still_join(
    tmp_path: Path,
) -> None:
    """sudo joins across blanks and a carriage return between backslash and newline."""
    text = "alice ALL=(ALL) \\ \t\n    ALL\nbob ALL=(ALL) \\\r\n    ALL\r\n"
    context = linux_context(tmp_path, {"etc/sudoers": text})

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers", "alice ALL=(ALL) ALL"),
        ("/etc/sudoers", "bob ALL=(ALL) ALL"),
    ]


@pytest.mark.parametrize(
    "line",
    [
        "root ALL = (ALL) ALL\\ ",
        "root ALL = (ALL) ALL\\\r",
        "alice ALL = /bin/ls\\ ",
        "alice ALL = ^/bin/a$\\ ",
        "Defaults env_keep=abc\\ ",
        "Defaults env_keep=abc\\\t",
        "Defaults:alice\\ ",
        "Defaults!/bin/ls\\ ",
    ],
)
def test_backslash_glued_to_a_word_before_a_blank_ends_the_line(
    tmp_path: Path, line: str
) -> None:
    """A word that takes a backslash and the blank behind it ends at the newline."""
    context = linux_context(
        tmp_path, {"etc/sudoers": f"{line}\n{_INCLUDE_LOCAL}\n", _LOCAL[1:]: _EVE}
    )

    assert (_LOCAL, _EVE) in read_sudoers(context, _CHECK_ID)


@pytest.mark.parametrize(
    "line",
    [
        "root ALL = (ALL) ALL \\ ",
        "alice ALL = /bin/ls arg\\ ",
        "Defaults env_reset\\ ",
        "Defaults env_reset, \\ ",
        "Defaults env_keep=abc\\\r",
        "User_Alias U = fe80::1\\ ",
        "Defaults@fe80::1\\ ",
    ],
)
def test_backslash_that_starts_a_token_joins_across_a_blank(
    tmp_path: Path, line: str
) -> None:
    """Where no word takes the backslash, it joins the next line across the blank."""
    context = linux_context(
        tmp_path, {"etc/sudoers": f"{line}\n{_INCLUDE_LOCAL}\n", _LOCAL[1:]: _EVE}
    )

    assert [file for file, _ in read_sudoers(context, _CHECK_ID)] == ["/etc/sudoers"]


def test_text_that_stops_at_a_backslash_keeps_its_last_statement(
    tmp_path: Path,
) -> None:
    """A last line that ends in a backslash and has no newline is still a statement."""
    context = linux_context(tmp_path, {"etc/sudoers": f"{_ROOT}\n{_EVE} \\"})

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers", _ROOT),
        ("/etc/sudoers", _EVE),
    ]


def test_lines_that_may_continue_a_string_are_kept(tmp_path: Path) -> None:
    """sudo reads # inside a string as text, so the lines a string runs on join it."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": (
                'User_Alias ADMINS = "x#\\\n'
                '#y", "z#\\\n'
                '#w", eve\n'
                "# members end above\n"
                "ADMINS ALL=(ALL) ALL\n"
            )
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers", 'User_Alias ADMINS = "x# #y", "z# #w", eve'),
        ("/etc/sudoers", "ADMINS ALL=(ALL) ALL"),
    ]


def test_string_ending_a_line_in_two_backslashes_keeps_the_next_line(
    tmp_path: Path,
) -> None:
    """Inside a string every backslash before the newline joins, an even run too."""
    text = 'Defaults passprompt="a\\\\\n#b", !authenticate\n'
    context = linux_context(tmp_path, {"etc/sudoers": text})

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers", 'Defaults passprompt="a\\ #b", !authenticate'),
    ]


def test_statement_keeps_a_blank_sudo_takes_into_a_word(tmp_path: Path) -> None:
    """Spaces, tabs and line ends collapse, and a no-break space stays in the text."""
    rule = "alice\N{NO-BREAK SPACE}ALL=(ALL) ALL"
    context = linux_context(tmp_path, {"etc/sudoers": f"{rule}\nbob\vALL=(ALL) ALL\n"})

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers", rule),
        ("/etc/sudoers", "bob\vALL=(ALL) ALL"),
    ]


def test_carriage_return_inside_a_line_stays_in_the_statement(tmp_path: Path) -> None:
    """A return sudo rejects within a line stays, and a CRLF line end's is left out."""
    text = "alice\rALL=(ALL) ALL\nbob ALL=(ALL)\rALL\ncarol ALL=(ALL) ALL\r\n"
    context = linux_context(tmp_path, {"etc/sudoers": text})

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers", "alice\rALL=(ALL) ALL"),
        ("/etc/sudoers", "bob ALL=(ALL)\rALL"),
        ("/etc/sudoers", "carol ALL=(ALL) ALL"),
    ]


def test_sudo_rs_file_is_a_policy_beside_the_main_file(tmp_path: Path) -> None:
    """sudo-rs reads /etc/sudoers-rs where sudo reads /etc/sudoers, so both count."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f"{_ROOT}\n",
            "etc/sudoers-rs": f"{_EVE}\n@includedir /etc/sudoers.d\n",
            "etc/sudoers.d/deploy": "deploy ALL=(ALL) NOPASSWD: ALL\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers", _ROOT),
        ("/etc/sudoers-rs", _EVE),
        ("/etc/sudoers.d/deploy", "deploy ALL=(ALL) NOPASSWD: ALL"),
    ]


def test_sudo_rs_file_alone_is_read(tmp_path: Path) -> None:
    """A tree that holds /etc/sudoers-rs as its only policy file is read from it."""
    context = linux_context(tmp_path, {"etc/sudoers-rs": f"{_EVE}\n"})

    assert read_sudoers(context, _CHECK_ID) == [("/etc/sudoers-rs", _EVE)]


def test_each_policy_follows_the_files_it_includes_itself(tmp_path: Path) -> None:
    """A file the main policy reaches too deep is followed from /etc/sudoers-rs."""
    chain = {
        f"etc/c/{n}": f"u{n} ALL=ALL\n@include /etc/c/{n + 1}\n" for n in range(1, 143)
    }
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": "@include /etc/c/1\n",
            **chain,
            "etc/c/143": "u143 ALL=ALL\n@include /etc/x\n",
            "etc/x": f"@include {_HIDDEN}\n",
            _HIDDEN[1:]: f"{_EVE}\n",
            "etc/sudoers-rs": "@include /etc/x\n",
        },
    )

    statements = read_sudoers(context, _CHECK_ID)

    assert len(statements) == 144
    assert statements[-1] == (_HIDDEN, _EVE)


def test_directory_the_main_policy_left_unlisted_is_listed_for_sudo_rs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Lookups the main file spends leave the directory sudo-rs includes in reach."""
    monkeypatch.setattr(sudoers, "_MAX_LOOKUPS_PER_POLICY", 3)
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": "@include /etc/missing\n@includedir /etc/sudoers.d\n",
            "etc/sudoers.d/zz": f"{_EVE}\n",
            "etc/sudoers-rs": "@includedir /etc/sudoers.d\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [("/etc/sudoers.d/zz", _EVE)]
    (failure,) = ledger.failures()
    assert failure.artifact == "/etc/sudoers"


def test_policy_file_named_in_sudo_conf_is_read(tmp_path: Path) -> None:
    """The first line of a plugin counts, and of its sudoers_file arguments the last."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudo.conf": (
                "# Plugin sudoers_audit sudoers.so sudoers_file=/etc/policy.note \\\n"
                "plugin sudoers_audit sudoers.so sudoers_file=/etc/policy.first \\\n"
                "    sudoers_file=/etc/policy.live # sudoers_file=/etc/policy.cut\n"
                "Plugin sudoers_audit sudoers.so sudoers_file=/etc/policy.later\n"
                "Plugin sudoers_io sudoers.so sudoers_file=/etc/policy.io\n"
                "Plugin sudoers_policy sudoers.so\n"
                "Plugin sudoers_policy sudoers.so sudoers_file=/etc/policy.second\n"
            ),
            "etc/sudoers": f"{_ROOT}\n",
            **_policies("note", "first", "live", "cut", "later", "io", "second"),
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers", _ROOT),
        ("/etc/policy.live", "live ALL=(ALL) ALL"),
    ]


def test_policy_file_of_either_plugin_line_is_read(tmp_path: Path) -> None:
    """sudo takes the file of the audit line or of the policy line, by its version."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudo.conf": (
                "Plugin sudoers_policy sudoers.so sudoers_file=/etc/policy.old\n"
                "Plugin sudoers_audit /usr/libexec/sudo/sudoers.so "
                "sudoers_file=/etc/policy.new\n"
            ),
            **_policies("old", "new"),
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/policy.old", "old ALL=(ALL) ALL"),
        ("/etc/policy.new", "new ALL=(ALL) ALL"),
    ]


def test_relative_policy_path_and_doubled_backslash_name_no_file(
    tmp_path: Path,
) -> None:
    """A relative sudoers_file names no fixed file, and two backslashes join nothing."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudo.conf": (
                "Plugin sudoers_audit sudoers.so sudoers_file=etc/policy.relative\n"
                "Plugin sudoers_policy sudoers.so \\\\\n"
                "    sudoers_file=/etc/policy.live\n"
            ),
            "etc/sudoers": f"{_ROOT}\n",
            **_policies("relative", "live"),
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [("/etc/sudoers", _ROOT)]


@pytest.mark.parametrize(
    ("files", "read"),
    [
        pytest.param("/etc/policy.missing:/etc/policy.live", "live", id="missing"),
        pytest.param("/etc/policy.live:/etc/policy.other", "live", id="first"),
        pytest.param("etc/policy.other:/etc/policy.live", "live", id="relative"),
        pytest.param(f"/etc/no/{'a' * 256}:/etc/policy.live", "live", id="no folder"),
        pytest.param(f"{_path_of(4095)}:/etc/policy.live", "live", id="4095 bytes"),
        pytest.param(f"{_path_of(4096)}:/etc/policy.live", "", id="4096 bytes"),
        pytest.param(f"/etc/{'a' * 256}:/etc/policy.live", "", id="long name"),
        pytest.param("/etc/policy.d:/etc/policy.live", "", id="directory"),
        pytest.param("/etc/policy.other/x:/etc/policy.live", "", id="below a file"),
    ],
)
def test_policy_file_of_sudo_conf_is_the_entry_of_its_list_sudo_opens(
    tmp_path: Path, files: str, read: str
) -> None:
    """sudo tries the next entry behind a missing one alone, and reads regular files."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudo.conf": f"{_POLICY_PLUGIN} sudoers_file={files}\n",
            "etc/policy.d/one": f"{_EVE}\n",
            **_policies("live", "other"),
        },
    )

    expected = [(f"/etc/policy.{read}", f"{read} ALL=(ALL) ALL")] if read else []
    assert read_sudoers(context, _CHECK_ID) == expected


def test_sudo_conf_ending_in_a_backslash_keeps_its_last_line(tmp_path: Path) -> None:
    """A sudo.conf that stops behind a joining backslash still states its last line."""
    line = f"{_POLICY_PLUGIN} sudoers_file=/etc/policy.live \\"
    context = linux_context(tmp_path, {"etc/sudo.conf": line, **_policies("live")})

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/policy.live", "live ALL=(ALL) ALL")
    ]


@pytest.mark.parametrize(
    ("conf", "read"),
    [
        pytest.param(
            f"{_POLICY_PLUGIN} sudoers_file=/etc/policy.live\x00zz",
            ["live"],
            id="behind the path",
        ),
        pytest.param(
            f"{_POLICY_PLUGIN}\x00 sudoers_file=/etc/policy.live", [], id="before it"
        ),
        pytest.param(
            f"{_POLICY_PLUGIN} sudoers_file=/etc/policy.live\x00 \\\n"
            f"{_AUDIT_PLUGIN} sudoers_file=/etc/policy.other",
            ["live"],
            id="before a joint",
        ),
        pytest.param(
            f"{_POLICY_PLUGIN} sudoers_file=/etc/policy.live\x00#x \\\n"
            f"{_AUDIT_PLUGIN} sudoers_file=/etc/policy.other",
            ["live"],
            id="before a hash",
        ),
        pytest.param(
            f"{_POLICY_PLUGIN} sudoers_file=/etc/policy.live #x\x00 \\\n"
            f"{_AUDIT_PLUGIN} sudoers_file=/etc/policy.other",
            ["live", "other"],
            id="behind a comment",
        ),
    ],
)
def test_sudo_conf_line_is_read_up_to_a_nul_and_joined_at_its_end(
    tmp_path: Path, conf: str, read: list[str]
) -> None:
    """sudo reads a line up to a NUL, yet a backslash ending it joins the next one."""
    context = linux_context(
        tmp_path, {"etc/sudo.conf": f"{conf}\n", **_policies("live", "other")}
    )

    assert read_sudoers(context, _CHECK_ID) == [
        (f"/etc/policy.{name}", f"{name} ALL=(ALL) ALL") for name in read
    ]


@_NEEDS_RAW_BYTE_NAMES
def test_raw_byte_in_a_sudo_conf_policy_path_names_the_file_of_that_byte(
    tmp_path: Path,
) -> None:
    """sudo.conf names a policy file by its bytes, one UTF-8 leaves undecoded too."""
    line = f"{_POLICY_PLUGIN} sudoers_file=/etc/policy.".encode() + b"\xff\n"
    context = _context_with_bytes(
        tmp_path,
        "etc/sudo.conf",
        line,
        {
            f"etc/policy.{_RAW_BYTE}": f"{_EVE}\n",
            f"etc/policy.{_STORED_BACKSLASH}xff": f"{_MALLORY}\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [(f"/etc/policy.{_RAW_BYTE}", _EVE)]


def test_policy_path_past_the_path_limit_stays_out_of_the_tree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A sudoers_file longer than a path can be is left out before any lookup."""
    line = f"{_AUDIT_PLUGIN} sudoers_file=/{'a/' * 3000}\n"
    context = linux_context(
        tmp_path, {"etc/sudo.conf": line, "etc/sudoers": f"{_ROOT}\n"}
    )
    resolved = _recorded(monkeypatch, context, "resolve")

    assert read_sudoers(context, _CHECK_ID) == [("/etc/sudoers", _ROOT)]
    assert not any(path.startswith("/a/") for path in resolved)


def test_sudo_conf_padded_past_the_size_limit_is_recorded_under_the_check(
    tmp_path: Path,
) -> None:
    """An oversized sudo.conf names no policy file and is recorded as lost."""
    line = f"{_AUDIT_PLUGIN} sudoers_file=/etc/policy.live\n"
    context = linux_context(
        tmp_path,
        {
            "etc/sudo.conf": line + "#" * (1 << 20),
            "etc/sudoers": f"{_ROOT}\n",
            **_policies("live"),
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [("/etc/sudoers", _ROOT)]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (_CHECK_ID, "/etc/sudo.conf")


@pytest.mark.parametrize(
    "line",
    [
        "@includedir /etc/sudoers.d # drop-ins",
        "#includedir /etc/sudoers.d # drop-ins",
        "@include /etc/sudoers.d/90-eve # eve",
        '@include "/etc/sudoers.d/90-eve" # eve',
        '@include"/etc/sudoers.d/90-eve"',
        "@include /etc/sudoers.d/90-eve and more words",
    ],
)
def test_include_path_is_one_word_or_one_quoted_string(
    tmp_path: Path, line: str
) -> None:
    """sudo reads the file an include line names whatever follows the path."""
    context = linux_context(
        tmp_path,
        {"etc/sudoers": f"{_ROOT}\n{line}\n", "etc/sudoers.d/90-eve": f"{_EVE}\n"},
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers", _ROOT),
        ("/etc/sudoers.d/90-eve", _EVE),
    ]


def test_indented_hash_include_is_a_comment(tmp_path: Path) -> None:
    """sudo takes #include at the start of a line only, @include behind blanks too."""
    text = f"    #include {_LOCAL}\n\t@include {_SITE}\n"
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": text,
            _LOCAL[1:]: "alice ALL=(ALL) ALL\n",
            _SITE[1:]: "bob ALL=(ALL) ALL\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [(_SITE, "bob ALL=(ALL) ALL")]


@pytest.mark.parametrize("mark", ["#", "!", "=", ",", "(", ")", ">"])
def test_include_keyword_ends_where_a_word_ends(tmp_path: Path, mark: str) -> None:
    """A character that ends a word ends @include too and starts the relative path."""
    stored = encode_component(f"{mark}inc")
    context = linux_context(
        tmp_path, {"etc/sudoers": f"@include{mark}inc\n", f"etc/{stored}": f"{_EVE}\n"}
    )

    assert read_sudoers(context, _CHECK_ID) == [(f"/etc/{mark}inc", _EVE)]


def test_includedir_keyword_ends_where_a_word_ends(tmp_path: Path) -> None:
    """@includedir glued to a "#" lists the directory the rest of the word names."""
    context = linux_context(
        tmp_path, {"etc/sudoers": "@includedir#dir\n", "etc/#dir/one": f"{_EVE}\n"}
    )

    assert read_sudoers(context, _CHECK_ID) == [("/etc/#dir/one", _EVE)]


@pytest.mark.parametrize("line", ["@includeinc", "@includedirdir", "@include\x1cinc"])
def test_include_keyword_glued_to_a_word_character_includes_nothing(
    tmp_path: Path, line: str
) -> None:
    """The keyword and a character that continues a word make one plain word."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f"{line}\n",
            "etc/inc": f"{_EVE}\n",
            "etc/dir/one": f"{_EVE}\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [("/etc/sudoers", line)]


def test_hash_inside_an_include_path_belongs_to_the_path(tmp_path: Path) -> None:
    """A # that touches the path is part of the word and so of the file name."""
    context = linux_context(
        tmp_path,
        {"etc/sudoers": "@include /etc/site#1\n", "etc/site#1": f"{_EVE}\n"},
    )

    assert read_sudoers(context, _CHECK_ID) == [("/etc/site#1", _EVE)]


def test_backslash_in_a_bare_include_path_keeps_or_spells_a_character(
    tmp_path: Path,
) -> None:
    """A backslash keeps the next character, and x with two hex digits is a byte."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": (
                "@include /etc/sudoers.d/9\\0-eve\n"
                "@include /etc/site\\ rules\n"
                "@include /etc/\\x6c\\x6fcal\n"
                "@include /etc/caf\\xc3\\xa9\n"
            ),
            "etc/sudoers.d/90-eve": f"{_EVE}\n",
            "etc/site rules": "site ALL=(ALL) ALL\n",
            "etc/local": "local ALL=(ALL) ALL\n",
            f"etc/caf{_E_ACUTE}": "cafe ALL=(ALL) ALL\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers.d/90-eve", _EVE),
        ("/etc/site rules", "site ALL=(ALL) ALL"),
        ("/etc/local", "local ALL=(ALL) ALL"),
        (f"/etc/caf{_E_ACUTE}", "cafe ALL=(ALL) ALL"),
    ]


@pytest.mark.parametrize(
    ("line", "name"),
    [
        ("@include /etc/i\\\vnc", "i\\"),
        ("@include /etc/i\\\fnc", "i\\"),
        ("@include /etc/i\\\r", "i\\"),
        ("@include /etc/i\\ ", "i "),
        ("@include /etc/i\\\tnc", "i\tnc"),
    ],
)
def test_bare_include_path_keeps_an_escaped_blank_and_ends_at_other_whitespace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, line: str, name: str
) -> None:
    """A backslash keeps a blank behind it and ends the path at other whitespace."""
    context = linux_context(tmp_path, {"etc/sudoers": f"{line}\n"})
    asked = _recorded(monkeypatch, context, "resolve")

    read_sudoers(context, _CHECK_ID)

    assert {path for path in asked if path.startswith("/etc/i")} == {f"/etc/{name}"}


@pytest.mark.parametrize("keyword", ["@include", "#include"])
def test_backslash_that_starts_a_bare_include_path_is_the_whole_path(
    tmp_path: Path, keyword: str
) -> None:
    """sudo takes no blank into the path behind its first character, a backslash."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f"{keyword} \\ inc\n",
            f"etc/{_STORED_BACKSLASH}": f"{_EVE}\n",
            f"etc/{encode_component(' inc')}": f"{_MALLORY}\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [("/etc/\\", _EVE)]


@pytest.mark.parametrize(
    ("line", "name"),
    [
        ("@include a\\\\ b", "a\\ b"),
        ("@include \\\\ x", "\\ x"),
        ("@include \\x41\\\\ b", "A\\ b"),
    ],
)
def test_escaped_backslash_before_a_blank_leaves_the_blank_in_the_path(
    tmp_path: Path, line: str, name: str
) -> None:
    """sudo finds the word first and resolves its escapes after, so the blank stays."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f"{line}\n",
            f"etc/{encode_component(name)}": f"{_EVE}\n",
            f"etc/{encode_component(name.partition(' ')[0])}": f"{_MALLORY}\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [(f"/etc/{name}", _EVE)]


def test_quoted_include_path_keeps_backslashes_and_joins_across_lines(
    tmp_path: Path,
) -> None:
    """A string keeps each backslash except one before a quote, and joins blankless."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": (
                '@include "/etc/pl\\ain"\n'
                '@include "/etc/quo\\"ted"\n'
                '@include "/etc/sudoers.d/90-\\\n'
                '    eve"\n'
            ),
            f"etc/pl{_STORED_BACKSLASH}ain": "plain ALL=(ALL) ALL\n",
            f"etc/quo{_STORED_QUOTE}ted": "quoted ALL=(ALL) ALL\n",
            "etc/sudoers.d/90-eve": f"{_EVE}\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/pl\\ain", "plain ALL=(ALL) ALL"),
        ('/etc/quo"ted', "quoted ALL=(ALL) ALL"),
        ("/etc/sudoers.d/90-eve", _EVE),
    ]


def test_empty_include_path_names_no_file(tmp_path: Path) -> None:
    """An include line with an empty string reads no file and lists no directory."""
    context = linux_context(
        tmp_path, {"etc/sudoers": f'@includedir ""\n@include ""\n{_ROOT}\n'}
    )

    assert read_sudoers(context, _CHECK_ID) == [("/etc/sudoers", _ROOT)]


@pytest.mark.parametrize(
    ("line", "file"),
    [
        pytest.param('@include "\\"/etc/inc\\""', "/etc/inc", id="string"),
        pytest.param('@include \\"/etc/inc\\"', "/etc/inc", id="escaped quotes"),
        pytest.param("@include \\x22/etc/inc\\x22", "/etc/inc", id="hex escapes"),
        pytest.param('#include \\"/etc/inc"', "/etc/inc", id="older keyword"),
        pytest.param('@include "\\"/etc/no:/etc/inc\\""', "/etc/inc", id="search list"),
        pytest.param('@include "\\"inc\\""', '/etc/inc"', id="relative"),
        pytest.param('@includedir "\\"/etc/dd\\""', "/etc/dd/one", id="directory"),
        pytest.param('@includedir "\\"dd\\""', '/etc/dd"/one', id="relative directory"),
    ],
)
def test_include_path_in_outer_quotes_names_the_file_sudo_strips_it_to(
    tmp_path: Path, line: str, file: str
) -> None:
    """sudo strips a pair of quotes around the path, a relative path's last kept."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f"{line}\n",
            "etc/inc": f"{_EVE}\n",
            f"etc/inc{_STORED_QUOTE}": f"{_EVE}\n",
            "etc/dd/one": f"{_EVE}\n",
            f"etc/dd{_STORED_QUOTE}/one": f"{_EVE}\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [(file, _EVE)]


def test_include_path_of_two_quotes_names_no_file(tmp_path: Path) -> None:
    """A value of two quotes is empty once sudo strips them, so it reads no file."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f'@include "\\"\\""\n{_INCLUDE_LOCAL}\n',
            f"etc/{_STORED_QUOTE * 2}": f"{_MALLORY}\n",
            _LOCAL[1:]: f"{_EVE}\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [(_LOCAL, _EVE)]


def test_include_path_with_an_open_quote_names_no_file(tmp_path: Path) -> None:
    """sudo refuses a string that ends with the line, so its file stays unread."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f'@include "{_LOCAL}\n{_ROOT}\n',
            _LOCAL[1:]: f"{_EVE}\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [("/etc/sudoers", _ROOT)]


@pytest.mark.parametrize(
    ("line", "file"),
    [
        (f"@include /etc/missing:{_LOCAL}", _LOCAL),
        (f"{_INCLUDE_LOCAL}:{_SITE}", _LOCAL),
        (f"@include {_SITE}:{_LOCAL}", _SITE),
        (f'@include "/etc/missing:{_LOCAL}"', _LOCAL),
        (f"#include /etc/missing:{_LOCAL}", _LOCAL),
        (f"{_INCLUDE_LOCAL}:", _LOCAL),
        (f"@include /etc/s\\:{_LOCAL}", _LOCAL),
        (f"@include /etc/s0/../sudoers.local:{_SITE}", _SITE),
    ],
)
def test_include_path_is_the_first_file_of_its_search_list_held(
    tmp_path: Path, line: str, file: str
) -> None:
    """sudo opens the first existing entry of a colon-separated list, and no other."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f"{line}\n",
            _LOCAL[1:]: f"{_EVE}\n",
            _SITE[1:]: f"{_MALLORY}\n",
        },
    )

    assert [path for path, _ in read_sudoers(context, _CHECK_ID)] == [file]


@pytest.mark.parametrize(
    "line", ["@include missing:sudoers.local", f"@include :{_LOCAL}"]
)
def test_relative_later_entry_or_empty_first_entry_names_no_file(
    tmp_path: Path, line: str
) -> None:
    """A later relative entry names no file, and an empty first one names the folder."""
    context = linux_context(
        tmp_path, {"etc/sudoers": f"{line}\n", _LOCAL[1:]: f"{_EVE}\n"}
    )

    assert read_sudoers(context, _CHECK_ID) == []


def test_included_directory_is_the_first_of_its_search_list_held(
    tmp_path: Path,
) -> None:
    """@includedir lists the first directory of its list that exists."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": "@includedir /etc/missing.d:/etc/sudoers.d\n",
            "etc/sudoers.d/90-eve": f"{_EVE}\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [("/etc/sudoers.d/90-eve", _EVE)]


@pytest.mark.parametrize(
    "line",
    [
        f"@include /etc/f/x:{_LOCAL}",
        f"@include /etc/f/x/y:{_LOCAL}",
        f"@include /etc/missing/x:/etc/f/x:{_LOCAL}",
        f"@include /etc/f/:{_LOCAL}",
        f"@include /etc/f/.:{_LOCAL}",
        f"@include /etc/f//x:{_LOCAL}",
        "@include /etc/f/../sudoers.local",
        "@includedir /etc/f/x:/etc/sudoers.d",
        "@includedir /etc/f/:/etc/sudoers.d",
    ],
)
def test_search_list_ends_where_a_path_passes_through_a_regular_file(
    tmp_path: Path, line: str
) -> None:
    """Opening the entry fails as no directory, and sudo then tries no later entry."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f"{line}\n",
            "etc/f": f"{_ROOT}\n",
            _LOCAL[1:]: f"{_EVE}\n",
            "etc/sudoers.d/90-eve": f"{_EVE}\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == []


@pytest.mark.parametrize(
    "line",
    [
        pytest.param(f"@include /etc/{'a' * 256}:{_LOCAL}", id="name"),
        pytest.param(f"@include /etc/{_E_ACUTE * 128}:{_LOCAL}", id="name in bytes"),
        pytest.param(f"@include /etc/{'a' * 256}/x:{_LOCAL}", id="folder"),
        pytest.param(f"@includedir /etc/{'a' * 256}:/etc/sudoers.d", id="directory"),
        pytest.param(f"@include {_path_of(4096)}:{_LOCAL}", id="path"),
        pytest.param(
            f"@include {('/' + _E_ACUTE * 127) * 16}/{'a' * 15}:{_LOCAL}",
            id="path in bytes",
        ),
    ],
)
def test_search_list_ends_at_an_entry_too_long_to_open(
    tmp_path: Path, line: str
) -> None:
    """A name over 255 bytes or a path of 4096 fails to open, so sudo stops there."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f"{line}\n",
            _LOCAL[1:]: f"{_EVE}\n",
            "etc/sudoers.d/90-eve": f"{_EVE}\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == []


@pytest.mark.parametrize(
    "line",
    [
        pytest.param(f"@include /etc/{'a' * 255}:{_LOCAL}", id="name"),
        pytest.param(f"@include /etc/{_E_ACUTE * 127}a:{_LOCAL}", id="name in bytes"),
        pytest.param(f"@include /etc/no/{'a' * 256}:{_LOCAL}", id="behind no folder"),
        pytest.param(f"@include {_path_of(4095)}:{_LOCAL}", id="path"),
    ],
)
def test_search_list_goes_on_past_a_long_entry_that_is_missing(
    tmp_path: Path, line: str
) -> None:
    """A name of 255 bytes, a path of 4095 or a long name in no folder is missing."""
    context = linux_context(
        tmp_path, {"etc/sudoers": f"{line}\n", _LOCAL[1:]: f"{_EVE}\n"}
    )

    assert read_sudoers(context, _CHECK_ID) == [(_LOCAL, _EVE)]


def test_colon_in_the_host_name_divides_the_search_list(tmp_path: Path) -> None:
    """sudo fills in %h before it splits the list, so a colon there divides it too."""
    root = make_tree(
        tmp_path / "image",
        {
            "etc/passwd": ACCOUNTS,
            "etc/sudoers": "@include /etc/sudoers.%h\n",
            "etc/sudoers.lab": f"{_EVE}\n",
        },
    )

    statements = read_sudoers(build_context(root, hostname="lab:x"), _CHECK_ID)

    assert statements == [("/etc/sudoers.lab", _EVE)]


def test_file_that_includes_itself_under_other_spellings_is_read_once(
    tmp_path: Path,
) -> None:
    """Parent steps, a period and a doubled slash all lead back to the open file."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": (
                "eve ALL=(ALL) NOPASSWD: ALL\n"
                "@include a/../sudoers\n"
                "@include ./sudoers\n"
                "@include /etc//sudoers\n"
            ),
            "etc/a/keep": "",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [("/etc/sudoers", _EVE)]


def test_file_included_under_several_spellings_is_read_once(tmp_path: Path) -> None:
    """Spellings of one path name one file, read where it is first mentioned."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": (
                "@include /etc/s0/../shared\n"
                "@include /etc/s1/../shared\n"
                "@include /etc//shared\n"
            ),
            "etc/s0/keep": "",
            "etc/s1/keep": "",
            "etc/shared": f"{_EVE}\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [("/etc/s0/../shared", _EVE)]


def test_directory_included_twice_is_listed_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A directory another include line already named is passed over."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": "@includedir /etc/sudoers.d\n@includedir /etc/./sudoers.d\n",
            "etc/sudoers.d/90-eve": f"{_EVE}\n",
        },
    )
    listed = _recorded(monkeypatch, context, "list_names")

    assert read_sudoers(context, _CHECK_ID) == [("/etc/sudoers.d/90-eve", _EVE)]
    assert [path for path in listed if "sudoers.d" in path] == ["/etc/sudoers.d"]


def test_folder_named_by_an_include_line_is_still_read_as_a_directory(
    tmp_path: Path,
) -> None:
    """A folder an include line names as a file is listed when includedir names it."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": "@include /etc/sudoers.d\n@includedir /etc/sudoers.d\n",
            "etc/sudoers.d/90-eve": f"{_EVE}\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [("/etc/sudoers.d/90-eve", _EVE)]


def test_include_path_past_the_path_limit_names_no_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A path that %h makes longer than a path can be is left out before any lookup."""
    context = linux_context(
        tmp_path, {"etc/sudoers": f"{_ROOT}\n@include /etc/{'%h' * 2000}\n"}
    )
    resolved = _recorded(monkeypatch, context, "resolve")

    assert read_sudoers(context, _CHECK_ID) == [("/etc/sudoers", _ROOT)]
    assert not any("LAB" in path for path in resolved)


def test_percent_h_is_the_host_name_up_to_its_first_dot(tmp_path: Path) -> None:
    """sudo fills %h with the short form of the name /etc/hostname holds."""
    root = make_tree(
        tmp_path / "image",
        {
            "etc/passwd": ACCOUNTS,
            "etc/hostname": "web01.example.com\n",
            "etc/sudoers": "@include /etc/sudoers.%h\n",
            "etc/sudoers.web01": f"{_EVE}\n",
            "etc/sudoers.web01.example.com": "mallory ALL=(ALL) ALL\n",
        },
    )

    assert read_sudoers(build_context(root), _CHECK_ID) == [
        ("/etc/sudoers.web01", _EVE)
    ]


def test_slash_in_the_host_name_is_an_underscore_in_percent_h(tmp_path: Path) -> None:
    """sudo keeps a host name from adding a folder to the path it fills in."""
    root = make_tree(
        tmp_path / "image",
        {
            "etc/passwd": ACCOUNTS,
            "etc/hostname": "web/01\n",
            "etc/sudoers": "@include /etc/sudoers.%h\n",
            "etc/sudoers.web_01": f"{_EVE}\n",
            "etc/sudoers.web/01": "mallory ALL=(ALL) ALL\n",
        },
    )

    assert read_sudoers(build_context(root), _CHECK_ID) == [
        ("/etc/sudoers.web_01", _EVE)
    ]


def test_host_name_holding_a_lone_surrogate_names_a_missing_file(
    tmp_path: Path,
) -> None:
    """A lone surrogate counts as the three bytes it takes, and the rest is read."""
    root = make_tree(
        tmp_path / "image",
        {
            "etc/passwd": ACCOUNTS,
            "etc/sudoers": f"@include /etc/sudoers.%h\n{_INCLUDE_LOCAL}\n",
            _LOCAL[1:]: f"{_EVE}\n",
        },
    )

    statements = read_sudoers(build_context(root, hostname="\ud800"), _CHECK_ID)

    assert statements == [(_LOCAL, _EVE)]


def test_files_past_the_cap_are_recorded_as_lost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The files and directories one policy names are capped, and the cut recorded."""
    monkeypatch.setattr(sudoers, "_MAX_LOOKUPS_PER_POLICY", 3)
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": "@includedir /etc/sudoers.d\n",
            "etc/sudoers.d/a": "alice ALL=(ALL) ALL\n",
            "etc/sudoers.d/b": "bob ALL=(ALL) ALL\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers.d/a", "alice ALL=(ALL) ALL")
    ]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (_CHECK_ID, "/etc/sudoers")
    assert "left unread" in failure.error


@pytest.mark.parametrize(
    "line",
    [
        f'#include"{_LOCAL}"',
        '#includedir"/etc/sudoers.d"',
        f"#include\v{_LOCAL}",
        f"#include\f{_LOCAL}",
        f"@include\v{_LOCAL}",
        f"@include\f{_LOCAL}",
        f"@include\r{_LOCAL}",
        f"@include\x1c{_LOCAL}",
        f"\f{_INCLUDE_LOCAL}",
    ],
)
def test_include_spelling_sudo_refuses_reads_no_file(tmp_path: Path, line: str) -> None:
    """sudo takes these spellings for a comment or a syntax error and opens no file."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f"{line}\n",
            _LOCAL[1:]: f"{_EVE}\n",
            "etc/sudoers.d/90-eve": f"{_EVE}\n",
        },
    )

    assert all(file == "/etc/sudoers" for file, _ in read_sudoers(context, _CHECK_ID))


def test_include_line_a_string_runs_on_into_is_text_of_the_string(
    tmp_path: Path,
) -> None:
    """A string joins the next line whatever it holds, an include line included."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": (
                'Defaults passprompt="#\\\n'
                '@include /etc/sudoers.local x"\n'
                'Defaults badpass_message="a\\\\\n'
                '@include /etc/sudoers.local"\n'
                "root ALL=(ALL) ALL\n"
            ),
            _LOCAL[1:]: f"{_EVE}\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers", f'Defaults passprompt="# {_INCLUDE_LOCAL} x"'),
        ("/etc/sudoers", f'Defaults badpass_message="a\\ {_INCLUDE_LOCAL}"'),
        ("/etc/sudoers", "root ALL=(ALL) ALL"),
    ]


@pytest.mark.parametrize(
    "line",
    [
        'alice ALL = /bin/echo "a #b',
        'alice ALL = /usr/bin/\\ "x #b',
        'alice ALL = sudoedit /etc/hosts "a #b',
        'alice ALL = ^/bin/echo "a$ #b',
        'alice ALL = /bin/echo a\\,"b #c',
        'alice ALL = /bin/echo a=b "c #d',
        'alice ALL = /bin/echo =x "y #b',
        'alice ALL = /bin/echo x= "y #b',
        'alice ALL = /bin/echo \\x= "y #b',
        'alice ALL = /bin/echo \\"= "y #b',
        'Defaults "a #b',
        'Defaults:alice , bob "a #b',
        'Defaults env_reset, !"a #b',
        "Defaults #c",
    ],
)
def test_quote_that_opens_no_string_leaves_the_next_line_a_statement(
    tmp_path: Path, line: str
) -> None:
    """A quote among a command's arguments or where a setting is named stays text."""
    assert _reads_the_line_behind(tmp_path, line)


@pytest.mark.parametrize(
    "line",
    [
        'User_Alias ADMINS = alice "a #b',
        'alice ALL = /bin/echo a,"b #c',
        'alice ALL = /usr/bin/id:"a #b',
        'alice ALL = /bin/echo #1 "a #b',
        'alice ALL = sudoedit/x "a #b',
        'Defaults:"alice #b',
        'Defaults env_reset "a #b',
        'Defaultsx "a #b',
        'Defaults\\x "y #b',
    ],
)
def test_quote_that_opens_a_string_takes_the_next_line_into_it(
    tmp_path: Path, line: str
) -> None:
    """Outside a command and the place of a setting's name a quote opens a string."""
    assert not _reads_the_line_behind(tmp_path, line)


@pytest.mark.parametrize(
    "line",
    [
        'alice ALL = ^/bin/a,b$ "x #b',
        'alice ALL = ^/bin/a:b$ "x #b',
        'alice ALL = ^/bin/a,"x$ #b',
        'alice ALL = (root) ^/bin/(a|b),c$ "y #b',
        'alice ALL = /bin/ls, ^/bin/a,"x$ #b',
        'alice ALL = !^/bin/a,"x$ #b',
        'alice ALL = NOPASSWD:^/bin/a,"x$ #b',
        'alice ALL = CWD=/srv ^/bin/a,"x$ #b',
        'alice ALL = ^/bin/a\\\\$,"x$ #b',
        'alice ALL = ^/bin/a\\#b,"x$ #c',
        'alice ALL = ^/bin/a "x,y$ "z #b',
        'alice ALL = ^/bin/a,b$x "y #b',
        'alice ALL = ^/bin/a$ "x #b',
        'alice ALL = ^/bin/a$, ^/bin/b$ "x #b',
        'Cmnd_Alias C = ^/bin/a,"x$ #b',
    ],
)
def test_regular_expression_command_runs_to_its_dollar(
    tmp_path: Path, line: str
) -> None:
    """A command that "^" opens runs to its last "$", with quotes and commas as text."""
    assert _reads_the_line_behind(tmp_path, line)


@pytest.mark.parametrize(
    "line",
    [
        'alice ALL = ^/bin/ab$x "y #b',
        'alice ALL = ^/bin/a$$ "x #b',
        'alice ALL = ^/bin/a$\\, "x #b',
        'alice ALL = /bin/l\\s "x #b',
        'alice ALL = /bin/a\\x "y #b',
        'alice ALL = / "x #b',
        'alice ALL = sudoedit\\ x "y #b',
        'alice ALL = sudoeditx "y #b',
    ],
)
def test_word_longer_than_the_command_it_starts_with_stays_a_word(
    tmp_path: Path, line: str
) -> None:
    """sudo takes the longest token, so a quote behind such a word opens a string."""
    assert not _reads_the_line_behind(tmp_path, line)


@pytest.mark.parametrize(
    "line",
    [
        'alice ALL = /usr/bin/ "a #b',
        'alice ALL = (root) /usr/bin/ "a #b',
        'alice ALL = /usr/bin/\t"a #b',
        'alice ALL = /usr/bin/,"a #b',
        'alice ALL = NOPASSWD:/usr/bin/ "x #b',
        'alice ALL = !/usr/bin/ "x #b',
        'Cmnd_Alias C = /usr/bin/ "a #b',
    ],
)
def test_command_ending_in_a_slash_takes_no_arguments(
    tmp_path: Path, line: str
) -> None:
    """A folder command keeps the rule state, where a quote behind it opens a string."""
    assert not _reads_the_line_behind(tmp_path, line)


@pytest.mark.parametrize(
    "line",
    [
        'alice ALL = /usr/bin/, /bin/ls "x #b',
        'alice ALL = #0/bin/ls "x #b',
        'alice ALL = (#0)/bin/ls "x #b',
    ],
)
def test_path_behind_a_folder_or_a_numeric_id_is_a_command(
    tmp_path: Path, line: str
) -> None:
    """A path that starts a new token opens a command, whose arguments hold quotes."""
    assert _reads_the_line_behind(tmp_path, line)


@pytest.mark.parametrize(
    "line", ['alice ALL = /bin/echo = "x #b', 'alice ALL = /bin/echo \\:= "y #b']
)
def test_lone_equals_sign_ends_the_arguments_of_a_command(
    tmp_path: Path, line: str
) -> None:
    """An "=" that starts a token and ends at once ends the command, as "," does."""
    assert not _reads_the_line_behind(tmp_path, line)


@pytest.mark.parametrize(
    "line",
    [
        'alice ALL = /bin/ls \r"x #b',
        'alice ALL = /bin/ls a\r"x #b',
        'alice ALL = /bin/ls\r"x #b',
        'alice ALL = sudoedit \r"x #b',
        'alice ALL = ^/bin/a$ \r"x #b',
        'alice ALL = /bin/ls \\\r"x #b',
    ],
)
def test_carriage_return_ends_the_arguments_of_a_command(
    tmp_path: Path, line: str
) -> None:
    """sudo ends a command at a return, so a quote behind it opens a string."""
    assert not _reads_the_line_behind(tmp_path, line)


@pytest.mark.parametrize(
    "line", ["alice ALL = /bin/ls\r#x", "alice ALL = /bin/ls a\r#x"]
)
def test_hash_behind_the_return_that_ends_a_command_opens_a_comment(
    tmp_path: Path, line: str
) -> None:
    """Behind the return a rule goes on, where the "#" opens a comment."""
    assert _reads_the_line_behind(tmp_path, line)


@pytest.mark.parametrize(
    "line",
    [
        'Defaults!/bin/ls"x env_reset # see ticket',
        'Defaults!/bin/cat, /bin/ls"x env_reset # see ticket',
        'Defaults!^/bin/ls"x$ env_reset # see ticket',
        'Defaults!!/bin/ls"x env_reset # see ticket',
        'Defaults! /bin/ls"x env_reset #b',
        'Defaults!/usr/bin/"x env_reset #b',
        'Defaults!/bin/ls\\ "x env_reset #b',
        'Defaults!/bin/ls"x,/bin/cat env_reset #b',
        'Defaults!^/bin/l x="y$ env_reset #b',
        'Defaults:/bin/ls"x env_reset #b',
        'Defaults!^/bin/l\\\\$x"y$ env_reset # c',
        'Defaults!^/bin/l\\\\#x"y$ env_reset # c',
        'Defaults!/usr/bin/ "x env_reset # c',
        'Defaults@^a"c$ env_reset # c',
        'Defaults:#1000 "x #b',
    ],
)
def test_quote_in_a_path_or_expression_a_default_is_bound_to_stays_text(
    tmp_path: Path, line: str
) -> None:
    """sudo lexes a bound path or regular expression into one word, quotes included."""
    assert _reads_the_line_behind(tmp_path, line)


@pytest.mark.parametrize(
    "line",
    [
        'Defaults!/bin/l#x"y env_reset #b',
        'Defaults!/bin/ls:"x env_reset #b',
        'Defaults!^/bin/l$x"y env_reset #b',
        'Defaults!^/bin/l"x env_reset #b',
        'Defaults!^a,^b"x env_reset #b',
        'Defaults!^a$$"x env_reset # c',
        'Defaults!^a$@^b"c$ env_reset # c',
        'Defaults!x@^a"c$ env_reset # c',
        'Defaults@h^a"c$ env_reset # c',
        'Defaults!/bin/l\\s"x env_reset # c',
    ],
)
def test_quote_behind_a_bound_path_expression_or_word_opens_a_string(
    tmp_path: Path, line: str
) -> None:
    """A quote behind a bound path, expression or plain word opens a string."""
    assert not _reads_the_line_behind(tmp_path, line)


@pytest.mark.parametrize("binding", ["Defaults:alice#x", "Defaults!/bin/ls#x"])
def test_hash_in_what_a_default_is_bound_to_opens_no_comment(
    tmp_path: Path, binding: str
) -> None:
    """sudo takes "#" in a binding for a stray character, so the backslash joins."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f"{binding} \\\n{_INCLUDE_LOCAL}\n",
            _LOCAL[1:]: f"{_EVE}\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers", f"{binding} {_INCLUDE_LOCAL}")
    ]


@pytest.mark.parametrize(
    "line",
    [
        "Defaults@#x",
        "Defaults@ #x",
        "Defaults@\t#x",
        "Defaults@!#x",
        "Defaults@!!#x",
        "Defaults@,#x",
        "Defaults@ ,#x",
        "Defaults@(#x",
        "Defaults@)#x",
        "Defaults@:#x",
        "Defaults@=#x",
        "Defaults@>#x",
        "Defaults: #x",
        "Defaults:\t#x",
        "Defaults: !#x",
        "Defaults: (#x",
        "Defaults: )#x",
        "Defaults: =#x",
        "Defaults: #-x",
        "Defaults: \r#x",
        "Defaults! #x",
        "Defaults!  !#x",
        "Defaults> #x",
        "Defaults> (#x",
    ],
)
def test_mark_before_no_bound_word_leaves_a_hash_that_opens_a_comment(
    tmp_path: Path, line: str
) -> None:
    """Then "Defaults@" is a word, and behind other marks a blank starts settings."""
    assert _reads_the_line_behind(tmp_path, line)


@pytest.mark.parametrize(
    "line",
    [
        "Defaults:#x",
        "Defaults!#x",
        "Defaults>#x",
        "Defaults:!#x",
        "Defaults:(#x",
        "Defaults: ,#x",
        "Defaults@@#x",
        "Defaults@h#x",
        "Defaults@#1",
        "Defaults: #1",
        "Defaults@ #-1",
        "Defaults: x#y",
        'Defaults@ "h"#y',
        "Defaults: \\x#y",
    ],
)
def test_hash_where_the_binding_is_read_is_stray(tmp_path: Path, line: str) -> None:
    """A "#" at a mark, behind a bound word or before a digit leaves the line joined."""
    assert not _reads_the_line_behind(tmp_path, line)


@pytest.mark.parametrize(
    "line",
    [
        'Defaults X "y #b',
        'Defaults 1 "y #b',
        'Defaults = "y #b',
        'Defaults env_reset, X "y #b',
        'Defaults env_reset,"y #b',
    ],
)
def test_stray_character_where_a_setting_is_named_opens_no_string(
    tmp_path: Path, line: str
) -> None:
    """Only a lower-case name starts a setting, so a quote before one stays text."""
    assert _reads_the_line_behind(tmp_path, line)


@pytest.mark.parametrize(
    "line",
    [
        "Defaults #1",
        "Defaults #-1",
        "Defaults env_keep=#1",
        "Defaults env_keep=#-1",
        "Defaults env_keep=x#1",
        "Defaults env_reset, #1",
        "Defaults env_reset,#-1",
    ],
)
def test_hash_before_a_digit_where_a_setting_is_named_or_valued_is_stray(
    tmp_path: Path, line: str
) -> None:
    """sudo opens no comment at a "#" before a digit there, so the backslash joins."""
    assert not _reads_the_line_behind(tmp_path, line)


def test_quote_behind_a_setting_value_opens_a_string(tmp_path: Path) -> None:
    """A quote behind the value of a setting opens a string."""
    assert not _reads_the_line_behind(tmp_path, 'Defaults env_keep=a"b c" "y #b')


def test_caret_words_behind_one_with_no_dollar_are_scanned_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each "^" up to the "#" a scan for "$" stopped at starts a word unscanned."""
    scans: list[int] = []
    original = sudoers._REGEX_BODY

    def match(text: str, position: int) -> re.Match[str] | None:
        """Note where a scan starts and scan as the reader does."""
        scans.append(position)
        return original.match(text, position)

    monkeypatch.setattr(sudoers, "_REGEX_BODY", SimpleNamespace(match=match))
    binding = "Defaults!" + "^a," * 1000 + '"x env_reset #b'

    assert not _reads_the_line_behind(tmp_path, binding)
    assert scans == [len("Defaults!^")]


@pytest.mark.parametrize(
    "files",
    [
        {"etc/sudoers-rs": "@include /etc//sudoers\n"},
        {"etc/sudo.conf": f"{_POLICY_PLUGIN} sudoers_file=/etc//sudoers\n"},
    ],
)
def test_main_file_another_policy_names_again_is_read_once(
    tmp_path: Path, files: dict[str, str]
) -> None:
    """A policy that names the main file again under another spelling adds no row."""
    context = linux_context(tmp_path, {"etc/sudoers": f"{_ROOT}\n", **files})

    assert read_sudoers(context, _CHECK_ID) == [("/etc/sudoers", _ROOT)]


def test_file_that_several_policies_reach_is_read_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A drop-in both policy files include is read once, under its first spelling."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": "@includedir /etc/sudoers.d\n",
            "etc/sudoers-rs": (
                "@includedir /etc/sudoers.d/\n@include /etc/sudoers.d//90-eve\n"
            ),
            "etc/sudoers.d/90-eve": f"{_EVE}\n",
        },
    )
    read: list[str] = []
    original = context.filesystem.read_bytes

    def recording(path: str, limit: int) -> bytes | None:
        """Note the path and read the file as the tree does."""
        read.append(path)
        return original(path, limit)

    monkeypatch.setattr(context.filesystem, "read_bytes", recording)

    assert read_sudoers(context, _CHECK_ID) == [("/etc/sudoers.d/90-eve", _EVE)]
    assert [path for path in read if "sudoers" in path] == [
        "/etc/sudoers",
        "/etc/sudoers.d/90-eve",
        "/etc/sudoers-rs",
    ]


@pytest.mark.parametrize(
    "lines",
    [
        f'alice ALL = CWD=/srv APPARMOR_PROFILE="p #b \\\n{_INCLUDE_LOCAL} "/bin/true',
        f'alice ALL = CHROOT=/srv CWD="/a #b \\\n{_INCLUDE_LOCAL} "/bin/true',
        f'alice ALL = CWD=/srv ROLE="r #b \\\n{_INCLUDE_LOCAL} " /bin/true',
        f'alice ALL = CWD = /srv ROLE="r #b \\\n{_INCLUDE_LOCAL} " /bin/true',
    ],
)
def test_path_of_a_cwd_or_chroot_option_opens_no_command(
    tmp_path: Path, lines: str
) -> None:
    """A CWD= or CHROOT= path is a value, so a quote behind it opens a string."""
    context = linux_context(
        tmp_path,
        {"etc/sudoers": f"{lines}\n{_ROOT}\n", _LOCAL[1:]: f"{_MALLORY}\n"},
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers", " ".join(lines.replace("\\\n", " ").split())),
        ("/etc/sudoers", _ROOT),
    ]


def test_quote_inside_the_path_of_an_option_stays_text(tmp_path: Path) -> None:
    """sudo ends an option path at a blank, so a quote inside it opens no string."""
    assert _reads_the_line_behind(tmp_path, 'alice ALL = CWD=/srv"x #b')


def test_quote_behind_the_comma_that_ends_an_option_path_opens_a_string(
    tmp_path: Path,
) -> None:
    """An option path ends at a comma, and a quote behind it opens a string."""
    assert not _reads_the_line_behind(tmp_path, 'alice ALL = CWD=/srv,"x #b')


@pytest.mark.parametrize(
    "line",
    [
        'alice ALL = CWD="x #b',
        'alice ALL = CWD= "x #b',
        'alice ALL = CWD "x #b',
        'alice ALL = CHROOT="/srv" "x #b',
        'alice ALL = CWD="/srv" x "y #b',
        'alice ALL = CWD #x "y #b',
        'alice ALL = CWD=#x "y #b',
    ],
)
def test_quote_where_an_option_expects_its_path_opens_a_string(
    tmp_path: Path, line: str
) -> None:
    """The path of CWD or CHROOT may be a string, and a "#" before it is stray."""
    assert not _reads_the_line_behind(tmp_path, line)


@pytest.mark.parametrize(
    "line",
    [
        'alice ALL = CWD="/srv" /bin/ls "x #b',
        'alice ALL = CWD="/srv"/bin/ls "x #b',
        'alice ALL = CWD="/srv" #b',
        'alice ALL = CWD="/srv" "x" #b',
        'alice ALL = CWD="/srv" = #b',
    ],
)
def test_string_an_option_takes_for_its_path_returns_to_the_rule(
    tmp_path: Path, line: str
) -> None:
    """Behind the string of an option path a "#" opens a comment and "/" a command."""
    assert _reads_the_line_behind(tmp_path, line)


@pytest.mark.parametrize(
    "line",
    [
        "alice ALL = CWD=+ng #x",
        "alice ALL = CWD=%g #x",
        "alice ALL = CWD=%:g #x",
        "alice ALL = CWD=%#1 #x",
        "alice ALL = CWD=ALL #x",
        "alice ALL = CWD=X #x",
        "alice ALL = CWD=X_1 #x",
        "alice ALL = CHROOT=CWD #x",
        "alice ALL = CWD=1.2.3.4 #x",
        "alice ALL = CWD=1.2.3.4/24 #x",
        "alice ALL = CWD=10.0.0.0/255.0.0.0 #x",
        "alice ALL = CWD=fe80::1 #x",
        "alice ALL = CWD=fe80::1/64 #x",
        "alice ALL = CWD=:: #x",
    ],
)
def test_netgroup_group_alias_or_address_keeps_an_option_expecting_its_path(
    tmp_path: Path, line: str
) -> None:
    """The option still expects its path behind such a token, so the "#" is stray."""
    assert not _reads_the_line_behind(tmp_path, line)


@pytest.mark.parametrize(
    "line",
    [
        "alice ALL = CWD=srv #x",
        "alice ALL = CWD=+ #x",
        "alice ALL = CWD=% #x",
        "alice ALL = CWD=%#x #y",
        "alice ALL = CWD=ALLx #x",
        "alice ALL = CWD=X-1 #x",
        "alice ALL = CWD=1.2.3.456 #x",
        "alice ALL = CWD=1.2.3.4/33 #x",
        "alice ALL = CWD=a:b #x",
        "alice ALL = CWD=::1.2.3.4 #x",
        "alice ALL = CWD=fe80::zz #x",
        "alice ALL = CWD=1:2:3:4:5:6:7:8:9 #x",
    ],
)
def test_word_longer_than_such_a_token_is_the_path_of_an_option(
    tmp_path: Path, line: str
) -> None:
    """A word that outruns every netgroup, group, alias and address ends the option."""
    assert _reads_the_line_behind(tmp_path, line)


@pytest.mark.parametrize(
    ("line", "read"),
    [
        ('alice ALL = %:CWD=/srv "x #b', True),
        ('alice ALL = ::CWD=/srv "x #b', True),
        ('alice ALL = ::1/64/bin/ls "x #b', True),
        ('alice ALL = %:sudoedit "x #b', False),
    ],
)
def test_group_or_address_runs_over_the_keyword_or_mask_behind_it(
    tmp_path: Path, line: str, read: bool
) -> None:
    """sudo reads "%:CWD", "::C", "::1/64" and "%:sudoedit" as one token each."""
    assert _reads_the_line_behind(tmp_path, line) is read


@pytest.mark.parametrize(
    "blank",
    [
        "\N{NO-BREAK SPACE}",
        "\x85",
        "\N{LINE SEPARATOR}",
        "\N{IDEOGRAPHIC SPACE}",
    ],
)
def test_unicode_blank_inside_a_bare_include_path_belongs_to_it(
    tmp_path: Path, blank: str
) -> None:
    """sudo ends a bare path at an ASCII blank only, so other blanks are in the name."""
    name = f"/etc/site{blank}rules"
    context = linux_context(
        tmp_path, {"etc/sudoers": f"@include {name}\n", name[1:]: f"{_EVE}\n"}
    )

    assert read_sudoers(context, _CHECK_ID) == [(name, _EVE)]


def test_control_character_inside_a_bare_include_path_belongs_to_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A file separator inside a bare path is part of the name the tree is asked for."""
    context = linux_context(tmp_path, {"etc/sudoers": "@include /etc/site\x1crules\n"})
    resolved = _recorded(monkeypatch, context, "resolve")

    assert read_sudoers(context, _CHECK_ID) == []
    assert "/etc/site\x1crules" in resolved


@_NEEDS_RAW_BYTE_NAMES
@pytest.mark.parametrize(
    "line",
    [
        pytest.param(b'@include "/etc/\xff"\n', id="quoted"),
        pytest.param(b"@include /etc/\xff\n", id="bare"),
        pytest.param(b"@include /etc/\\\xff\n", id="behind a backslash"),
    ],
)
def test_raw_byte_in_an_include_path_names_the_file_of_that_byte(
    tmp_path: Path, line: bytes
) -> None:
    """A byte that UTF-8 leaves undecoded names the file of that byte."""
    context = _context_with_bytes(
        tmp_path,
        "etc/sudoers",
        line,
        {
            f"etc/{_RAW_BYTE}": f"{_EVE}\n",
            f"etc/{_STORED_BACKSLASH}xff": f"{_MALLORY}\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [(f"/etc/{_RAW_BYTE}", _EVE)]


def test_raw_byte_in_a_statement_is_reported_as_an_escape(tmp_path: Path) -> None:
    """A row spells a byte that UTF-8 leaves undecoded as a backslash escape."""
    context = _context_with_bytes(
        tmp_path, "etc/sudoers", b"eve ALL=(ALL) NOPASSWD: /opt/\xff\n", {}
    )

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers", "eve ALL=(ALL) NOPASSWD: /opt/\\xff")
    ]


@pytest.mark.parametrize(
    "line",
    [
        f"{_INCLUDE_LOCAL}\x00zz",
        f"{_INCLUDE_LOCAL}\\x00zz",
        f"#include {_LOCAL}\\x00zz",
        f"{_INCLUDE_LOCAL}\\x00",
    ],
)
def test_nul_byte_or_its_escape_ends_an_include_path(tmp_path: Path, line: str) -> None:
    """sudo reads a line and a path as C strings, so a NUL ends the path."""
    context = linux_context(
        tmp_path, {"etc/sudoers": f"{line}\n", _LOCAL[1:]: f"{_EVE}\n"}
    )

    assert read_sudoers(context, _CHECK_ID) == [(_LOCAL, _EVE)]


@pytest.mark.parametrize(
    "line",
    [
        "root ALL=(ALL) ALL \x00\\",
        "root ALL=(ALL) AL\x00L \\",
        'Defaults passprompt="a\x00b \\',
        'User_Alias A = "x\x00" \\',
    ],
)
def test_backslash_behind_a_nul_joins_no_line(tmp_path: Path, line: str) -> None:
    """sudo cuts a line at its first NUL, so the include line behind it is read."""
    context = linux_context(
        tmp_path,
        {"etc/sudoers": f"{line}\n{_INCLUDE_LOCAL}\n", _LOCAL[1:]: f"{_EVE}\n"},
    )

    assert (_LOCAL, _EVE) in read_sudoers(context, _CHECK_ID)


def test_include_line_behind_a_nul_in_the_same_line_is_cut_away(
    tmp_path: Path,
) -> None:
    """The text behind a NUL is left out of the line, an include line among it."""
    context = linux_context(
        tmp_path,
        {"etc/sudoers": f"{_ROOT}\x00{_INCLUDE_LOCAL}\n", _LOCAL[1:]: f"{_EVE}\n"},
    )

    assert read_sudoers(context, _CHECK_ID) == [("/etc/sudoers", _ROOT)]


def test_quoted_include_path_cut_by_a_nul_names_no_file(tmp_path: Path) -> None:
    """The NUL ends the line inside the string, and a string left open names no file."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f'@include "{_LOCAL}\x00zz"\n{_ROOT}\n',
            _LOCAL[1:]: f"{_EVE}\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [("/etc/sudoers", _ROOT)]


@pytest.mark.parametrize("keyword", ["#include", "@include"])
def test_bare_include_path_ending_in_a_backslash_keeps_it(
    tmp_path: Path, keyword: str
) -> None:
    """sudo keeps a backslash ending a bare path, and the next line is a statement."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f"{keyword} {_LOCAL}\\\n{_ROOT}\n",
            f"{_LOCAL[1:]}{_STORED_BACKSLASH}": f"{_EVE}\n",
            _LOCAL[1:]: f"{_MALLORY}\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [
        (f"{_LOCAL}\\", _EVE),
        ("/etc/sudoers", _ROOT),
    ]


@pytest.mark.parametrize("keyword", ["#include", "@include"])
def test_quoted_include_path_runs_on_past_a_backslash_in_either_spelling(
    tmp_path: Path, keyword: str
) -> None:
    """The "#" of the older keyword opens no comment, nor does one inside the path."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f'{keyword} "/etc/policy/9#0-\\\neve"\n',
            "etc/policy/9#0-eve": f"{_EVE}\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [("/etc/policy/9#0-eve", _EVE)]


@pytest.mark.parametrize("keyword", ["#include", "@include"])
def test_open_quote_names_no_file_where_a_name_starts_with_a_quote(
    tmp_path: Path, keyword: str
) -> None:
    """An unclosed string names no file, whatever the tree holds beside the path."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f'{keyword} "{_LOCAL}\n{_ROOT}\n',
            _LOCAL[1:]: f"{_EVE}\n",
            f"etc/{_STORED_QUOTE}{_LOCAL}": f"{_MALLORY}\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [("/etc/sudoers", _ROOT)]


def test_include_path_in_another_letter_case_names_no_file(tmp_path: Path) -> None:
    """Linux tells names apart by case, so a file is read under its own spelling."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": (
                "@include /ETC/sudoers.d/eve\n"
                "@include /etc/SUDOERS.D/EVE\n"
                "@includedir /ETC/sudoers.d\n"
                "@include /etc/sudoers.d/eve\n"
            ),
            "etc/sudoers.d/eve": f"{_EVE}\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [("/etc/sudoers.d/eve", _EVE)]


def test_include_path_past_the_component_limit_is_recorded_unread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A path of 33 components is left out before any lookup, and one of 32 is read."""
    held = f"opt/{'a/' * 30}held"
    deep = f"opt/{'a/' * 31}deep"
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f"@include /{held}\n@include /{deep}\n",
            held: f"{_EVE}\n",
            deep: f"{_MALLORY}\n",
        },
    )
    resolved = _recorded(monkeypatch, context, "resolve")

    assert read_sudoers(context, _CHECK_ID) == [(f"/{held}", _EVE)]
    assert f"/{deep}" not in resolved
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (_CHECK_ID, "/etc/sudoers")
    assert "more than 32 components" in failure.error


def test_dot_and_empty_steps_of_an_include_path_resolve_no_folder_of_their_own(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A "." or empty step stays in the folder before it, so only the path resolves."""
    dotted = "/etc/" + "./" * 1000 + "/" * 1000 + "x"
    context = linux_context(tmp_path, {"etc/sudoers": f"@include {dotted}\n"})
    resolved = _recorded(monkeypatch, context, "resolve")

    read_sudoers(context, _CHECK_ID)

    assert [path for path in resolved if path.startswith("/etc/.")] == [dotted]


def test_link_that_leads_past_the_component_limit_is_recorded_unread(
    tmp_path: Path,
) -> None:
    """The bound holds for the path a link leads to as well as for the one written."""
    deep = "/opt/" + "/".join(["a"] * 40)
    context = linked_context(
        tmp_path,
        {
            "etc/sudoers": "@includedir /etc/sudoers.d\n@includedir /etc/site.d\n",
            f"{deep[1:]}/90-eve": f"{_EVE}\n",
            "opt/site/90-site": f"{_ROOT}\n",
        },
        {"/etc/sudoers.d": deep, "/etc/site.d": "/opt/site"},
    )

    assert read_sudoers(context, _CHECK_ID) == [("/etc/site.d/90-site", _ROOT)]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (_CHECK_ID, "/etc/sudoers")
    assert "the links of a path the policy names lead to more than" in failure.error


def test_include_line_repeated_in_a_file_is_looked_up_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A repeated include line uses no further lookup, so a later one stays in reach."""
    monkeypatch.setattr(sudoers, "_MAX_LOOKUPS_PER_POLICY", 3)
    main = f"{_INCLUDE_LOCAL}\n" * 3 + f"@include {_SITE}\n"
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": main,
            _LOCAL[1:]: f"{_EVE}\n",
            _SITE[1:]: f"{_ROOT}\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [(_LOCAL, _EVE), (_SITE, _ROOT)]
    assert ledger.failures() == ()


def test_include_line_that_names_no_file_spends_a_lookup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An empty include path costs a lookup too, so the cap bounds walking a file."""
    monkeypatch.setattr(sudoers, "_MAX_LOOKUPS_PER_POLICY", 3)
    main = f'@include ""\n@includedir ""\n{_INCLUDE_LOCAL}\n'
    context = linux_context(tmp_path, {"etc/sudoers": main, _LOCAL[1:]: f"{_EVE}\n"})

    assert read_sudoers(context, _CHECK_ID) == []
    (failure,) = ledger.failures()
    assert failure.artifact == "/etc/sudoers"


def test_policy_path_past_the_component_limit_is_recorded_unread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A sudoers_file too deep to look up is recorded against sudo.conf, unasked."""
    line = f"{_AUDIT_PLUGIN} sudoers_file=/{'a/' * 40}policy\n"
    context = linux_context(
        tmp_path, {"etc/sudo.conf": line, "etc/sudoers": f"{_ROOT}\n"}
    )
    resolved = _recorded(monkeypatch, context, "resolve")

    assert read_sudoers(context, _CHECK_ID) == [("/etc/sudoers", _ROOT)]
    assert not any(path.startswith("/a/") for path in resolved)
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (_CHECK_ID, "/etc/sudo.conf")


def test_record_of_the_cap_names_the_file_whose_lines_went_unread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The cut is recorded against the policy file that holds the unfollowed lines."""
    monkeypatch.setattr(sudoers, "_MAX_LOOKUPS_PER_POLICY", 3)
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers-rs": "".join(f"@include /etc/rs.{n}\n" for n in range(4)),
            **{f"etc/rs.{n}": f"user{n} ALL=(ALL) ALL\n" for n in range(4)},
        },
    )

    files = [file for file, _statement in read_sudoers(context, _CHECK_ID)]

    assert files == ["/etc/rs.0", "/etc/rs.1"]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (_CHECK_ID, "/etc/sudoers-rs")


def test_each_policy_file_has_a_cap_of_its_own(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Lookups the main file uses up leave the sudo-rs file its own to spend."""
    monkeypatch.setattr(sudoers, "_MAX_LOOKUPS_PER_POLICY", 3)
    main = "".join(f"@include /etc/{'/' * count}sudoers\n" for count in range(1, 5))
    context = linux_context(
        tmp_path, {"etc/sudoers": main, "etc/sudoers-rs": f"{_EVE}\n"}
    )

    assert read_sudoers(context, _CHECK_ID) == [("/etc/sudoers-rs", _EVE)]
    (failure,) = ledger.failures()
    assert failure.artifact == "/etc/sudoers"


def test_statement_stated_again_is_returned_once(tmp_path: Path) -> None:
    """A statement a file repeats, in other blanks too, adds no second entry."""
    text = f"{_ROOT}\n" * 3 + f"{_EVE}\nroot  ALL=(ALL:ALL)\tALL\n"
    context = linux_context(tmp_path, {"etc/sudoers": text})

    assert read_sudoers(context, _CHECK_ID) == [
        ("/etc/sudoers", _ROOT),
        ("/etc/sudoers", _EVE),
    ]


@pytest.mark.parametrize(
    ("lines", "file"),
    [
        (f"@include \\\n{_HIDDEN}", _HIDDEN),
        (f"@include\\\n{_HIDDEN}", _HIDDEN),
        (f'@include \\\n    "{_HIDDEN}"', _HIDDEN),
        (f"@include \\\n\\\n{_HIDDEN}", _HIDDEN),
        (f"@include \\ \t\n{_HIDDEN}", _HIDDEN),
        (f"@include\\\t \n{_HIDDEN}", _HIDDEN),
        (f"#include \\\n{_HIDDEN}", _HIDDEN),
        ("@includedir \\\n/etc/hidden.d", _HIDDEN_DROP_IN),
        ("#includedir \\\n/etc/hidden.d", _HIDDEN_DROP_IN),
    ],
)
def test_include_path_on_the_line_a_backslash_joins_is_read(
    tmp_path: Path, lines: str, file: str
) -> None:
    """A backslash right behind the keyword joins the line that holds the path."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f"{lines}\n{_ROOT}\n",
            _HIDDEN[1:]: f"{_EVE}\n",
            _HIDDEN_DROP_IN[1:]: f"{_EVE}\n",
        },
    )

    assert read_sudoers(context, _CHECK_ID) == [(file, _EVE), ("/etc/sudoers", _ROOT)]


@pytest.mark.parametrize(
    "lines",
    [
        f"@include\\ \n{_HIDDEN}",
        f"@include\\\r\n{_HIDDEN}",
        "@includedir\\ \n/etc/hidden.d",
    ],
)
def test_backslash_glued_to_the_keyword_before_a_blank_includes_nothing(
    tmp_path: Path, lines: str
) -> None:
    """sudo makes one word of the keyword, the backslash and a space or return."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f"{lines}\n",
            _HIDDEN[1:]: f"{_EVE}\n",
            _HIDDEN_DROP_IN[1:]: f"{_EVE}\n",
        },
    )

    assert all(file == "/etc/sudoers" for file, _ in read_sudoers(context, _CHECK_ID))


@pytest.mark.parametrize(
    "lines", [f"@include \\\n\n{_HIDDEN}", f"@include  \n{_HIDDEN}"]
)
def test_include_line_that_ends_before_its_path_names_no_file(
    tmp_path: Path, lines: str
) -> None:
    """A newline before any path ends the include line, and the next line counts."""
    context = linux_context(
        tmp_path, {"etc/sudoers": f"{lines}\n", _HIDDEN[1:]: f"{_EVE}\n"}
    )

    assert read_sudoers(context, _CHECK_ID) == [("/etc/sudoers", _HIDDEN)]
