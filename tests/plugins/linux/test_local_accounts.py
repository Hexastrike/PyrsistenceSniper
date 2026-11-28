"""Tests for the superuser account check (T1136.001)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.linux.context import build_context
from pyrsistencesniper.plugins.linux.T1136.local_accounts import AccountSuperuser

from ...posix.conftest import make_tree
from .conftest import ACCOUNTS, linux_context

_ACCOUNTS_TREE_PATH = "etc/passwd"
_ACCOUNTS_FILE = f"/{_ACCOUNTS_TREE_PATH}"
_RELEASE_ONLY = {"etc/os-release": "ID=debian\n"}
_TOOR = "toor:x:0:0::/root:/bin/sh"
_HASHED_TOOR = "toor:$6$salt$digest:0:0::/root:/bin/sh"
_PAST_INT_DIGIT_LIMIT = sys.int_info.default_max_str_digits + 1
_MAX_ACCOUNT_BYTES = 8 << 20
_REPEATS_OF_ONE_LINE = 200_000


def _reported_values(tmp_path: Path, lines: str, *, musl: bool = False) -> list[str]:
    """Return the values the check reports for root, alice and these passwd lines."""
    loader = {"lib/ld-musl-x86_64.so.1": "elf"} if musl else {}
    context = linux_context(tmp_path, {_ACCOUNTS_TREE_PATH: ACCOUNTS + lines, **loader})
    return [finding.value for finding in AccountSuperuser(context).run()]


def test_second_account_with_user_id_zero_is_a_row(tmp_path: Path) -> None:
    """An account other than root that holds user ID 0 is a row with its passwd line."""
    context = linux_context(tmp_path, {_ACCOUNTS_TREE_PATH: f"{ACCOUNTS}{_TOOR}\n"})

    (finding,) = AccountSuperuser(context).run()

    assert (finding.path, finding.value, finding.access_gained, finding.command) == (
        _ACCOUNTS_FILE,
        _TOOR,
        AccessLevel.ROOT,
        "",
    )
    assert finding.description == (
        "An account with user ID 0 is root under another name: whoever logs in to "
        "it, with its own password or key, holds every right root has."
    )


def test_root_and_accounts_with_other_ids_yield_no_finding(tmp_path: Path) -> None:
    """Root itself and accounts that hold another user ID yield no finding."""
    lines = (
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "sync:x:10:0:sync:/bin:/bin/sync\n"
    )

    assert _reported_values(tmp_path, lines) == []


def test_password_hash_in_the_passwd_line_is_reported_as_a_marker(
    tmp_path: Path,
) -> None:
    """A hash stored in the passwd line is replaced by <hash> in the value."""
    values = _reported_values(tmp_path, f"{_HASHED_TOOR}\n")

    assert values == ["toor:<hash>:0:0::/root:/bin/sh"]


def test_later_lines_of_a_name_add_no_row(tmp_path: Path) -> None:
    """A name resolves to its first entry, so repeats and later lines add no row."""
    later = f"{_HASHED_TOOR}\ntoor:x:0:0::/root:/bin/bash\n"

    values = _reported_values(tmp_path, f"{_TOOR}\n" * _REPEATS_OF_ONE_LINE + later)

    assert values == [_TOOR]


def test_name_keeps_the_user_id_of_its_first_entry(tmp_path: Path) -> None:
    """A later line that gives the name user ID 0 yields no row."""
    lines = f"toor:x:1001:1001::/home/toor:/bin/sh\n{_TOOR}\n"

    assert _reported_values(tmp_path, lines) == []


def test_line_glibc_refuses_leaves_its_name_to_the_next_entry(tmp_path: Path) -> None:
    """glibc skips a line whose user ID passes 32 bits, so the next entry counts."""
    lines = f"toor:x:{2**32}:0::/root:/bin/sh\n{_TOOR}\n"

    assert _reported_values(tmp_path, lines) == [_TOOR]


def test_raw_byte_name_is_apart_from_its_escape_spelling(tmp_path: Path) -> None:
    """A name holding byte 0xff and the name spelled \\xff in ASCII are two accounts."""
    root = make_tree(tmp_path / "image", _RELEASE_ONLY)
    passwd = (
        ACCOUNTS.encode()
        + b"\\xff:x:1001:1001::/:/bin/sh\n"
        + b"\xff:x:0:0::/root:/bin/sh\n"
    )
    (root / _ACCOUNTS_TREE_PATH).write_bytes(passwd)

    values = [finding.value for finding in AccountSuperuser(build_context(root)).run()]

    assert values == ["\\xff:x:0:0::/root:/bin/sh"]


@pytest.mark.parametrize(
    "line",
    [
        pytest.param("+toor:x:0:0::/root:/bin/sh", id="included_nis_user"),
        pytest.param("-toor:x:0:0::/root:/bin/sh", id="excluded_nis_user"),
        pytest.param("+::0:0:::", id="every_nis_user"),
    ],
)
def test_nss_compat_entry_yields_no_row(tmp_path: Path, line: str) -> None:
    """glibc's lookups skip the nss_compat names, which start with + or -."""
    assert _reported_values(tmp_path, f"{line}\n") == []


def test_malformed_lines_are_skipped(tmp_path: Path) -> None:
    """Short lines, comments and a non-numeric ID yield no finding."""
    lines = "toor:x:0\n#toor:x:0:0::/root:/bin/sh\ntoor:x:zero:0::/root:/bin/sh\n"

    assert _reported_values(tmp_path, lines) == []


def test_empty_name_with_user_id_zero_is_a_row(tmp_path: Path) -> None:
    """glibc returns an entry without a name, and sshd logs in to it as user ID 0."""
    line = ":x:0:0::/srv/x:/bin/sh"

    assert _reported_values(tmp_path, f"{line}\n") == [line]


def test_indented_comment_line_names_no_account(tmp_path: Path) -> None:
    """A line whose # follows leading blanks is a comment and yields no finding."""
    assert _reported_values(tmp_path, f"  #{_TOOR}\n") == []


@pytest.mark.parametrize(
    "line",
    [
        pytest.param("toor:x:0:0", id="four_fields"),
        pytest.param("toor:x:0:0:", id="five_fields"),
        pytest.param("toor:x:0:0::/root", id="six_fields"),
        pytest.param("toor:x:0:0::/root:/bin/sh:x", id="eight_fields"),
        pytest.param("toor:x:00:0::/root:/bin/sh", id="leading_zero"),
        pytest.param("toor:x:+0:0::/root:/bin/sh", id="plus_sign"),
        pytest.param("toor:x:-0:0::/root:/bin/sh", id="minus_sign"),
        pytest.param("toor:x: 0:0::/root:/bin/sh", id="leading_blank"),
        pytest.param("toor:x:\x0c0:0::/root:/bin/sh", id="leading_form_feed"),
        pytest.param(
            f"toor:x:{'0' * _PAST_INT_DIGIT_LIMIT}:0::/root:/bin/sh", id="many_zeros"
        ),
    ],
)
def test_line_glibc_accepts_with_user_id_zero_is_a_row(
    tmp_path: Path, line: str
) -> None:
    """Every spelling glibc accepts for user ID 0 is a row as the file writes it."""
    assert _reported_values(tmp_path, f"{line}\n") == [line]


def test_user_id_that_int_refuses_costs_its_own_line_alone(tmp_path: Path) -> None:
    """A line whose user ID int() refuses is skipped and the other accounts are read."""
    lines = (
        "filler:x:\u00b2:0::/:/bin/false\n"
        f"long:x:{'9' * _PAST_INT_DIGIT_LIMIT}:0::/:/bin/false\n"
        "hex:x:0x0:0::/:/bin/false\n"
        f"{_TOOR}\n"
    )

    assert _reported_values(tmp_path, lines) == [_TOOR]


def test_name_that_differs_from_root_by_a_leading_character_is_a_row(
    tmp_path: Path,
) -> None:
    """glibc keeps a no-break space in front of a name, so this is a second account."""
    line = "\xa0root:x:0:0::/root:/bin/bash"

    assert _reported_values(tmp_path, f"{line}\n") == [line]


def test_text_behind_a_form_feed_is_part_of_the_line_before_it(tmp_path: Path) -> None:
    """A form feed splits no line, so an entry written after one names no account."""
    line = f"sync:x:5:0::/:/bin/sync\x0c{_TOOR}"

    assert _reported_values(tmp_path, f"{line}\n") == []


@pytest.mark.parametrize(
    ("decoy", "superuser"),
    [
        pytest.param("f4:x:1001:1001", "f4:x:0:0::/root:/bin/sh", id="four_fields"),
        pytest.param("f6:x:1001:1001::", "f6:x:0:0::/root:/bin/sh", id="six_fields"),
        pytest.param(
            "plus:x:+1001:1001::/:/bin/sh", "plus:x:0:0::/root:/bin/sh", id="plus_sign"
        ),
        pytest.param(
            "blank:x: 1001:1001::/:/bin/sh",
            "blank:x:0:0::/root:/bin/sh",
            id="leading_blank_id",
        ),
        pytest.param(
            " lead:x:1001:1001::/:/bin/sh",
            "lead:x:0:0::/root:/bin/sh",
            id="leading_blank_name",
        ),
        pytest.param(
            "nul:x:1001:1001\0::/:/bin/sh", "nul:x:0:0::/root:/bin/sh", id="nul_in_id"
        ),
    ],
)
def test_line_musl_refuses_leaves_its_name_to_the_next_entry(
    tmp_path: Path, decoy: str, superuser: str
) -> None:
    """On a musl image a line musl refuses gives its name to the next entry."""
    lines = f"{decoy}\n{superuser}\n"

    assert _reported_values(tmp_path, lines, musl=True) == [superuser]


@pytest.mark.parametrize(
    "line",
    [
        pytest.param("+toor:x:0:0::/root:/bin/sh", id="plus_name"),
        pytest.param("-minus:x:0:0::/root:/bin/sh", id="minus_name"),
        pytest.param("+::0:0:::", id="plus_alone"),
        pytest.param("#hash:x:0:0::/root:/bin/sh", id="hash_name"),
        pytest.param(" lead:x:0:0::/root:/bin/sh", id="leading_blank_name"),
        pytest.param("::x:0:0::/root:/bin/sh", id="colon_name"),
        pytest.param("empty:x::0::/root:/bin/sh", id="empty_id"),
        pytest.param(f"wrap:x:{2**32}:0::/root:/bin/sh", id="wrapped_id"),
        pytest.param(
            f"long:x:{'1' + '0' * _PAST_INT_DIGIT_LIMIT}:0::/root:/bin/sh",
            id="long_id",
        ),
        pytest.param("toor:x:0:0::/root:/bin/sh:x", id="eight_fields"),
        pytest.param("toor:x:0:0::/root:/bin/sh\0x", id="nul_in_shell"),
    ],
)
def test_line_musl_accepts_with_user_id_zero_is_a_row(
    tmp_path: Path, line: str
) -> None:
    """On a musl image every name musl reads with user ID 0 is a row."""
    assert _reported_values(tmp_path, f"{line}\n", musl=True) == [line]


@pytest.mark.parametrize(
    "line",
    [
        pytest.param("toor", id="no_separator"),
        pytest.param("toor:x:0:0", id="four_fields"),
        pytest.param("toor:x:0:0::/root", id="six_fields"),
        pytest.param("toor:x:+0:0::/root:/bin/sh", id="plus_sign"),
        pytest.param("toor:x:0: 0::/root:/bin/sh", id="blank_group_id"),
        pytest.param("toor:x:\u00b2:0::/root:/bin/sh", id="superscript_id"),
        pytest.param("to\0or:x:0:0::/root:/bin/sh", id="nul_in_name"),
    ],
)
def test_line_musl_refuses_yields_no_row(tmp_path: Path, line: str) -> None:
    """On a musl image a line musl refuses yields no row."""
    assert _reported_values(tmp_path, f"{line}\n", musl=True) == []


def test_musl_name_keeps_the_user_id_of_its_first_entry(tmp_path: Path) -> None:
    """On a musl image a later line that gives a name user ID 0 yields no row."""
    lines = f"toor:x:1001:1001::/home/toor:/bin/sh\n{_TOOR}\n"

    assert _reported_values(tmp_path, lines, musl=True) == []


def test_musl_unterminated_line_of_six_fields_yields_no_row(tmp_path: Path) -> None:
    """On musl an unterminated last line loses its final colon and is skipped."""
    lines = "root:x:0:0::/root:/bin/sh\ntoor:x:0:0::/root:"

    assert _reported_values(tmp_path, lines, musl=True) == []


def test_musl_unterminated_line_with_a_shell_is_a_row(tmp_path: Path) -> None:
    """On musl an unterminated last line is a row without its last character."""
    lines = f"root:x:0:0::/root:/bin/sh\n{_TOOR}"

    assert _reported_values(tmp_path, lines, musl=True) == [_TOOR[:-1]]


def test_superuser_entry_leaves_the_file_columns_empty(tmp_path: Path) -> None:
    """The entry starts no program, so resolution fills no file column for it."""
    context = linux_context(
        tmp_path,
        {_ACCOUNTS_TREE_PATH: f"{ACCOUNTS}{_TOOR}\n", "bin/sh": "elf"},
    )

    (finding,) = AccountSuperuser(context).run()
    resolved = context.resolve(finding)

    assert (resolved.exists, resolved.is_in_os_directory) == (None, None)
    assert resolved.triage_notes == ""


def test_account_list_padded_past_the_size_limit_is_recorded_as_lost(
    tmp_path: Path,
) -> None:
    """An oversized /etc/passwd costs its accounts and is named in the ledger."""
    assert _reported_values(tmp_path, f"{_TOOR}\n" + "#" * _MAX_ACCOUNT_BYTES) == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == ("account_superuser", _ACCOUNTS_FILE)
    assert f"exceeds {_MAX_ACCOUNT_BYTES} bytes" in failure.error


def test_tree_without_an_account_list_yields_no_findings(tmp_path: Path) -> None:
    """A tree that holds no /etc/passwd yields no findings."""
    root = make_tree(tmp_path / "image", _RELEASE_ONLY)

    assert AccountSuperuser(build_context(root)).run() == []
