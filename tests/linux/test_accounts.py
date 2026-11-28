"""Tests for linux/accounts.py: passwd lines as the account checks read them."""

from __future__ import annotations

import pytest
from pyrsistencesniper.linux.accounts import (
    account_line,
    account_number,
    database_lines,
    first_entries,
    is_compat_name,
    passwd_accounts,
)


def _entry_fields(text: str) -> list[list[str]]:
    """Return the fields of every passwd entry glibc's lookups can return."""
    return [fields for fields, _uid in passwd_accounts(text)]


def test_well_formed_lines_are_entries_of_seven_fields() -> None:
    """Each seven-field line is returned as its fields, in file order."""
    lines = (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:*:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    )

    assert _entry_fields(lines) == [
        ["root", "x", "0", "0", "root", "/root", "/bin/bash"],
        ["daemon", "*", "1", "1", "daemon", "/usr/sbin", "/usr/sbin/nologin"],
    ]


def test_short_lines_and_comments_are_dropped() -> None:
    """Lines without a group ID and comments are dropped."""
    lines = (
        "# local accounts\n"
        "#alice:x:1000:1000:Alice:/home/alice:/bin/bash\n"
        "alice:x:1000\n"
        ":x:1001:1001::/home/ghost:/bin/bash\n"
        "bob:x:1002::Bob:/home/bob:/bin/bash\n"
        "\n"
        "carol:x:1003:1003:Carol:/home/carol:/bin/bash\n"
    )

    names = [fields[0] for fields in _entry_fields(lines)]

    assert names == ["", "carol"]


def test_line_without_a_name_is_an_entry() -> None:
    """glibc returns a line with an empty name, so it is yielded with its user ID."""
    assert list(passwd_accounts(":x:0:0::/srv/x:/bin/sh\n")) == [
        (["", "x", "0", "0", "", "/srv/x", "/bin/sh"], 0)
    ]


def test_blanks_before_the_name_go_and_blanks_after_the_shell_stay() -> None:
    """Blanks before the name are skipped, and the shell keeps the blanks behind it."""
    (fields,) = _entry_fields("\talice:x:1000:1000:Alice:/home/alice:/bin/bash  \n")

    assert (fields[0], fields[6]) == ("alice", "/bin/bash  ")


def test_line_that_ends_after_the_home_folder_keeps_its_blanks() -> None:
    """The home folder of a line without a shell keeps the blanks behind it."""
    assert _entry_fields("toor:x:0:0::/root  \n") == [
        ["toor", "x", "0", "0", "", "/root  "]
    ]


@pytest.mark.parametrize("field", ["x", "*", "!", "!!", ""])
def test_password_field_without_a_hash_is_kept(field: str) -> None:
    """A placeholder, a lock mark and an empty field are reported as written."""
    fields = ["daemon", field, "1", "1", "daemon", "/usr/sbin", "/usr/sbin/nologin"]

    line = account_line(fields)

    assert line == f"daemon:{field}:1:1:daemon:/usr/sbin:/usr/sbin/nologin"


@pytest.mark.parametrize("field", ["$6$salt$digest", "!$6$salt$digest"])
def test_password_hash_is_replaced_by_a_marker(field: str) -> None:
    """A hash in the password field, locked or usable, is reported as <hash>."""
    fields = ["toor", field, "0", "0", "", "/root", "/bin/sh"]

    assert account_line(fields) == "toor:<hash>:0:0::/root:/bin/sh"


def test_indented_comment_line_is_dropped() -> None:
    """A comment mark after leading blanks still makes the line a comment."""
    assert _entry_fields("  #toor:x:0:0::/root:/bin/sh\n") == []


@pytest.mark.parametrize(
    "line",
    ["toor:x:0:0", "toor:x:0:0:", "toor:x:0:0::/root", "toor:x:0:0::/root:/bin/sh"],
)
def test_line_that_holds_a_group_id_is_an_entry_as_written(line: str) -> None:
    """glibc needs four fields, so a line that ends after the group ID is an entry."""
    (fields,) = _entry_fields(line + "\n")

    assert fields == line.split(":")
    assert account_line(fields) == line


def test_shell_keeps_every_colon_past_the_sixth() -> None:
    """glibc takes the rest of the line for the shell, further colons included."""
    (fields,) = _entry_fields("toor:x:0:0::/root:/bin/sh:x:y\n")

    assert fields == ["toor", "x", "0", "0", "", "/root", "/bin/sh:x:y"]


@pytest.mark.parametrize(
    "line",
    [
        pytest.param("toor:x:\u00b2:0::/root:/bin/sh", id="superscript_user_id"),
        pytest.param("toor:x:zero:0::/root:/bin/sh", id="word_for_a_user_id"),
        pytest.param("toor:x::0::/root:/bin/sh", id="empty_user_id"),
        pytest.param("toor:x:0 :0::/root:/bin/sh", id="blank_after_the_user_id"),
        pytest.param("toor:x:0:0x0::/root:/bin/sh", id="hexadecimal_group_id"),
        pytest.param("toor:x:0:", id="empty_group_id_at_the_line_end"),
        pytest.param("toor:x:0:0 ", id="blank_after_the_group_id_at_the_line_end"),
        pytest.param("toor:x:0:0\r", id="carriage_return_after_the_group_id"),
    ],
)
def test_line_whose_ids_glibc_refuses_is_dropped(line: str) -> None:
    """A line whose user ID or group ID glibc refuses yields no entry."""
    assert _entry_fields(line + "\n") == []


@pytest.mark.parametrize(
    ("field", "number"),
    [
        ("0", 0),
        ("00", 0),
        ("+0", 0),
        ("-0", 0),
        (" 0", 0),
        ("\t\n\v\f\r +7", 7),
        ("0" * 5000, 0),
        ("0" * 5000 + "12", 12),
        ("4294967295", 4294967295),
        ("-18446744073709551615", 1),
        ("-18446744069414584321", 4294967295),
    ],
)
def test_number_is_read_with_blanks_a_sign_and_leading_zeros(
    field: str, number: int
) -> None:
    """glibc skips blanks, takes one sign and wraps a negative number in 64 bits."""
    assert account_number(field) == number


@pytest.mark.parametrize(
    "field",
    [
        "",
        " ",
        "zero",
        "0x0",
        "0 ",
        "+ 0",
        "--0",
        "1e0",
        "\u00b2",
        "\u0660",
        "\uff10",
        "\xa00",
        "-1",
        "4294967296",
        "-18446744069414584320",
        "18446744073709551616",
        "-18446744073709551616",
        "1" * 21,
        "9" * 5000,
    ],
)
def test_text_glibc_refuses_for_a_number_gives_none(field: str) -> None:
    """Other characters, a number past 32 bits and one past 64 bits give None."""
    assert account_number(field) is None


def test_database_line_ends_at_the_newline_or_at_a_nul_byte() -> None:
    """Only a newline separates lines, a NUL byte ends one, leading blanks go."""
    text = (
        "# comment\n"
        "\n"
        " \t\v\f\r\n"
        "  #indented comment\n"
        "\t\x0c first:1\x0cstill first\rand on\n"
        "second:2\x00dropped:3\n"
        "\x00third:4\n"
        "fourth:5"
    )

    assert list(database_lines(text)) == [
        "first:1\x0cstill first\rand on",
        "second:2",
        "fourth:5",
    ]


def test_only_the_blanks_glibc_skips_are_taken_off_a_name() -> None:
    """A no-break space before the name stays, so the name differs from root."""
    (fields,) = _entry_fields("\xa0root:x:0:0::/root:/bin/sh\n")

    assert fields[0] == "\xa0root"


@pytest.mark.parametrize(
    "character",
    [
        pytest.param("\xa0", id="no_break_space"),
        pytest.param("\x1f", id="unit_separator"),
        pytest.param("\x85", id="next_line"),
    ],
)
def test_shell_keeps_every_character_before_the_newline(character: str) -> None:
    """The shell keeps a no-break space or control character and the blanks after it."""
    (fields,) = _entry_fields(f"toor:x:0:0::/root:/bin/sh{character} \r\n")

    assert fields[6] == f"/bin/sh{character} \r"


def test_form_feed_inside_a_line_starts_no_second_entry() -> None:
    """A form feed or carriage return is part of its field and splits no line."""
    lines = "first:x:7:7::/:/bin/sh\x0ctoor:x:0:0::/root:/bin/sh\ntoor:x:\x0c0:\r0\n"

    names = [fields[0] for fields in _entry_fields(lines)]

    assert names == ["first", "toor"]


def test_line_cut_at_a_nul_byte_is_read_up_to_it() -> None:
    """glibc reads a line up to its first NUL byte and drops what follows it."""
    assert _entry_fields("toor:x:0:0\x00:junk\n") == [["toor", "x", "0", "0"]]


def test_accounts_come_with_the_user_id_glibc_reads() -> None:
    """Each account is given with its user ID as a number, in file order."""
    text = "toor:x: +00:0::/root:/bin/sh\nbad:x:zero:0\ndaemon:*:1:1\n"

    accounts = list(passwd_accounts(text))

    assert accounts == [
        (["toor", "x", " +00", "0", "", "/root", "/bin/sh"], 0),
        (["daemon", "*", "1", "1"], 1),
    ]


def test_repeated_line_is_an_entry_each_time() -> None:
    """Every line of a repeated name is an entry, in file order."""
    text = "toor:x:0:0\n" * 3 + "  toor:x:0:0\n" + "toor:y:0:0\n"

    assert len(_entry_fields(text)) == 5


def test_first_entry_of_each_name_is_kept() -> None:
    """Each name yields the entry getpwnam returns, the first in file order."""
    text = "toor:x:0:0\ndaemon:*:1:1\ntoor:y:7:7\ntoor:x:0:0\n"

    assert list(first_entries(passwd_accounts(text))) == [
        (["toor", "x", "0", "0"], 0),
        (["daemon", "*", "1", "1"], 1),
    ]


@pytest.mark.parametrize("name", ["+", "+svc", "-svc", "+@admins"])
def test_compat_name_is_left_out_of_the_accounts(name: str) -> None:
    """glibc's getpwnam and getpwuid pass over a name that starts with + or -."""
    text = f"{name}:x:0:0::/root:/bin/sh\ndaemon:*:1:1\n"

    assert is_compat_name(name)
    assert [fields[0] for fields in _entry_fields(text)] == ["daemon"]


@pytest.mark.parametrize("name", ["svc", "s+vc", "svc-", "", "\xa0+svc"])
def test_name_without_a_leading_mark_is_no_compat_name(name: str) -> None:
    """Only a + or - at the start of a name makes it an nss_compat name."""
    assert not is_compat_name(name)
