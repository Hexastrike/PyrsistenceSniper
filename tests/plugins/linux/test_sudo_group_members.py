"""Tests for the sudo group member check (T1098.007)."""

from __future__ import annotations

import time
import tracemalloc
from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel, FileWriteTime
from pyrsistencesniper.plugins.linux.T1098 import sudo_group_members
from pyrsistencesniper.plugins.linux.T1098.sudo_group_members import SudoGroupMember

from .conftest import ACCOUNTS, linux_context

_SUDO_RULE = "%sudo ALL=(ALL:ALL) ALL\n"
_ID_RULE = "%#27 ALL=(ALL) ALL\n"
_CAROL = "carol:x:1001:27:Carol:/home/carol:/bin/bash\n"
_SUDO_GROUP = "sudo:x:27:alice\n"
_EMPTY_SUDO_GROUP = "sudo:x:27:\n"
_WHEEL = "wheel:x:10:dave\n"
_GUESTS = "guests:x:50:eve\n"
_CAFE = "caf\N{LATIN SMALL LETTER E WITH ACUTE}"
_PRINTERS_BEFORE_SUDO = "printers:x:27:eve\nsudo:x:27:alice\n"
_PRIMARY_77_ACCOUNTS = (
    "u1:x:5001:77::/home/u1:/bin/sh\nu2:x:5002:77::/home/u2:/bin/sh\n"
)
_GW_GROUP = "gw:x:96:u1,u2\n"
_GW_DENYING_U2 = "%gw, !u2 ALL=ALL\n"
_GW_ROWS = [("/etc/group [gw]", "u1"), ("/etc/group [gw]", "u2")]
_TIME_LIMIT_SECONDS = 30.0
_LONG_NAME_CHARACTERS = 2_000_000
_MANY_MEMBERS = 400_000
_LABEL_NAME_CHARACTERS = 255
_LONG_LABEL_NAME = 100_000
_DISTINCT_MEMBERS = 1_000
_ONE_ACCOUNT_OF_READS = 5
_REPEATED_GROUP_ITEMS = 32_000
_CASE_VARIANTS = 4_000
_MEMORY_LIMIT_BYTES = 64 << 20
_VARIED_NAME = "abcdefghijklmnop"
_FIRST_SPREAD_ID = 1_000
_ALIASES_IN_ONE_LOOP = 10
_UNREACHED_ALIASES = 4_000
_ALIASES_BEHIND_A_DENIAL = 4_000


def test_listed_members_of_a_named_group_are_rows(tmp_path: Path) -> None:
    """Each member /etc/group lists for a group a rule names is a row as root."""
    sudoers = """\
root ALL=(ALL:ALL) ALL
%sudo ALL=(ALL:ALL) ALL
%ops-team ALL=(ALL) NOPASSWD: /usr/bin/systemctl
"""
    group = "root:x:0:\nsudo:x:27:alice,bob\nops-team:x:1200:carol\n"
    context = linux_context(tmp_path, {"etc/sudoers": sudoers, "etc/group": group})

    findings = SudoGroupMember(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        ("/etc/group [sudo]", "alice", AccessLevel.ROOT),
        ("/etc/group [sudo]", "bob", AccessLevel.ROOT),
        ("/etc/group [ops-team]", "carol", AccessLevel.ROOT),
    ]
    assert all(f.command == "" for f in findings)


def test_account_with_the_group_as_primary_group_is_a_member(tmp_path: Path) -> None:
    """An account whose own passwd entry names the group belongs to it."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + _CAROL,
            "etc/sudoers": _SUDO_RULE,
            "etc/group": _EMPTY_SUDO_GROUP,
        },
    )

    (finding,) = SudoGroupMember(context).run()

    assert (finding.path, finding.value) == ("/etc/group [sudo]", "carol")


def test_member_named_both_ways_is_one_row(tmp_path: Path) -> None:
    """An account that /etc/group lists and /etc/passwd assigns counts once."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + _CAROL,
            "etc/sudoers": _SUDO_RULE,
            "etc/group": "sudo:x:27:alice,carol\n",
        },
    )

    values = [finding.value for finding in SudoGroupMember(context).run()]

    assert values == ["alice", "carol"]


def test_group_named_by_number_is_matched_on_its_id(tmp_path: Path) -> None:
    """A rule for %#27 names the group that holds group ID 27."""
    context = linux_context(
        tmp_path, {"etc/sudoers": _ID_RULE, "etc/group": _SUDO_GROUP}
    )

    (finding,) = SudoGroupMember(context).run()

    assert (finding.path, finding.value) == ("/etc/group [sudo]", "alice")


@pytest.mark.parametrize(
    ("rule", "group_id"),
    [
        ("%#027", "27"),
        ("%#27", "027"),
        ("%\\#27", "27"),
        ('"%# +27"', "27"),
        ("%#-2", "4294967294"),
        ("%#-2147483648", "2147483648"),
    ],
)
def test_group_id_of_a_rule_matches_the_id_field_as_a_number(
    tmp_path: Path, rule: str, group_id: str
) -> None:
    """sudo and glibc read both IDs as numbers, and sudo wraps a negative one."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f"{rule} ALL=(ALL) ALL\n",
            "etc/group": f"sudo:x:{group_id}:alice\n",
        },
    )

    (finding,) = SudoGroupMember(context).run()

    assert (finding.path, finding.value) == ("/etc/group [sudo]", "alice")


def test_rule_for_id_zero_names_the_primary_group_of_root(tmp_path: Path) -> None:
    """A rule for %#00 names group ID 0, which root holds as its primary group."""
    context = linux_context(
        tmp_path, {"etc/sudoers": "%#00 ALL=(ALL) ALL\n", "etc/group": "root:x:0:\n"}
    )

    (finding,) = SudoGroupMember(context).run()

    assert (finding.path, finding.value) == ("/etc/group [root]", "root")


@pytest.mark.parametrize(
    "rule",
    [
        pytest.param("%#-1", id="minus_one"),
        pytest.param("%#4294967295", id="highest_id"),
        pytest.param("%#4294967296", id="above_32_bits"),
        pytest.param("%#-2147483649", id="below_int_min"),
        pytest.param('"%#27x"', id="text_behind_the_digits"),
        pytest.param("%#" + "9" * 5000, id="five_thousand_digits"),
    ],
)
def test_id_that_sudo_refuses_names_no_group(tmp_path: Path, rule: str) -> None:
    """sudo refuses an ID that means no change, lies out of range or runs on."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f"{rule} ALL=(ALL) ALL\n",
            "etc/group": (
                "nochange:x:4294967295:alice\nroot:x:0:alice\n"
                "high:x:2147483647:alice\nsudo:x:27:alice\n"
            ),
        },
    )

    assert SudoGroupMember(context).run() == []


def test_lines_whose_id_fields_spell_one_number_share_the_group(tmp_path: Path) -> None:
    """glibc reads 027 and 27 as one group ID, so both lines hold the named group."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": _SUDO_RULE,
            "etc/group": "sudo:x:027:alice\nprinters:x:27:eve\n",
        },
    )

    findings = SudoGroupMember(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/group [sudo]", "alice"),
        ("/etc/group [printers]", "eve"),
    ]


def test_primary_group_id_with_leading_zeros_is_the_group(tmp_path: Path) -> None:
    """A primary group ID counts as the number glibc reads from the passwd field."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + "carol:x:1001:027:Carol:/home/carol:/bin/bash\n",
            "etc/sudoers": _SUDO_RULE,
            "etc/group": _EMPTY_SUDO_GROUP,
        },
    )

    (finding,) = SudoGroupMember(context).run()

    assert (finding.path, finding.value) == ("/etc/group [sudo]", "carol")


def test_user_alias_names_the_groups_it_lists(tmp_path: Path) -> None:
    """A group listed in a User_Alias is named, and its members are rows."""
    sudoers = "User_Alias ADMINS = %wheel, bob\nADMINS ALL=(ALL) ALL\n"
    context = linux_context(tmp_path, {"etc/sudoers": sudoers, "etc/group": _WHEEL})

    (finding,) = SudoGroupMember(context).run()

    assert (finding.path, finding.value) == ("/etc/group [wheel]", "dave")


def test_group_outside_a_user_list_is_left_out(tmp_path: Path) -> None:
    """A group bound to a Defaults line or named in a run-as list is left out."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": "Defaults:%sudo env_keep\nalice ALL=(%wheel) ALL\n",
            "etc/group": _SUDO_GROUP + _WHEEL,
        },
    )

    assert SudoGroupMember(context).run() == []


@pytest.mark.parametrize("mark", [":", ">", "@", "!"])
def test_defaults_line_names_no_group_whatever_binds_it(
    tmp_path: Path, mark: str
) -> None:
    """A Defaults line names no group, whatever users, hosts or commands bind it."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f"Defaults{mark}db01,%sudo !lecture\n",
            "etc/group": _SUDO_GROUP,
        },
    )

    assert SudoGroupMember(context).run() == []


def test_rule_for_a_user_whose_name_starts_with_defaults_names_its_groups(
    tmp_path: Path,
) -> None:
    """A word that runs on past "Defaults" is a user, so its line is a rule."""
    context = linux_context(
        tmp_path,
        {"etc/sudoers": "Defaultsx, %wheel ALL=(ALL) ALL\n", "etc/group": _WHEEL},
    )

    (finding,) = SudoGroupMember(context).run()

    assert (finding.path, finding.value) == ("/etc/group [wheel]", "dave")


def test_run_as_group_of_a_user_named_like_a_user_alias_is_left_out(
    tmp_path: Path,
) -> None:
    """A word that runs on past "User_Alias" is a user, so its run-as list stays out."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": "User_Aliasx ALL = (root, %staff) ALL\n",
            "etc/group": "staff:x:50:eve\n",
        },
    )

    assert SudoGroupMember(context).run() == []


def test_group_no_rule_names_yields_no_finding(tmp_path: Path) -> None:
    """Members of a group the policy leaves unnamed are left out."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": _SUDO_RULE,
            "etc/group": "docker:x:999:alice\n" + _EMPTY_SUDO_GROUP,
        },
    )

    assert SudoGroupMember(context).run() == []


def test_line_without_an_id_that_glibc_reads_is_skipped(tmp_path: Path) -> None:
    """A line whose ID field is missing, empty, out of range or no number is skipped."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": _SUDO_RULE,
            "etc/group": (
                "sudo:x\nsudo:x:2x7:bob\nsudo:x::carl\nsudo:x:-5:dave\n" + _SUDO_GROUP
            ),
        },
    )

    values = [finding.value for finding in SudoGroupMember(context).run()]

    assert values == ["alice"]


def test_line_without_a_member_list_is_a_group(tmp_path: Path) -> None:
    """glibc reads a name, a password and an ID alone as a group without members."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + _CAROL,
            "etc/sudoers": _SUDO_RULE,
            "etc/group": "sudo:x:27\n",
        },
    )

    (finding,) = SudoGroupMember(context).run()

    assert (finding.path, finding.value) == ("/etc/group [sudo]", "carol")


def test_colon_in_the_member_list_belongs_to_a_member(tmp_path: Path) -> None:
    """glibc takes everything behind the third colon for the list of members."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + _CAROL,
            "etc/sudoers": _SUDO_RULE,
            "etc/group": "sudo:x:27:alice:x\n",
        },
    )

    findings = SudoGroupMember(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/group [sudo]", "alice:x"),
        ("/etc/group [sudo]", "carol"),
    ]


@pytest.mark.parametrize("blank", [" ", "\t", "\v", "\f", "\r"])
def test_blank_in_front_of_a_member_is_left_out_of_its_name(
    tmp_path: Path, blank: str
) -> None:
    """glibc skips the blanks before each member, a vertical tab and form feed too."""
    context = linux_context(
        tmp_path,
        {"etc/sudoers": _SUDO_RULE, "etc/group": f"sudo:x:27:alice,{blank}bob\n"},
    )

    values = [finding.value for finding in SudoGroupMember(context).run()]

    assert values == ["alice", "bob"]


def test_blank_behind_a_member_stays_in_its_name(tmp_path: Path) -> None:
    """glibc keeps what follows a member up to the next comma or the line end."""
    context = linux_context(
        tmp_path,
        {"etc/sudoers": _SUDO_RULE, "etc/group": "sudo:x:27:alice ,bob\r\n"},
    )

    values = [finding.value for finding in SudoGroupMember(context).run()]

    assert values == ["alice ", "bob\r"]


@pytest.mark.parametrize(
    "separator",
    [
        "\r",
        "\v",
        "\f",
        "\x1c",
        "\x1d",
        "\x1e",
        "\x85",
        "\N{LINE SEPARATOR}",
        "\N{PARAGRAPH SEPARATOR}",
    ],
    ids=["cr", "vt", "ff", "fs", "gs", "rs", "nel", "ls", "ps"],
)
def test_line_separator_other_than_a_newline_continues_the_line(
    tmp_path: Path, separator: str
) -> None:
    """glibc ends a line of /etc/group at a newline alone."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": _SUDO_RULE,
            "etc/group": f"ops:x:50:eve{separator}sudo:x:27:alice\n",
        },
    )

    assert SudoGroupMember(context).run() == []


def test_text_behind_a_nul_is_left_out_of_the_line(tmp_path: Path) -> None:
    """glibc ends a line at a NUL byte, so the members behind one are left out."""
    context = linux_context(
        tmp_path,
        {"etc/sudoers": _SUDO_RULE, "etc/group": "sudo:x:27:alice\0,bob\n"},
    )

    values = [finding.value for finding in SudoGroupMember(context).run()]

    assert values == ["alice"]


def test_member_of_a_commented_out_line_holds_its_id(tmp_path: Path) -> None:
    """initgroups reads a commented-out line too, so its members hold the line's ID."""
    context = linux_context(
        tmp_path,
        {"etc/sudoers": _SUDO_RULE, "etc/group": "sudo:x:27:alice\n#sudo:x:27:bob\n"},
    )

    findings = SudoGroupMember(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/group [sudo]", "alice"),
        ("/etc/group [#sudo]", "bob"),
    ]


def test_name_on_a_commented_out_line_names_no_group(tmp_path: Path) -> None:
    """getgrnam and getgrgid pass over comment lines, so their names match no rule."""
    context = linux_context(
        tmp_path,
        {"etc/sudoers": _ID_RULE, "etc/group": "#27:x:500:eve\nsudo:x:27:alice\n"},
    )

    findings = SudoGroupMember(context).run()

    assert [(f.path, f.value) for f in findings] == [("/etc/group [sudo]", "alice")]


def test_member_of_a_nis_line_holds_its_id(tmp_path: Path) -> None:
    """initgroups reads a line whose name starts with + or - like any other."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": _SUDO_RULE,
            "etc/group": "-early:x:27:\nsudo:x:27:alice\n-sudo:x:27:mallory\n",
        },
    )

    findings = SudoGroupMember(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/group [sudo]", "alice"),
        ("/etc/group [-sudo]", "mallory"),
    ]


def test_group_name_with_a_nis_prefix_matches_no_line(tmp_path: Path) -> None:
    """getgrnam and getgrgid pass over a name that starts with + or -."""
    context = linux_context(
        tmp_path,
        {"etc/sudoers": "%+admins ALL=(ALL) ALL\n", "etc/group": "+admins:x:40:eve\n"},
    )

    assert SudoGroupMember(context).run() == []


def test_id_whose_first_line_bears_another_name_is_left_out(tmp_path: Path) -> None:
    """getgrgid and getgrnam return the first line that holds an ID or a name."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": _SUDO_RULE,
            "etc/group": "staff:x:50:bob\nsudo:x:27:alice\nsudo:x:50:carl\n",
        },
    )

    findings = SudoGroupMember(context).run()

    assert [(f.path, f.value) for f in findings] == [("/etc/group [sudo]", "alice")]


def test_primary_group_comes_from_the_first_entry_of_an_account(
    tmp_path: Path,
) -> None:
    """getpwnam returns a name's first entry, so a later entry's group is unused."""
    first_carol = "carol:x:1001:1001::/home/carol:/bin/sh\n"
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + first_carol + _CAROL,
            "etc/sudoers": _SUDO_RULE,
            "etc/group": _EMPTY_SUDO_GROUP,
        },
    )

    assert SudoGroupMember(context).run() == []


def test_passwd_entry_with_a_nis_prefix_gives_no_primary_group(tmp_path: Path) -> None:
    """getpwnam passes over a + or - entry, so its group ID makes no member."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + "+carol:x:1001:27::/home/carol:/bin/sh\n",
            "etc/sudoers": _SUDO_RULE,
            "etc/group": _EMPTY_SUDO_GROUP,
        },
    )

    assert SudoGroupMember(context).run() == []


def test_membership_leaves_the_file_columns_empty(tmp_path: Path) -> None:
    """Membership starts no program, so resolution fills no file column for it."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": _SUDO_RULE,
            "etc/group": _SUDO_GROUP,
            "usr/bin/alice": "elf",
        },
    )

    (finding,) = SudoGroupMember(context).run()
    resolved = context.resolve(finding)

    assert (resolved.exists, resolved.is_in_os_directory) == (None, None)
    assert resolved.triage_notes == ""


def test_sudoers_padded_past_the_size_limit_is_recorded_as_lost(tmp_path: Path) -> None:
    """An oversized sudoers file names no group and is recorded under this check."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": _SUDO_RULE + "#" * (1 << 20),
            "etc/group": _SUDO_GROUP,
        },
    )

    assert SudoGroupMember(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "sudo_group_member",
        "/etc/sudoers",
    )


def test_host_without_sudoers_files_yields_no_findings(tmp_path: Path) -> None:
    """Without a sudoers policy no group is named, so there are no findings."""
    context = linux_context(tmp_path, {"etc/group": _SUDO_GROUP})

    assert SudoGroupMember(context).run() == []


def test_group_taken_out_of_a_user_list_names_no_members(tmp_path: Path) -> None:
    """A group written after "!" is excluded from the rule, so it is left out."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": "ALL,!%guests ALL=(ALL) ALL\n",
            "etc/group": _GUESTS,
        },
    )

    assert SudoGroupMember(context).run() == []


def test_group_inside_a_trailing_comment_names_no_members(tmp_path: Path) -> None:
    """A user alias ends at a comment mark."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": (
                "User_Alias ADMINS = bob # was %wheel\nADMINS ALL = (ALL) ALL\n"
            ),
            "etc/group": "wheel:x:10:eve\n",
        },
    )

    assert SudoGroupMember(context).run() == []


def test_account_listed_on_a_later_line_with_the_same_group_id_is_a_member(
    tmp_path: Path,
) -> None:
    """A line of another name that shares the ID of a named group adds its members."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + _CAROL,
            "etc/sudoers": _SUDO_RULE,
            "etc/group": "sudo:x:27:alice\nprinters:x:27:eve\n",
        },
    )

    findings = SudoGroupMember(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/group [sudo]", "alice"),
        ("/etc/group [sudo]", "carol"),
        ("/etc/group [printers]", "eve"),
    ]


def test_group_whose_id_getgrgid_names_otherwise_matches_nobody(
    tmp_path: Path,
) -> None:
    """By default sudo names each held ID by getgrgid, which returns its first line."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + _CAROL,
            "etc/sudoers": _SUDO_RULE,
            "etc/group": _PRINTERS_BEFORE_SUDO,
        },
    )

    assert SudoGroupMember(context).run() == []


@pytest.mark.parametrize(
    ("defaults", "rows"),
    [
        pytest.param("", [], id="unset"),
        pytest.param(
            "Defaults match_group_by_gid\n",
            [
                ("/etc/group [printers]", "eve"),
                ("/etc/group [printers]", "carol"),
                ("/etc/group [sudo]", "alice"),
            ],
            id="set",
        ),
        pytest.param(
            "Defaults match_group_by_gid\nDefaults !match_group_by_gid\n",
            [],
            id="set_then_cleared",
        ),
        pytest.param(
            "Defaults:alice match_group_by_gid\n",
            [
                ("/etc/group [printers]", "eve"),
                ("/etc/group [printers]", "carol"),
                ("/etc/group [sudo]", "alice"),
            ],
            id="bound_to_a_user",
        ),
    ],
)
def test_match_group_by_gid_matches_the_id_getgrnam_gives_the_name(
    tmp_path: Path, defaults: str, rows: list[tuple[str, str]]
) -> None:
    """match_group_by_gid has sudo look the name up, so every line of its ID counts."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + _CAROL,
            "etc/sudoers": defaults + _SUDO_RULE,
            "etc/group": _PRINTERS_BEFORE_SUDO,
        },
    )

    findings = SudoGroupMember(context).run()

    assert [(f.path, f.value) for f in findings] == rows


def test_match_group_by_gid_compares_the_name_in_its_exact_case(
    tmp_path: Path,
) -> None:
    """getgrnam is exact, so %SUDO names no group under match_group_by_gid."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + _CAROL,
            "etc/sudoers": "Defaults match_group_by_gid\n%SUDO ALL=(ALL) ALL\n",
            "etc/group": _SUDO_GROUP,
        },
    )

    assert SudoGroupMember(context).run() == []


@pytest.mark.parametrize(
    ("defaults", "values"),
    [
        pytest.param("Defaults !case_insensitive_group\n", ["dave"], id="cleared"),
        pytest.param(
            "Defaults !case_insensitive_group, ENV\n", ["dave"], id="before_a_bad_name"
        ),
        pytest.param(
            "Defaults !case_insensitive_group, case_insensitive_group\n",
            ["alice", "dave"],
            id="cleared_then_set",
        ),
        pytest.param(
            "Defaults>root !case_insensitive_group\n",
            ["alice", "dave"],
            id="bound_to_a_run_as_user",
        ),
        pytest.param(
            'Defaults env_keep += "A, B", !case_insensitive_group # exact\n',
            ["dave"],
            id="behind_a_setting_with_a_value",
        ),
    ],
)
def test_case_insensitive_group_cleared_matches_names_in_their_case(
    tmp_path: Path, defaults: str, values: list[str]
) -> None:
    """An unbound !case_insensitive_group makes sudo compare group names exactly."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": defaults + "%SUDO ALL=(ALL) ALL\n%wheel ALL=(ALL) ALL\n",
            "etc/group": _SUDO_GROUP + _WHEEL,
        },
    )

    assert [finding.value for finding in SudoGroupMember(context).run()] == values


def test_group_name_is_matched_in_any_ascii_case(tmp_path: Path) -> None:
    """sudo matches a group name in any case of its ASCII letters, rule or file."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": "%SUDO ALL=(ALL:ALL) ALL\n%wheel ALL=(ALL) ALL\n",
            "etc/group": "sudo:x:27:alice\nWheel:x:10:dave\n",
        },
    )

    findings = SudoGroupMember(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/group [sudo]", "alice"),
        ("/etc/group [Wheel]", "dave"),
    ]


@pytest.mark.parametrize(
    ("rule", "rows"),
    [
        pytest.param(
            "%CAF\N{LATIN SMALL LETTER E WITH ACUTE}",
            [(f"/etc/group [{_CAFE}]", "eve")],
            id="ascii_capitals",
        ),
        pytest.param("%CAF\N{LATIN CAPITAL LETTER E WITH ACUTE}", [], id="accented"),
        pytest.param("%\N{KELVIN SIGN}", [], id="kelvin_sign"),
    ],
)
def test_case_of_a_group_name_is_folded_for_ascii_letters_alone(
    tmp_path: Path, rule: str, rows: list[tuple[str, str]]
) -> None:
    """sudo compares names as strcasecmp does in its C locale, folding ASCII alone."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f"{rule} ALL=(ALL) ALL\n",
            "etc/group": f"{_CAFE}:x:1602:eve\nk:x:1700:bob\n",
        },
    )

    findings = SudoGroupMember(context).run()

    assert [(f.path, f.value) for f in findings] == rows


def test_repeated_group_line_reports_each_member_once(tmp_path: Path) -> None:
    """A line that repeats adds no row, and the primary group is counted once."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + _CAROL,
            "etc/sudoers": _SUDO_RULE,
            "etc/group": _SUDO_GROUP * 3 + "sudo:x:27:alice,bob\n",
        },
    )

    values = [finding.value for finding in SudoGroupMember(context).run()]

    assert values == ["alice", "carol", "bob"]


def test_rows_of_one_group_line_share_one_label(tmp_path: Path) -> None:
    """A group line's label is built once and holds the first 255 name characters."""
    name = "g" * 5000
    context = linux_context(
        tmp_path,
        {"etc/sudoers": _ID_RULE, "etc/group": f"{name}:x:27:alice,bob,carol\n"},
    )

    first, *others = SudoGroupMember(context).run()

    assert first.path == f"/etc/group [{name[:_LABEL_NAME_CHARACTERS]}]"
    assert [finding.value for finding in others] == ["bob", "carol"]
    assert all(finding.path is first.path for finding in others)


def test_rows_of_a_long_named_line_stay_bounded_in_length(tmp_path: Path) -> None:
    """Each row's path stays within the bound, however long the line's name is."""
    members = [f"u{number}" for number in range(_DISTINCT_MEMBERS)]
    line = f"{'g' * _LONG_LABEL_NAME}:x:27:{','.join(members)}\n"
    context = linux_context(tmp_path, {"etc/sudoers": _ID_RULE, "etc/group": line})

    findings = SudoGroupMember(context).run()

    assert [finding.value for finding in findings] == members
    assert {len(finding.path) for finding in findings} == {
        len("/etc/group []") + _LABEL_NAME_CHARACTERS
    }


def test_repeated_long_named_line_is_read_within_the_time_limit(
    tmp_path: Path,
) -> None:
    """A line of a long name and many members that repeats is matched in time."""
    members = ",".join(["a"] * _MANY_MEMBERS)
    line = f"{'g' * _LONG_NAME_CHARACTERS}:x:27:{members}\n"
    context = linux_context(tmp_path, {"etc/sudoers": _ID_RULE, "etc/group": line * 2})

    started = time.perf_counter()
    findings = SudoGroupMember(context).run()

    assert time.perf_counter() - started < _TIME_LIMIT_SECONDS
    assert [finding.value for finding in findings] == ["a"]


def test_group_named_many_times_over_many_ids_is_read_within_the_time_limit(
    tmp_path: Path,
) -> None:
    """A rule that repeats a group whose name many lines hold is matched in time."""
    sudoers = ", ".join(["%sudo"] * _REPEATED_GROUP_ITEMS) + " ALL=ALL\n"
    group = "".join(
        f"sudo:x:{_FIRST_SPREAD_ID + number}:u1\n"
        for number in range(_REPEATED_GROUP_ITEMS)
    )
    context = linux_context(tmp_path, {"etc/sudoers": sudoers, "etc/group": group})

    started = time.perf_counter()
    findings = SudoGroupMember(context).run()

    assert time.perf_counter() - started < _TIME_LIMIT_SECONDS
    assert [(f.path, f.value) for f in findings] == [
        ("/etc/group [sudo]", "u1"),
        ("/etc/group [sudo]", "alice"),
    ]
    assert not ledger.failures()


def test_case_variants_of_a_name_over_many_lines_stay_within_the_memory_limit(
    tmp_path: Path,
) -> None:
    """Rules that spell one group name in many cases share one set of its IDs."""
    variants = (
        "".join(
            letter.upper() if number >> place & 1 else letter
            for place, letter in enumerate(_VARIED_NAME)
        )
        for number in range(_CASE_VARIANTS)
    )
    sudoers = "".join(f"%{variant} ALL=ALL\n" for variant in variants)
    group = "".join(
        f"{_VARIED_NAME}:x:{_FIRST_SPREAD_ID + number}:\n"
        for number in range(_CASE_VARIANTS)
    )
    context = linux_context(tmp_path, {"etc/sudoers": sudoers, "etc/group": group})

    tracemalloc.start()
    try:
        findings = SudoGroupMember(context).run()
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()

    assert peak < _MEMORY_LIMIT_BYTES
    assert [(f.path, f.value) for f in findings] == [
        (f"/etc/group [{_VARIED_NAME}]", "alice")
    ]


def test_group_rule_behind_a_comment_ending_in_a_backslash_names_its_group(
    tmp_path: Path,
) -> None:
    """A comment ends at its newline, so the rule on the next line names its group."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": "root ALL=(ALL:ALL) ALL # admins \\\n%wheel ALL=(ALL) ALL\n",
            "etc/group": _WHEEL,
        },
    )

    (finding,) = SudoGroupMember(context).run()

    assert (finding.path, finding.value) == ("/etc/group [wheel]", "dave")


def test_group_behind_a_negative_user_id_is_named(tmp_path: Path) -> None:
    """# before a minus sign and a digit is a user ID, so the list goes on behind it."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": "#-2, %wheel ALL=(ALL) ALL\n",
            "etc/group": _WHEEL,
        },
    )

    (finding,) = SudoGroupMember(context).run()

    assert (finding.path, finding.value) == ("/etc/group [wheel]", "dave")


def test_group_named_in_the_sudo_rs_file_has_its_members_reported(
    tmp_path: Path,
) -> None:
    """A group that only /etc/sudoers-rs names is a named group like any other."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": _SUDO_RULE,
            "etc/sudoers-rs": "%lp ALL=(ALL) NOPASSWD: ALL\n",
            "etc/group": "sudo:x:27:alice\nlp:x:7:mallory\n",
        },
    )

    findings = SudoGroupMember(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/group [sudo]", "alice"),
        ("/etc/group [lp]", "mallory"),
    ]


@pytest.mark.parametrize(
    "text",
    [
        'User_Alias ADMINS = "ops#x", \\\n    %wheel\nADMINS ALL = (ALL) ALL\n',
        '"ops#x", \\\n    %wheel ALL = (ALL) ALL\n',
        'User_Alias ADMINS = "ops#x", %wheel\nADMINS ALL = (ALL) ALL\n',
        "User_Alias ADMINS = ops\\#x, %wheel\nADMINS ALL = (ALL) ALL\n",
        '"ops#x", %wheel ALL = (ALL) ALL\n',
        "ops\\#x, %wheel ALL = (ALL) ALL\n",
        '"x=y", %wheel ALL = (ALL) ALL\n',
    ],
)
def test_group_behind_a_quoted_or_escaped_mark_is_named(
    tmp_path: Path, text: str
) -> None:
    """A quoted or escaped "#" or "=" is text, so the user list goes on."""
    context = linux_context(tmp_path, {"etc/sudoers": text, "etc/group": _WHEEL})

    (finding,) = SudoGroupMember(context).run()

    assert (finding.path, finding.value) == ("/etc/group [wheel]", "dave")


@pytest.mark.parametrize(
    ("text", "rows"),
    [
        ("!!%wheel ALL=(ALL) ALL\n", [("/etc/group [wheel]", "dave")]),
        ("ALL,!!%wheel ALL=ALL\n", [("/etc/group [wheel]", "dave")]),
        ("ALL, ! %guests ALL=(ALL) ALL\n", []),
        ("ALL, !!!%guests ALL=(ALL) ALL\n", []),
        ("ALL, ! !!%guests ALL=(ALL) ALL\n", []),
    ],
)
def test_even_run_of_negations_keeps_a_group_and_an_odd_run_drops_it(
    tmp_path: Path, text: str, rows: list[tuple[str, str]]
) -> None:
    """sudo drops "!" in pairs and lets a blank stand between "!" and its group."""
    context = linux_context(
        tmp_path, {"etc/sudoers": text, "etc/group": _WHEEL + _GUESTS}
    )

    findings = SudoGroupMember(context).run()

    assert [(f.path, f.value) for f in findings] == rows


@pytest.mark.parametrize("group", ["0day", "1group", "grp$", "a@b"])
def test_group_name_is_the_whole_word_behind_the_percent_sign(
    tmp_path: Path, group: str
) -> None:
    """sudo takes each character up to a separator for the name of the group."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f"%{group} ALL=(ALL) NOPASSWD: ALL\n",
            "etc/group": """\
0day:x:1500:eve
1group:x:1501:eve
grp$:x:1502:eve
grp:x:1503:bob
a@b:x:1504:eve
a:x:1505:bob
""",
        },
    )

    findings = SudoGroupMember(context).run()

    assert [(f.path, f.value) for f in findings] == [(f"/etc/group [{group}]", "eve")]


@pytest.mark.parametrize(
    ("named", "group"),
    [
        ("%admins\\ x", "admins x"),
        ('"%admins x"', "admins x"),
        ('!!"%admins x"', "admins x"),
        ("%\\x61dmins\\x20x", "admins x"),
        ("%caf\\xc3\\xa9", _CAFE),
    ],
)
def test_escaped_or_quoted_group_name_is_spelled_out(
    tmp_path: Path, named: str, group: str
) -> None:
    """An escape stands for its character or byte, and a "%" string names a group."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f"{named} ALL=(ALL) ALL\n",
            "etc/group": (
                f"admins x:x:1600:eve\nadmins:x:1601:bob\n{_CAFE}:x:1602:eve\n"
                "caf:x:1603:bob\n"
            ),
        },
    )

    (finding,) = SudoGroupMember(context).run()

    assert (finding.path, finding.value) == (f"/etc/group [{group}]", "eve")


def test_string_of_a_lone_percent_sign_names_no_group(tmp_path: Path) -> None:
    """sudo refuses a group string without a name, so a nameless line stays out."""
    context = linux_context(
        tmp_path, {"etc/sudoers": '"%" ALL=(ALL) ALL\n', "etc/group": ":x:27:eve\n"}
    )

    assert SudoGroupMember(context).run() == []


@pytest.mark.parametrize(
    ("named", "values"),
    [
        pytest.param('"%a\\x41"', ["eve"], id="string"),
        pytest.param("%a\\x41", ["bob"], id="word"),
    ],
)
def test_string_keeps_its_backslashes_where_a_word_resolves_them(
    tmp_path: Path, named: str, values: list[str]
) -> None:
    """sudo resolves the escapes of a bare word and keeps those inside a string."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f"{named} ALL=(ALL) ALL\n",
            "etc/group": "a\\x41:x:1610:eve\naA:x:1611:bob\n",
        },
    )

    assert [finding.value for finding in SudoGroupMember(context).run()] == values


def test_escaped_nul_ends_the_group_name(tmp_path: Path) -> None:
    """sudo writes the byte of \\x00 into a C string, so the name ends there."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": "%gn7\\x00junk ALL=(ALL) /bin/echo c48\n",
            "etc/group": "gn7:x:66:u1\n",
        },
    )

    findings = SudoGroupMember(context).run()

    assert [(f.path, f.value) for f in findings] == [("/etc/group [gn7]", "u1")]


@pytest.mark.parametrize(
    ("statement", "rows"),
    [
        pytest.param(
            "Defaults\\x41, %gw ALL=(ALL) ALL", [("/etc/group [gw]", "u1")], id="escape"
        ),
        pytest.param(
            "Defaults@,%gw ALL=(ALL) ALL", [("/etc/group [gw]", "u1")], id="at"
        ),
        pytest.param(
            "Defaults@ ,%gw ALL=(ALL) ALL", [("/etc/group [gw]", "u1")], id="at_blank"
        ),
        pytest.param("User_Alias\\x41 ALL = (root, %gw) ALL", [], id="user_alias"),
    ],
)
def test_keyword_that_runs_on_into_a_word_starts_a_rule(
    tmp_path: Path, statement: str, rows: list[tuple[str, str]]
) -> None:
    """sudo takes the longest token, so a keyword an escape or "@" extends is a user."""
    context = linux_context(
        tmp_path, {"etc/sudoers": f"{statement}\n", "etc/group": "gw:x:63:u1\n"}
    )

    findings = SudoGroupMember(context).run()

    assert [(f.path, f.value) for f in findings] == rows


def test_account_whose_primary_group_no_line_holds_is_a_passwd_row(
    tmp_path: Path,
) -> None:
    """sudo compares a #ID with the passwd group ID before it reads /etc/group."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + _PRIMARY_77_ACCOUNTS,
            "etc/sudoers": "%#77, !u2 ALL=(ALL) /bin/echo c53\n",
            "etc/group": "gx:x:78:\n",
        },
    )

    (finding,) = SudoGroupMember(context).run()

    assert (finding.path, finding.value) == ("/etc/passwd [u1]", "u1")
    assert finding.time_evidence == (FileWriteTime(path="/etc/passwd"),)


@pytest.mark.parametrize(
    ("rule", "group", "rows"),
    [
        pytest.param(
            "%#0",
            "+nis:x::u1\n",
            [("/etc/group [+nis]", "u1"), ("/etc/group [+nis]", "root")],
            id="by_id",
        ),
        pytest.param(
            "%root",
            "root:x:0:\n+nis:x::u1\n",
            [("/etc/group [root]", "root"), ("/etc/group [+nis]", "u1")],
            id="by_name",
        ),
        pytest.param(
            "%#0",
            "+nis:x:\n-nis:x:zero:u1\nnis:x::u1\n",
            [("/etc/passwd [root]", "root")],
            id="refused",
        ),
    ],
)
def test_nis_line_with_an_empty_id_gives_its_members_group_zero(
    tmp_path: Path, rule: str, group: str, rows: list[tuple[str, str]]
) -> None:
    """glibc reads the empty ID of a + or - line before a member list as group 0."""
    context = linux_context(
        tmp_path,
        {"etc/sudoers": f"{rule} ALL=(ALL) ALL\n", "etc/group": group},
    )

    findings = SudoGroupMember(context).run()

    assert [(f.path, f.value) for f in findings] == rows


@pytest.mark.parametrize(
    ("sudoers", "rows"),
    [
        pytest.param("%gw, !%gw ALL=ALL\n", [], id="denied_after"),
        pytest.param("!%gw, %gw ALL=ALL\n", _GW_ROWS, id="granted_after"),
        pytest.param(_GW_DENYING_U2, _GW_ROWS[:1], id="member_denied"),
        pytest.param("%gw, !#5002 ALL=ALL\n", _GW_ROWS[:1], id="user_id_denied"),
        pytest.param('%gw, !"u2" ALL=ALL\n', _GW_ROWS[:1], id="string_denied"),
        pytest.param("%gw, !U2 ALL=ALL\n", _GW_ROWS[:1], id="user_in_any_case"),
        pytest.param(
            "Defaults !case_insensitive_user\n%gw, !U2 ALL=ALL\n",
            _GW_ROWS,
            id="user_in_its_case",
        ),
        pytest.param("%gw, !ALL ALL=ALL\n", [], id="all_denied"),
        pytest.param('%gw, !+ops, !"+ops" ALL=ALL\n', _GW_ROWS, id="netgroup"),
        pytest.param("%:gw ALL=ALL\n%gw, !%:gw ALL=ALL\n", _GW_ROWS, id="plugin"),
        pytest.param("%gw, !U2_ADMIN ALL=ALL\n", _GW_ROWS, id="undefined_alias"),
        pytest.param("User_Alias ADM = %gw\n", [], id="alias_unused"),
        pytest.param(
            "User_Alias ADM = %gw\nALL, !ADM ALL=ALL\n", [], id="alias_denied"
        ),
        pytest.param(
            "User_Alias ADM = %gw, !u2\nADM ALL=ALL\n", _GW_ROWS[:1], id="alias_inner"
        ),
        pytest.param(
            "User_Alias OUT = !%gw\nALL, !OUT ALL=ALL\n", _GW_ROWS, id="alias_twice"
        ),
        pytest.param(
            "User_Alias OUTER = INNER\nUser_Alias INNER = %gw\nOUTER ALL=ALL\n",
            _GW_ROWS,
            id="alias_in_alias",
        ),
        pytest.param(
            "User_Alias A = %gw, B\nUser_Alias B = A, !u2\nA ALL=ALL\n",
            _GW_ROWS[:1],
            id="alias_loop",
        ),
        pytest.param(
            "User_Alias A = %gw, B\nUser_Alias B = A, !u2\nB ALL=ALL\n",
            _GW_ROWS[:1],
            id="alias_loop_entered_at_its_second_alias",
        ),
        pytest.param(
            "User_Alias B = A, !u2\nUser_Alias A = %gw, B\nA ALL=ALL\n",
            _GW_ROWS[:1],
            id="alias_loop_defined_from_its_second_alias",
        ),
        pytest.param(
            "User_Alias A = %gw, A\nA ALL=ALL\n", _GW_ROWS, id="alias_in_itself"
        ),
        pytest.param(
            "User_Alias X = u9 : ADM = %gw\nADM ALL=ALL\n", _GW_ROWS, id="second_alias"
        ),
        pytest.param(
            "User_Alias ADM = %gw\nADM, ADM ALL=ALL\n", _GW_ROWS, id="alias_named_twice"
        ),
    ],
)
def test_member_is_a_row_where_no_later_item_denies_the_account(
    tmp_path: Path, sudoers: str, rows: list[tuple[str, str]]
) -> None:
    """sudo reads a user list from its end, and the first item that matches decides."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + _PRIMARY_77_ACCOUNTS,
            "etc/sudoers": sudoers,
            "etc/group": _GW_GROUP,
        },
    )

    findings = SudoGroupMember(context).run()

    assert [(f.path, f.value) for f in findings] == rows


def test_quote_without_its_end_ends_the_user_list(tmp_path: Path) -> None:
    """An unended string opens no item, so the group behind it is left out."""
    context = linux_context(
        tmp_path, {"etc/sudoers": '"ops, %wheel ALL=(ALL) ALL\n', "etc/group": _WHEEL}
    )

    assert SudoGroupMember(context).run() == []


def test_user_alias_without_a_capitalized_name_defines_nothing(tmp_path: Path) -> None:
    """An alias name starts with a capital letter, so a lowercase name defines none."""
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": "User_Alias admins = %wheel\nadmins ALL=ALL\n",
            "etc/group": _WHEEL,
        },
    )

    assert SudoGroupMember(context).run() == []


def test_accounts_past_the_read_limit_count_for_each_group_named_without_a_negation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Past the read limit an account counts for each group named without "!"."""
    monkeypatch.setattr(sudo_group_members, "_MAX_READS", _ONE_ACCOUNT_OF_READS)
    context = linux_context(
        tmp_path, {"etc/sudoers": _GW_DENYING_U2, "etc/group": _GW_GROUP}
    )

    findings = SudoGroupMember(context).run()

    assert [(f.path, f.value) for f in findings] == _GW_ROWS
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == ("sudo_group_member", "/etc/group")


def test_aliases_that_all_use_each_other_stop_at_the_read_limit(tmp_path: Path) -> None:
    """Every path through a loop of aliases is read until the read limit is reached."""
    names = [f"A{number}" for number in range(_ALIASES_IN_ONE_LOOP)]
    definitions = "".join(
        f"User_Alias {name} = {', '.join(other for other in names if other != name)}\n"
        for name in names
    )
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": f"{definitions}%gw, {names[0]} ALL=ALL\n",
            "etc/group": _GW_GROUP,
        },
    )

    started = time.perf_counter()
    findings = SudoGroupMember(context).run()

    assert time.perf_counter() - started < _TIME_LIMIT_SECONDS
    assert [(f.path, f.value) for f in findings] == _GW_ROWS
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == ("sudo_group_member", "/etc/group")


def test_aliases_no_rule_reaches_are_left_unread_for_many_accounts(
    tmp_path: Path,
) -> None:
    """Empty aliases no rule names cost no reads, so many accounts match in time."""
    aliases = ":".join(f"A{number}=" for number in range(_UNREACHED_ALIASES))
    group = "".join(
        f"sudo:x:{_FIRST_SPREAD_ID + number}:u{number}\n"
        for number in range(_UNREACHED_ALIASES)
    )
    sudoers = f"%sudo ALL=ALL\nUser_Alias {aliases}\n"
    context = linux_context(tmp_path, {"etc/sudoers": sudoers, "etc/group": group})

    started = time.perf_counter()
    findings = SudoGroupMember(context).run()

    assert time.perf_counter() - started < _TIME_LIMIT_SECONDS
    members = [
        "u0",
        "alice",
        *(f"u{number}" for number in range(1, _UNREACHED_ALIASES)),
    ]
    assert [(f.path, f.value) for f in findings] == [
        ("/etc/group [sudo]", member) for member in members
    ]
    assert not ledger.failures()


def test_group_only_an_unreached_alias_names_is_left_out_past_the_read_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Past the read limit a group only an unreached alias lists grants nothing."""
    monkeypatch.setattr(sudo_group_members, "_MAX_READS", 0)
    context = linux_context(
        tmp_path,
        {
            "etc/sudoers": "User_Alias UNUSED = %wheel\n%sudo ALL=ALL\n",
            "etc/group": "sudo:x:27:bob\nwheel:x:10:dave\n",
        },
    )

    findings = SudoGroupMember(context).run()

    assert [(f.path, f.value) for f in findings] == [("/etc/group [sudo]", "bob")]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == ("sudo_group_member", "/etc/group")


def test_aliases_behind_a_denial_count_toward_the_read_limit(tmp_path: Path) -> None:
    """Each reached alias costs a read though the alias listing it denies first."""
    empties = ":".join(f"B{number}=" for number in range(_ALIASES_BEHIND_A_DENIAL))
    uses = ", ".join(f"B{number}" for number in range(_ALIASES_BEHIND_A_DENIAL))
    sudoers = (
        f"User_Alias {empties}\nUser_Alias A = {uses}, !ALL, ALL\nA, %sudo ALL=ALL\n"
    )
    group = "".join(
        f"sudo:x:{_FIRST_SPREAD_ID + number}:u{number}\n"
        for number in range(_ALIASES_BEHIND_A_DENIAL)
    )
    context = linux_context(tmp_path, {"etc/sudoers": sudoers, "etc/group": group})

    started = time.perf_counter()
    findings = SudoGroupMember(context).run()

    assert time.perf_counter() - started < _TIME_LIMIT_SECONDS
    members = [
        "u0",
        "alice",
        *(f"u{number}" for number in range(1, _ALIASES_BEHIND_A_DENIAL)),
    ]
    assert [(f.path, f.value) for f in findings] == [
        ("/etc/group [sudo]", member) for member in members
    ]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == ("sudo_group_member", "/etc/group")
