"""Tests for the service account password check (T1098)."""

from __future__ import annotations

from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.linux.T1098 import service_account_login
from pyrsistencesniper.plugins.linux.T1098.service_account_login import (
    ServiceAccountLogin,
)

from .conftest import ACCOUNTS, linux_context

_HASH = "$6$salt$digest"
_DAEMON = "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"
_SERVICE_ACCOUNTS = f"""\
{_DAEMON}
bin:x:2:2:bin:/bin:/usr/sbin/nologin
sys:x:3:3:sys:/dev:/usr/sbin/nologin
games:x:5:60:games:/usr/games:/usr/sbin/nologin
"""
_LOCKED = """\
daemon:!:19000:0:99999:7:::
bin:*:19000:0:99999:7:::
sys:!!:19000:0:99999:7:::
games:!$6$abc:19000:0:99999:7:::
"""
_SVC_HASHES = "svc:$6$a:1:1::/srv:/bin/sh\nsvc:$6$b:1:1::/srv:/bin/sh\n"
_SVC_AND_BOB = """\
svc:x:499:499::/srv:/bin/sh
bob:x:600:600::/home/bob:/bin/sh
"""


def _shadow(*names: str, days: str = "19000") -> str:
    """Return shadow lines that give each named account a usable hash."""
    return "".join(f"{name}:{_HASH}:{days}:0:99999:7:::\n" for name in names)


def test_service_account_with_a_usable_hash_is_a_row(tmp_path: Path) -> None:
    """An account below user ID 1000 with a hash in /etc/shadow is a row as user."""
    coredump = "systemd-coredump:x:999:999:systemd Core Dumper:/:/usr/sbin/nologin"
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": f"{ACCOUNTS}{_DAEMON}\n{coredump}\n",
            "etc/shadow": _shadow("daemon", "systemd-coredump"),
        },
    )

    findings = ServiceAccountLogin(context).run()

    assert [(f.path, f.value, f.access_gained, f.command) for f in findings] == [
        ("/etc/shadow [daemon]", _DAEMON, AccessLevel.USER, ""),
        ("/etc/shadow [systemd-coredump]", coredump, AccessLevel.USER, ""),
    ]


@pytest.mark.parametrize(
    "shadow",
    [
        pytest.param(_shadow("daemon"), id="usable_shadow_entry"),
        pytest.param("daemon:*:19000:::::\n", id="locked_shadow_entry"),
    ],
)
def test_hash_in_the_passwd_line_itself_is_the_password(
    tmp_path: Path, shadow: str
) -> None:
    """A passwd field's hash is the password whatever shadow holds, shown as <hash>."""
    accounts = ACCOUNTS + f"daemon:{_HASH}:1:1:daemon:/usr/sbin:/bin/sh\n"
    context = linux_context(tmp_path, {"etc/passwd": accounts, "etc/shadow": shadow})

    (finding,) = ServiceAccountLogin(context).run()

    assert finding.path == "/etc/passwd [daemon]"
    assert finding.value == "daemon:<hash>:1:1:daemon:/usr/sbin:/bin/sh"
    assert finding.description == ServiceAccountLogin.definition.description


def test_locked_password_fields_yield_no_finding(tmp_path: Path) -> None:
    """A field that starts with ! or * accepts no password and yields no finding."""
    context = linux_context(
        tmp_path,
        {"etc/passwd": ACCOUNTS + _SERVICE_ACCOUNTS, "etc/shadow": _LOCKED},
    )

    assert ServiceAccountLogin(context).run() == []


def test_empty_password_field_is_reported(tmp_path: Path) -> None:
    """An empty field accepts a login with no password, so the account is a row."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": f"{ACCOUNTS}{_DAEMON}\n",
            "etc/shadow": "daemon::19000:0:99999:7:::\n",
        },
    )

    paths = [finding.path for finding in ServiceAccountLogin(context).run()]

    assert paths == ["/etc/shadow [daemon]"]


def test_shadow_line_cut_short_is_skipped(tmp_path: Path) -> None:
    """A shadow line that ends before the day count is skipped."""
    context = linux_context(
        tmp_path,
        {"etc/passwd": f"{ACCOUNTS}{_DAEMON}\n", "etc/shadow": f"daemon:{_HASH}\n"},
    )

    assert ServiceAccountLogin(context).run() == []


def test_accounts_outside_the_service_range_yield_no_finding(tmp_path: Path) -> None:
    """Root, accounts from user ID 1000 up and a non-numeric user ID are left out."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + "broken:x:one:1::/srv:/bin/sh\n",
            "etc/shadow": _shadow("root", "alice", "broken"),
        },
    )

    assert ServiceAccountLogin(context).run() == []


def test_uid_min_of_login_defs_moves_the_bound(tmp_path: Path) -> None:
    """With UID_MIN 500 the account at 499 is a row and the one at 600 is regular."""
    login_defs = (
        "# UID_MIN 100\nSYS_UID_MIN\t\t  100\nUID_MIN\t\t\t  500\nUID_MAX\t\t\t60000\n"
    )
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + _SVC_AND_BOB,
            "etc/shadow": _shadow("svc", "bob"),
            "etc/login.defs": login_defs,
        },
    )

    paths = [finding.path for finding in ServiceAccountLogin(context).run()]

    assert paths == ["/etc/shadow [svc]"]


def test_last_uid_min_line_of_login_defs_is_the_one_in_force(tmp_path: Path) -> None:
    """useradd keeps the value of the last UID_MIN line, so 700 takes over from 500."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + _SVC_AND_BOB,
            "etc/shadow": _shadow("svc", "bob"),
            "etc/login.defs": "UID_MIN 500\nUID_MIN 700\n",
        },
    )

    paths = [finding.path for finding in ServiceAccountLogin(context).run()]

    assert paths == ["/etc/shadow [svc]", "/etc/shadow [bob]"]


_COMMENT_OF_ONE_PIECE = "#" + "x" * 1022


@pytest.mark.parametrize(
    ("login_defs", "names"),
    [
        pytest.param('UID_MIN\t"500"\n', ["svc"], id="quoted_value"),
        pytest.param(
            "UID_MIN 500 # site policy\n", ["svc", "bob"], id="text_behind_the_value"
        ),
        pytest.param("UID_MIN 500\0\n", ["svc"], id="nul_behind_the_value"),
        pytest.param("UID_MIN 500\0 junk\n", ["svc"], id="nul_then_text"),
        pytest.param("UID_MIN 500 \0x\n", ["svc"], id="blank_nul_then_text"),
        pytest.param("UID_MIN 0764\n", ["svc"], id="octal"),
        pytest.param("UID_MIN 0x1F4\n", ["svc"], id="hexadecimal"),
        pytest.param("UID_MIN 0X1f4\n", ["svc"], id="hexadecimal_capital_x"),
        pytest.param("UID_MIN +500\n", ["svc"], id="plus_sign"),
        pytest.param("UID_MIN \v500\n", ["svc"], id="vertical_tab"),
        pytest.param("UID_MIN 4294967796\n", ["svc"], id="past_32_bits"),
        pytest.param("UID_MIN -1\n", ["svc", "bob", "carl"], id="minus_one"),
        pytest.param("UID_MIN 0x\n", ["svc", "bob"], id="hex_prefix_alone"),
        pytest.param("UID_MIN 0800\n", ["svc", "bob"], id="digit_past_octal"),
        pytest.param(f"UID_MIN {2**64}\n", ["svc", "bob"], id="past_unsigned_long"),
        pytest.param(
            f"UID_MIN 500\n{_COMMENT_OF_ONE_PIECE}UID_MIN 1000\n",
            ["svc", "bob"],
            id="setting_past_1023_bytes_of_a_comment",
        ),
        pytest.param(
            f"{_COMMENT_OF_ONE_PIECE}UID_MIN 500\n",
            ["svc"],
            id="only_setting_past_1023_bytes_of_a_comment",
        ),
    ],
)
def test_uid_min_value_is_read_as_useradd_reads_it(
    tmp_path: Path, login_defs: str, names: list[str]
) -> None:
    """useradd reads UID_MIN per 1023-byte fgets piece and with strtoul in base 0."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + _SVC_AND_BOB + "carl:x:1500:1500::/srv:/bin/sh\n",
            "etc/shadow": _shadow("svc", "bob", "carl"),
            "etc/login.defs": login_defs,
        },
    )

    paths = [finding.path for finding in ServiceAccountLogin(context).run()]

    assert paths == [f"/etc/shadow [{name}]" for name in names]


def test_login_defs_past_the_size_limit_leaves_the_default_and_is_recorded(
    tmp_path: Path,
) -> None:
    """An oversized /etc/login.defs is named in the ledger and the bound stays 1000."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + _SVC_AND_BOB,
            "etc/shadow": _shadow("svc", "bob"),
            "etc/login.defs": "UID_MIN 500\n" + "#" * (1 << 20),
        },
    )

    paths = [finding.path for finding in ServiceAccountLogin(context).run()]

    assert paths == ["/etc/shadow [svc]", "/etc/shadow [bob]"]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "service_account_login",
        "/etc/login.defs",
    )


_DES_HASH = "a" * 12 + "k"
_SEGMENT = "a" * 10 + "k"


@pytest.mark.parametrize(
    ("password", "paths"),
    [
        pytest.param("NP", [], id="word"),
        pytest.param("x", [], id="one_letter"),
        pytest.param("abcdefghijkl", [], id="twelve_letters"),
        pytest.param("abcdefghijklk", ["/etc/shadow [daemon]"], id="des_hash"),
        pytest.param("$1", ["/etc/shadow [daemon]"], id="hash_prefix"),
    ],
)
def test_password_field_takes_a_password_from_13_characters_or_a_dollar_on(
    tmp_path: Path, password: str, paths: list[str]
) -> None:
    """A field matches from the 13 characters of a DES hash on, or behind a $."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": f"{ACCOUNTS}{_DAEMON}\n",
            "etc/shadow": f"daemon:{password}:19000:0:99999:7:::\n",
        },
    )

    assert [finding.path for finding in ServiceAccountLogin(context).run()] == paths


@pytest.mark.parametrize(
    ("password", "paths"),
    [
        pytest.param("disabled-by-admin", [], id="hyphens"),
        pytest.param("LOCKED_BY_ADMIN", [], id="underscores"),
        pytest.param("ab/.CDef012Gg", ["/etc/shadow [daemon]"], id="des_alphabet"),
        pytest.param(
            _DES_HASH + _SEGMENT, ["/etc/shadow [daemon]"], id="bigcrypt_alphabet"
        ),
        pytest.param(
            "abcdefghijklk,x", ["/etc/shadow [daemon]"], id="aging_behind_the_hash"
        ),
    ],
)
def test_password_field_matches_only_in_the_des_alphabet_up_to_its_aging(
    tmp_path: Path, password: str, paths: list[str]
) -> None:
    """A field without $ matches only in the DES alphabet, up to its HP-UX aging."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": f"{ACCOUNTS}{_DAEMON}\n",
            "etc/shadow": f"daemon:{password}:19000:0:99999:7:::\n",
        },
    )

    assert [finding.path for finding in ServiceAccountLogin(context).run()] == paths


@pytest.mark.parametrize(
    ("password", "paths"),
    [
        pytest.param("NOLOGINALLOWED", [], id="fourteen_letters"),
        pytest.param(_DES_HASH + _SEGMENT[:-1], [], id="one_short_of_a_segment"),
        pytest.param(_DES_HASH + _SEGMENT + "k", [], id="one_past_a_segment"),
        pytest.param(
            _DES_HASH + _SEGMENT * 15, ["/etc/shadow [daemon]"], id="sixteen_segments"
        ),
        pytest.param(_DES_HASH + _SEGMENT * 16, [], id="seventeen_segments"),
        pytest.param(
            _DES_HASH + _SEGMENT + "-x", ["/etc/shadow [daemon]"], id="aging_cut"
        ),
        pytest.param(_DES_HASH + _SEGMENT + "k-x", [], id="aging_cut_off_length"),
    ],
)
def test_password_field_takes_a_password_at_bigcrypt_lengths_alone(
    tmp_path: Path, password: str, paths: list[str]
) -> None:
    """A field without $ matches at 13 plus 11 per segment, for up to 16 segments."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": f"{ACCOUNTS}{_DAEMON}\n",
            "etc/shadow": f"daemon:{password}:19000:0:99999:7:::\n",
        },
    )

    assert [finding.path for finding in ServiceAccountLogin(context).run()] == paths


@pytest.mark.parametrize(
    ("password", "paths"),
    [
        pytest.param("LOCKEDACCOUNT", [], id="locked_account"),
        pytest.param("DISABLEDLOGIN", [], id="disabled_login"),
        pytest.param("a" * 12 + "w", ["/etc/shadow [daemon]"], id="last_char_w"),
        pytest.param("a" * 12 + ".", ["/etc/shadow [daemon]"], id="last_char_dot"),
        pytest.param(_DES_HASH + "a" * 11, [], id="second_segment_ends_off"),
    ],
)
def test_password_field_matches_only_where_each_segment_ends_as_des_writes_it(
    tmp_path: Path, password: str, paths: list[str]
) -> None:
    """DES leaves the low 2 bits of a segment's last character zero, so others fail."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": f"{ACCOUNTS}{_DAEMON}\n",
            "etc/shadow": f"daemon:{password}:19000:0:99999:7:::\n",
        },
    )

    assert [finding.path for finding in ServiceAccountLogin(context).run()] == paths


@pytest.mark.parametrize(
    ("shadow", "paths"),
    [
        pytest.param("daemon:*:19000:0:99999:7:::\n", [], id="locked_shadow_entry"),
        pytest.param(_shadow("daemon"), ["/etc/shadow [daemon]"], id="usable_entry"),
    ],
)
def test_passwd_field_of_two_hashes_and_the_name_hands_over_to_shadow(
    tmp_path: Path, shadow: str, paths: list[str]
) -> None:
    """pam_unix reads ##daemon in daemon's passwd field as x and asks /etc/shadow."""
    accounts = ACCOUNTS + "daemon:##daemon:1:1::/usr/sbin:/bin/sh\n"
    context = linux_context(tmp_path, {"etc/passwd": accounts, "etc/shadow": shadow})

    assert [finding.path for finding in ServiceAccountLogin(context).run()] == paths


def test_change_date_is_worked_out_for_rows_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Locked entries and a passwd line that repeats a row get no date worked out."""
    dated: list[str] = []
    changed_on = service_account_login._changed_on

    def recording(days: str) -> str:
        """Note the day count and work out its date as the check does."""
        dated.append(days)
        return changed_on(days)

    monkeypatch.setattr(service_account_login, "_changed_on", recording)
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": f"{ACCOUNTS}{_SERVICE_ACCOUNTS}{_SVC_HASHES}",
            "etc/shadow": _shadow("daemon", days="20000") + _LOCKED,
        },
    )

    paths = [finding.path for finding in ServiceAccountLogin(context).run()]

    assert paths == ["/etc/shadow [daemon]", "/etc/passwd [svc]"]
    assert dated == ["20000", ""]


def test_description_states_the_recorded_password_change(tmp_path: Path) -> None:
    """The day count of the shadow entry is added to the description as a date."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": f"{ACCOUNTS}{_DAEMON}\n",
            "etc/shadow": _shadow("daemon", days="20000"),
        },
    )

    (finding,) = ServiceAccountLogin(context).run()

    assert finding.description == (
        ServiceAccountLogin.definition.description
        + " The entry records its last password change on 2024-10-04."
    )


def test_description_stays_as_defined_without_a_usable_day_count(
    tmp_path: Path,
) -> None:
    """A day count that is empty or past the calendar adds no date."""
    shadow = (
        f"daemon:{_HASH}::0:99999:7:::\n"
        f"bin:{_HASH}:3000000:0:99999:7:::\n"
        f"sys:{_HASH}:4294967295:0:99999:7:::\n"
    )
    context = linux_context(
        tmp_path,
        {"etc/passwd": ACCOUNTS + _SERVICE_ACCOUNTS, "etc/shadow": shadow},
    )

    findings = ServiceAccountLogin(context).run()

    assert [(f.path, f.description) for f in findings] == [
        (f"/etc/shadow [{name}]", ServiceAccountLogin.definition.description)
        for name in ("daemon", "bin", "sys")
    ]


def test_service_account_entry_leaves_the_file_columns_empty(tmp_path: Path) -> None:
    """The entry starts no program, so resolution fills no file column for it."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": f"{ACCOUNTS}{_DAEMON}\n",
            "etc/shadow": _shadow("daemon"),
            "bin/sh": "elf",
        },
    )

    (finding,) = ServiceAccountLogin(context).run()
    resolved = context.resolve(finding)

    assert (resolved.exists, resolved.is_in_os_directory) == (None, None)
    assert resolved.triage_notes == ""


def test_shadow_padded_past_the_size_limit_is_recorded_as_lost(tmp_path: Path) -> None:
    """An oversized /etc/shadow costs its entries and is named in the ledger."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": f"{ACCOUNTS}{_DAEMON}\n",
            "etc/shadow": _shadow("daemon") + "#" * (8 << 20),
        },
    )

    assert ServiceAccountLogin(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "service_account_login",
        "/etc/shadow",
    )
    assert "exceeds 8388608 bytes" in failure.error


def test_host_without_a_shadow_file_yields_no_findings(tmp_path: Path) -> None:
    """Without /etc/shadow no password is known, so there are no findings."""
    context = linux_context(tmp_path, {"etc/passwd": f"{ACCOUNTS}{_DAEMON}\n"})

    assert ServiceAccountLogin(context).run() == []


def test_locked_passwd_field_yields_no_finding(tmp_path: Path) -> None:
    """A passwd field that locks the account is the last word on its password."""
    accounts = ACCOUNTS + "daemon:*:1:1:daemon:/usr/sbin:/bin/sh\n"
    context = linux_context(
        tmp_path,
        {"etc/passwd": accounts, "etc/shadow": f"daemon:{_HASH}:19000:::::\n"},
    )

    assert ServiceAccountLogin(context).run() == []


def test_day_zero_names_no_change_date(tmp_path: Path) -> None:
    """Day 0 in a shadow entry asks for a change at the next login and dates nothing."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + _DAEMON + "\n",
            "etc/shadow": f"daemon:{_HASH}:0::::::\n",
        },
    )

    (finding,) = ServiceAccountLogin(context).run()

    assert finding.description == ServiceAccountLogin.definition.description


@pytest.mark.parametrize(
    ("shadow", "paths"),
    [
        pytest.param(
            f"daemon:{_HASH}:19000:0:99999:7:::\ndaemon:*:19000:0:99999:7:::\n",
            ["/etc/shadow [daemon]"],
            id="usable_line_first",
        ),
        pytest.param(
            f"daemon:*:19000:0:99999:7:::\ndaemon:{_HASH}:19000:0:99999:7:::\n",
            [],
            id="locked_line_first",
        ),
        pytest.param(
            f"daemon:*:unknown:0:99999:7:::\ndaemon:{_HASH}:19000:0:99999:7:::\n",
            ["/etc/shadow [daemon]"],
            id="refused_line_first",
        ),
    ],
)
def test_first_shadow_line_glibc_accepts_is_the_entry_of_its_name(
    tmp_path: Path, shadow: str, paths: list[str]
) -> None:
    """getspnam returns the first entry of a name, so a later line changes nothing."""
    context = linux_context(
        tmp_path, {"etc/passwd": f"{ACCOUNTS}{_DAEMON}\n", "etc/shadow": shadow}
    )

    assert [finding.path for finding in ServiceAccountLogin(context).run()] == paths


@pytest.mark.parametrize(
    "ages",
    [
        pytest.param("19000:0:99999", id="ends_on_the_maximum_age"),
        pytest.param("19000:0:99999:", id="one_colon_after_the_maximum_age"),
        pytest.param("19000:0:99999:\t", id="blank_after_the_maximum_age"),
        pytest.param("19000:0:99999:7::20000", id="ends_on_the_expiry_date"),
        pytest.param("19000:0:99999:7:::", id="full_line"),
        pytest.param("19000:0:99999:7:::5", id="full_line_with_a_flag"),
        pytest.param(":::", id="short_form_left_empty"),
        pytest.param("::::::", id="full_line_left_empty"),
        pytest.param(" +19000:0:99999:  7:::", id="blanks_and_a_sign"),
    ],
)
def test_shadow_line_in_each_form_glibc_accepts_is_an_entry(
    tmp_path: Path, ages: str
) -> None:
    """Each shape of a shadow line that glibc reads gives the account its password."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": f"{ACCOUNTS}{_DAEMON}\n",
            "etc/shadow": f"daemon:{_HASH}:{ages}\n",
        },
    )

    paths = [finding.path for finding in ServiceAccountLogin(context).run()]

    assert paths == ["/etc/shadow [daemon]"]


@pytest.mark.parametrize(
    "ages",
    [
        pytest.param("19000", id="day_count_alone"),
        pytest.param("19000:0", id="ends_on_the_minimum_age"),
        pytest.param("19000:0:", id="empty_maximum_age_at_the_end"),
        pytest.param("19000:0:99999:7", id="ends_on_the_warning_period"),
        pytest.param("19000:0:99999:7:", id="ends_after_the_warning_period"),
        pytest.param("19000:0:99999:7::", id="empty_expiry_date_at_the_end"),
        pytest.param("19000:0:99999:7:::5:", id="field_past_the_flag"),
        pytest.param("unknown:0:99999:7:::", id="word_for_a_day_count"),
        pytest.param("\u00b2:0:99999:7:::", id="superscript_day_count"),
        pytest.param(f"{'1' * 4301}:0:99999:7:::", id="day_count_of_4301_digits"),
        pytest.param("99999999999:0:99999:7:::", id="day_count_past_32_bits"),
        pytest.param("19000 :0:99999:7:::", id="blank_after_the_day_count"),
        pytest.param("19000: :99999:7:::", id="blank_for_the_minimum_age"),
        pytest.param("19000:0:x:7:::", id="word_for_the_maximum_age"),
        pytest.param("19000:0:99999:7:::x", id="word_for_the_flag"),
        pytest.param("19000:0:99999:7:::\r", id="carriage_return_at_the_end"),
    ],
)
def test_shadow_line_glibc_refuses_gives_no_password(tmp_path: Path, ages: str) -> None:
    """A shadow line glibc refuses leaves its account without a password."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": f"{ACCOUNTS}{_DAEMON}\n",
            "etc/shadow": f"daemon:{_HASH}:{ages}\n",
        },
    )

    assert ServiceAccountLogin(context).run() == []


def test_number_that_int_refuses_costs_its_own_line_alone(tmp_path: Path) -> None:
    """A user ID int() refuses skips its line, and the next account is a row."""
    accounts = (
        f"{ACCOUNTS}filler:x:\u00b2:1::/:/bin/false\n"
        f"long:x:{'9' * 4301}:1::/:/bin/false\n{_DAEMON}\n"
    )
    context = linux_context(
        tmp_path, {"etc/passwd": accounts, "etc/shadow": _shadow("filler", "daemon")}
    )

    paths = [finding.path for finding in ServiceAccountLogin(context).run()]

    assert paths == ["/etc/shadow [daemon]"]


def test_uid_min_past_any_user_id_leaves_the_default(tmp_path: Path) -> None:
    """A UID_MIN of 4301 digits is past any user ID, so the bound stays at 1000."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + _SVC_AND_BOB,
            "etc/shadow": _shadow("svc", "bob", "alice"),
            "etc/login.defs": f"UID_MIN {'9' * 4301}\n",
        },
    )

    paths = [finding.path for finding in ServiceAccountLogin(context).run()]

    assert paths == ["/etc/shadow [svc]", "/etc/shadow [bob]"]


def test_account_line_that_ends_before_the_shell_is_a_row(tmp_path: Path) -> None:
    """glibc accepts a passwd line of six fields, so its account is checked as well."""
    line = "daemon:x:1:1:daemon:/usr/sbin"
    context = linux_context(
        tmp_path,
        {"etc/passwd": f"{ACCOUNTS}{line}\n", "etc/shadow": _shadow("daemon")},
    )

    (finding,) = ServiceAccountLogin(context).run()

    assert (finding.path, finding.value) == ("/etc/shadow [daemon]", line)


def test_lines_of_one_row_give_it_once(tmp_path: Path) -> None:
    """A repeated passwd line, or one that differs in its hash alone, adds no row."""
    accounts = ACCOUNTS + f"{_DAEMON}\n" * 100_000 + _SVC_HASHES
    context = linux_context(
        tmp_path, {"etc/passwd": accounts, "etc/shadow": _shadow("daemon")}
    )

    findings = ServiceAccountLogin(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/shadow [daemon]", _DAEMON),
        ("/etc/passwd [svc]", "svc:<hash>:1:1::/srv:/bin/sh"),
    ]


@pytest.mark.parametrize("name", ["+svc", "-svc", "+"])
def test_compat_name_yields_no_row(tmp_path: Path, name: str) -> None:
    """getpwnam passes over a name that starts with + or -, so it yields no row."""
    line = f"{name}:{_HASH}:1:1::/srv:/bin/sh"
    context = linux_context(
        tmp_path, {"etc/passwd": f"{ACCOUNTS}{line}\n", "etc/shadow": _shadow(name)}
    )

    assert ServiceAccountLogin(context).run() == []


@pytest.mark.parametrize(
    ("accounts", "values"),
    [
        pytest.param(
            "svc:x:1:1::/srv:/bin/sh\nsvc:x:2:2::/opt:/bin/bash\n",
            ["svc:x:1:1::/srv:/bin/sh"],
            id="later_line_left_out",
        ),
        pytest.param(
            "svc:*:1:1::/srv:/bin/sh\nsvc:x:2:2::/opt:/bin/bash\n",
            [],
            id="locked_first_line",
        ),
        pytest.param(
            "svc:x:1000:1000::/srv:/bin/sh\nsvc:x:2:2::/opt:/bin/bash\n",
            [],
            id="first_line_outside_the_service_range",
        ),
    ],
)
def test_repeated_name_is_checked_on_its_first_line_alone(
    tmp_path: Path, accounts: str, values: list[str]
) -> None:
    """pam_unix gets the first line of a name from getpwnam and checks that one."""
    context = linux_context(
        tmp_path, {"etc/passwd": f"{ACCOUNTS}{accounts}", "etc/shadow": _shadow("svc")}
    )

    findings = ServiceAccountLogin(context).run()

    assert [finding.value for finding in findings] == values


def test_shadow_lines_of_other_names_are_passed_over(tmp_path: Path) -> None:
    """Only the names a service account hands over are read from /etc/shadow."""
    shadow = "a:x:1:2:3:4:5:6:7\n" * 200_000 + _shadow("daemon")
    context = linux_context(
        tmp_path, {"etc/passwd": f"{ACCOUNTS}{_DAEMON}\n", "etc/shadow": shadow}
    )

    paths = [finding.path for finding in ServiceAccountLogin(context).run()]

    assert paths == ["/etc/shadow [daemon]"]


def test_user_id_wrapped_into_the_service_range_is_a_row(tmp_path: Path) -> None:
    """glibc wraps a negative user ID within 64 bits, which lands this one on 1."""
    line = "svc:x:-18446744073709551615:1::/srv:/bin/sh"
    context = linux_context(
        tmp_path, {"etc/passwd": f"{ACCOUNTS}{line}\n", "etc/shadow": _shadow("svc")}
    )

    paths = [finding.path for finding in ServiceAccountLogin(context).run()]

    assert paths == ["/etc/shadow [svc]"]
