"""Tests for the SAM and SpecialAccounts helpers of the account checks."""

from __future__ import annotations

import pytest
from pyrsistencesniper.windows.context import build_context
from pyrsistencesniper.windows.registry import RegistryNode
from pyrsistencesniper.windows.sam import (
    USER_LIST_KEY,
    HiddenAccountEntry,
    dword_at,
    hidden_accounts,
    relative_id,
    rid_subkeys,
)

from .conftest import HiveFiles

_ADMINISTRATOR_RID = 500
_ADMINISTRATOR_KEY = "000001F4"


def test_dword_is_read_little_endian_at_its_offset() -> None:
    """A SAM field is a little-endian DWORD at a fixed offset of its value."""
    assert dword_at(b"\xff\xff\xf4\x01\x00\x00", 2) == _ADMINISTRATOR_RID


@pytest.mark.parametrize(
    ("blob", "offset"),
    [
        pytest.param(b"\xf4\x01\x00", 0, id="short_value"),
        pytest.param(b"\xff\xf4\x01\x00\x00", 2, id="field_past_the_end"),
    ],
)
def test_dword_running_past_the_value_is_none(blob: bytes, offset: int) -> None:
    """A value too short to hold the DWORD at that offset yields None."""
    assert dword_at(blob, offset) is None


@pytest.mark.parametrize(
    "subkey_name", [_ADMINISTRATOR_KEY, _ADMINISTRATOR_KEY.lower()]
)
def test_rid_is_read_from_eight_hex_digits(subkey_name: str) -> None:
    """A user subkey spells its RID in eight hex digits, in either case."""
    assert relative_id(subkey_name) == _ADMINISTRATOR_RID


@pytest.mark.parametrize(
    "subkey_name",
    [
        pytest.param("Names", id="names_index"),
        pytest.param("1F4", id="short"),
        pytest.param("0000001F4", id="nine_digits"),
        pytest.param("0x0001F4", id="hex_prefix"),
        pytest.param("+00001F4", id="sign"),
        pytest.param(" 00001F4", id="leading_space"),
        pytest.param("0000_1F4", id="underscore"),
        pytest.param(
            "\N{ARABIC-INDIC DIGIT ZERO}" * 5 + "\N{ARABIC-INDIC DIGIT ONE}F4",
            id="arabic_indic_digits",
        ),
    ],
)
def test_subkey_names_other_than_eight_hex_digits_carry_no_rid(
    subkey_name: str,
) -> None:
    """SAM names user keys by eight hex digits, so any other name carries no RID."""
    assert relative_id(subkey_name) is None


def test_rid_subkeys_leave_out_the_names_index() -> None:
    """The Names subkey is an index of account names and yields no entry."""
    administrator = RegistryNode(_ADMINISTRATOR_KEY, {})
    users = RegistryNode(
        "Users",
        {},
        {
            _ADMINISTRATOR_KEY.lower(): administrator,
            "names": RegistryNode("Names", {}),
        },
    )

    assert rid_subkeys(users) == [
        (_ADMINISTRATOR_KEY, _ADMINISTRATOR_RID, administrator)
    ]


def test_zero_user_list_entry_hides_the_account_it_names(
    hive_files: HiveFiles,
) -> None:
    """A named UserList entry of zero hides its account; the rest are left out."""
    hive_files.machine(
        "SOFTWARE",
        {USER_LIST_KEY: {"Backdoor": 0, "Shown": 1, "Text": "0", "(Default)": 0}},
    )
    context = build_context(hive_files.root)

    assert hidden_accounts(context) == [HiddenAccountEntry("Backdoor", by_prefix=False)]


def test_user_list_entry_of_0x10000_hides_by_prefix(hive_files: HiveFiles) -> None:
    """A HIWORD of 1 hides by prefix, the unnamed value too; HIWORD 2 hides none."""
    hive_files.machine(
        "SOFTWARE",
        {
            USER_LIST_KEY: {
                "back": 0x00010000,
                "Other": 0x00020000,
                "(Default)": 0x00010000,
            }
        },
    )
    context = build_context(hive_files.root)

    assert hidden_accounts(context) == [
        HiddenAccountEntry("back", by_prefix=True),
        HiddenAccountEntry("", by_prefix=True),
    ]


@pytest.mark.parametrize(
    ("entry", "account_name", "hidden"),
    [
        pytest.param(
            HiddenAccountEntry("Backdoor", False), "BACKDOOR", True, id="case"
        ),
        pytest.param(HiddenAccountEntry("back", False), "backdoor", False, id="exact"),
        pytest.param(HiddenAccountEntry("BACK", True), "backdoor", True, id="prefix"),
        pytest.param(HiddenAccountEntry("", True), "anyone", True, id="empty_prefix"),
        pytest.param(HiddenAccountEntry("door", True), "backdoor", False, id="infix"),
        pytest.param(HiddenAccountEntry("ß", False), "ss", False, id="sharp_s"),
        pytest.param(HiddenAccountEntry("é", False), "É", True, id="e_acute"),
        pytest.param(
            HiddenAccountEntry("adm\u0131n", False), "ADMIN", False, id="dotless_i"
        ),
        pytest.param(HiddenAccountEntry("\u017f", False), "S", False, id="long_s"),
        pytest.param(
            HiddenAccountEntry("\U00010428", False), "\U00010400", False, id="astral"
        ),
    ],
)
def test_entry_matches_sam_names_ignoring_case_per_character(
    entry: HiddenAccountEntry, account_name: str, hidden: bool
) -> None:
    """Names compare by one-to-one upper case per BMP character."""
    assert entry.hides(account_name) is hidden


def test_software_hive_without_a_user_list_hides_no_account(
    hive_files: HiveFiles,
) -> None:
    """A SOFTWARE hive lacking the UserList key hides nothing."""
    hive_files.machine("SOFTWARE", {"Microsoft": {"Present": 1}})
    context = build_context(hive_files.root)

    assert hidden_accounts(context) == []
