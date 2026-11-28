"""Tests for posix/passwd.py: the account record and the user ID test."""

from __future__ import annotations

import pytest
from pyrsistencesniper.posix.passwd import Account, is_user_id


@pytest.mark.parametrize(("uid", "expected"), [(0, True), (1000, False), (-1, False)])
def test_only_user_id_zero_is_the_superuser(uid: int, expected: bool) -> None:
    """Only an account holding user ID 0 counts as the superuser."""
    assert Account(name="toor", uid=uid).is_superuser is expected


def test_account_without_an_entry_has_the_unknown_id() -> None:
    """An account built from a home directory alone has user ID -1."""
    assert Account(name="ghost").uid == -1


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        pytest.param("0", True, id="zero"),
        pytest.param("4294967295", True, id="largest"),
        pytest.param("9999999999", True, id="ten_digits"),
        pytest.param("12345678901", False, id="eleven_digits"),
        pytest.param("", False, id="empty"),
        pytest.param("+0", False, id="sign"),
        pytest.param(" 0", False, id="blank"),
        pytest.param("\u00b2", False, id="superscript"),
        pytest.param("\u0663", False, id="arabic_indic"),
    ],
)
def test_user_id_is_a_run_of_at_most_ten_ascii_digits(
    text: str, expected: bool
) -> None:
    """A user ID has ASCII digits only, no more of them than 2**32 - 1 has."""
    assert is_user_id(text) is expected
