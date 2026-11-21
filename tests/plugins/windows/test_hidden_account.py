"""Tests for the hidden_account check (T1564.002)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1564.hidden_account import HiddenLocalAccount
from pyrsistencesniper.windows.resolver import WindowsResolver

from .conftest import make_node, make_plugin, setup_keys

if TYPE_CHECKING:
    from pathlib import Path

_USER_LIST_KEY = (
    r"Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList"
)
_USER_LIST_PATH = (
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
    r"\SpecialAccounts\UserList"
)


def _user_list_plugin(tmp_path: Path, entries: dict[str, object]) -> HiddenLocalAccount:
    """Build the check with the UserList key holding the given entries."""
    plugin = make_plugin(HiddenLocalAccount, tmp_path)
    setup_keys(plugin, {_USER_LIST_KEY: make_node(name="UserList", values=entries)})
    return plugin


def test_only_the_hidden_entries_are_reported(tmp_path: Path) -> None:
    """A zero hides the account; an entry set to one leaves it on the screen."""
    plugin = _user_list_plugin(tmp_path, {"Administrator": 1, "backdoor": 0})

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            rf"{_USER_LIST_PATH}\backdoor",
            "backdoor is hidden from the sign-in screen",
            AccessLevel.SYSTEM,
        )
    ]


@pytest.mark.parametrize(
    "entry_value",
    [1, "0", b"\x00\x00\x00\x00"],
    ids=["visible", "zero-as-text", "zero-as-binary"],
)
def test_entry_that_is_not_a_zero_dword_stays_quiet(
    tmp_path: Path, entry_value: object
) -> None:
    """Only the DWORD zero hides an account; no other setting is this technique."""
    plugin = _user_list_plugin(tmp_path, {"Administrator": entry_value})

    assert plugin.run() == []


def test_account_name_is_not_resolved_as_a_file(tmp_path: Path) -> None:
    """The value is a sentence, so a name with a dot in it is not looked up on disk."""
    plugin = _user_list_plugin(tmp_path, {"j.doe": 0})

    finding = plugin.run()[0]
    resolved = WindowsResolver(plugin.filesystem).resolve(finding)

    assert finding.command == ""
    assert resolved.exists is None
    assert resolved.triage_notes == ""


def test_absent_user_list_reports_nothing(tmp_path: Path) -> None:
    """A host that never created the UserList key produces no finding."""
    plugin = make_plugin(HiddenLocalAccount, tmp_path)
    setup_keys(plugin, {})

    assert plugin.run() == []
