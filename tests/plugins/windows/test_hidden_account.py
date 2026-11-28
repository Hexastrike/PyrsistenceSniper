"""Tests for the hidden_account check (T1564.002)."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pyregf
import pytest
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1564.hidden_account import HiddenLocalAccount
from pyrsistencesniper.windows.resolver import WindowsResolver

from .conftest import make_node, make_plugin, setup_keys, stored_data

if TYPE_CHECKING:
    from pathlib import Path

_USER_LIST_KEY = (
    r"Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList"
)
_USER_LIST_REPORT_KEY = rf"HKLM\SOFTWARE\{_USER_LIST_KEY}"


def _user_list_plugin(tmp_path: Path, entries: dict[str, object]) -> HiddenLocalAccount:
    """Build the check with the UserList key holding the given entries."""
    plugin = make_plugin(HiddenLocalAccount, tmp_path)
    setup_keys(plugin, {_USER_LIST_KEY: make_node(values=entries)})
    return plugin


def test_only_the_hidden_entries_are_reported(tmp_path: Path) -> None:
    """A zero hides its account and is reported; a one leaves its account shown."""
    plugin = _user_list_plugin(tmp_path, {"Administrator": 1, "backdoor": 0})

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            rf"{_USER_LIST_REPORT_KEY}\backdoor",
            "backdoor is hidden from the sign-in screen",
            AccessLevel.SYSTEM,
        )
    ]


def test_prefix_entry_is_reported_for_the_accounts_it_starts(tmp_path: Path) -> None:
    """A 0x10000 entry hides every account starting with its name, like backdoor."""
    plugin = _user_list_plugin(tmp_path, {"back": 0x00010000})

    assert [(finding.path, finding.value) for finding in plugin.run()] == [
        (
            rf"{_USER_LIST_REPORT_KEY}\back",
            "back* (accounts starting with back) are hidden from the sign-in screen",
        )
    ]


def test_unnamed_prefix_entry_is_reported_as_hiding_every_account(
    tmp_path: Path,
) -> None:
    """A 0x10000 (Default) value prefixes every name, so every account is hidden."""
    plugin = _user_list_plugin(tmp_path, {"": 0x00010000})

    assert [(finding.path, finding.value) for finding in plugin.run()] == [
        (
            rf"{_USER_LIST_REPORT_KEY}\(Default)",
            "Every account is hidden from the sign-in screen",
        )
    ]


@pytest.mark.parametrize(
    "entry_value",
    [
        1,
        "0",
        b"\x00\x00\x00\x00",
        0x00020000,
        stored_data(pyregf.value_types.INTEGER_64BIT_LITTLE_ENDIAN, bytes(8)),
        stored_data(pyregf.value_types.INTEGER_32BIT_BIG_ENDIAN, bytes(4)),
    ],
    ids=[
        "visible",
        "zero-as-text",
        "zero-as-binary",
        "hiword-2",
        "zero-as-qword",
        "zero-as-big-endian-dword",
    ],
)
def test_entry_other_than_a_zero_dword_yields_no_row(
    tmp_path: Path, entry_value: object
) -> None:
    """An entry of one or 0x20000, or a zero of another type, hides no account."""
    plugin = _user_list_plugin(tmp_path, {"Administrator": entry_value})

    assert plugin.run() == []


def test_account_name_with_a_dot_is_left_unresolved(tmp_path: Path) -> None:
    """The row carries no command line, so resolution looks up no file for j.doe."""
    plugin = _user_list_plugin(tmp_path, {"j.doe": 0})

    finding = plugin.run()[0]
    resolved = WindowsResolver(plugin.filesystem).resolve(finding)

    assert finding.command == ""
    assert resolved.exists is None
    assert resolved.triage_notes == ""


def test_image_without_a_user_list_key_yields_no_row(tmp_path: Path) -> None:
    """A SOFTWARE hive lacking the UserList key yields no row."""
    plugin = make_plugin(HiddenLocalAccount, tmp_path)
    setup_keys(plugin, {})

    assert plugin.run() == []
