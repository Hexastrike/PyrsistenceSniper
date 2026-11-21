"""Tests for the rid_hijacking check on the SAM hive (T1098)."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel, CheckFailure, Finding
from pyrsistencesniper.plugins.windows.T1098.rid_hijacking import RidHijacking

from .conftest import make_node, make_plugin, setup_keys

_USERS_KEY = r"SAM\Domains\Account\Users"
_F_VALUE_PATH = r"HKLM\SAM\Domains\Account\Users\000003E9\F"
_NO_RID = "value is missing or too short to hold the account's RID"


def _f_value(relative_id: int) -> bytes:
    """Build a SAM F value carrying the given RID at offset 0x30."""
    return b"\x00" * 0x30 + struct.pack("<I", relative_id) + b"\x00" * 20


def _scan(tmp_path: Path, accounts: dict[str, dict[str, object]]) -> list[Finding]:
    """Run the check over a SAM Users key holding the given account subkeys."""
    children = {
        subkey_name: make_node(name=subkey_name, values=values)
        for subkey_name, values in accounts.items()
    }
    plugin = make_plugin(RidHijacking, tmp_path)
    setup_keys(plugin, {_USERS_KEY: make_node(name="Users", children=children)})
    return plugin.run()


def test_f_value_rid_differing_from_the_subkey_is_reported(tmp_path: Path) -> None:
    """A subkey named 0x3E9 whose F value claims RID 500 is an admin in disguise."""
    (finding,) = _scan(tmp_path, {"000003E9": {"F": _f_value(500)}})

    assert finding.path == _F_VALUE_PATH
    assert finding.value == "RID mismatch: subkey=0x3E9 (1001), F value=0x1F4 (500)"
    assert finding.access_gained is AccessLevel.SYSTEM
    assert finding.command == ""


def test_mismatch_to_a_rid_other_than_the_administrator_is_reported(
    tmp_path: Path,
) -> None:
    """A mismatch to any RID is reported."""
    (finding,) = _scan(tmp_path, {"000003EA": {"F": _f_value(1001)}})

    assert finding.value == "RID mismatch: subkey=0x3EA (1002), F value=0x3E9 (1001)"


def test_f_value_rid_matching_the_subkey_is_not_reported(tmp_path: Path) -> None:
    """Every untampered account agrees with its own subkey name."""
    assert _scan(tmp_path, {"000001F4": {"F": _f_value(500)}}) == []
    assert ledger.failures() == ()


def test_names_subkey_is_no_account_and_costs_nothing(tmp_path: Path) -> None:
    """The Names subkey is an index and has no RID to parse."""
    findings = _scan(tmp_path, {"Names": {}, "000003E9": {"F": _f_value(500)}})

    assert [finding.path for finding in findings] == [_F_VALUE_PATH]
    assert ledger.failures() == ()


@pytest.mark.parametrize(
    "account_values",
    [{"F": b"\x00" * 20}, {"F": "not binary"}, {}],
    ids=["too short", "wrong type", "missing"],
)
def test_account_without_a_readable_rid_is_recorded_under_the_check(
    tmp_path: Path, account_values: dict[str, object]
) -> None:
    """An F value that holds no RID cannot be compared, and the ledger says so."""
    assert _scan(tmp_path, {"000003E9": account_values}) == []
    assert ledger.failures() == (
        CheckFailure(check_id="rid_hijacking", artifact=_F_VALUE_PATH, error=_NO_RID),
    )


def test_unreadable_account_does_not_cost_the_others(tmp_path: Path) -> None:
    """One damaged F value loses that account and leaves the hijacked one reported."""
    findings = _scan(
        tmp_path,
        {"000003E8": {"F": b"\x00" * 20}, "000003E9": {"F": _f_value(500)}},
    )

    assert [finding.path for finding in findings] == [_F_VALUE_PATH]
