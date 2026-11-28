"""Tests for the RID hijacking check on the SAM hive (T1098)."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel, CheckFailure, Finding
from pyrsistencesniper.plugins.windows.T1098.rid_hijacking import RidHijacking

from .conftest import make_node, make_plugin, setup_keys

_ACCOUNT_SUBKEY = "000003E9"
_F_VALUE_PATH = rf"HKLM\SAM\SAM\Domains\Account\Users\{_ACCOUNT_SUBKEY}\F"


def _f_value(relative_id: int) -> bytes:
    """Build an F value of the size Windows writes, holding a RID at offset 0x30."""
    f_value = bytearray(0x50)
    struct.pack_into("<I", f_value, 0x30, relative_id)
    return bytes(f_value)


def _scan(tmp_path: Path, accounts: dict[str, dict[str, object]]) -> list[Finding]:
    """Run the check over a SAM Users key holding the given account subkeys."""
    children = {
        subkey_name: make_node(values=values)
        for subkey_name, values in accounts.items()
    }
    plugin = make_plugin(RidHijacking, tmp_path)
    setup_keys(plugin, {r"SAM\Domains\Account\Users": make_node(children=children)})
    return plugin.run()


def test_f_value_rid_differing_from_the_subkey_is_reported(tmp_path: Path) -> None:
    """A subkey named 0x3E9 whose F value holds RID 500 is reported with both RIDs."""
    (finding,) = _scan(tmp_path, {_ACCOUNT_SUBKEY: {"F": _f_value(500)}})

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


def test_f_value_rid_matching_the_subkey_yields_no_row(tmp_path: Path) -> None:
    """An F value RID matching its subkey name yields no row and no failure."""
    assert _scan(tmp_path, {"000001F4": {"F": _f_value(500)}}) == []
    assert ledger.failures() == ()


def test_names_subkey_is_skipped_without_a_failure(tmp_path: Path) -> None:
    """The Names subkey is an index and has no RID to parse."""
    findings = _scan(tmp_path, {"Names": {}, _ACCOUNT_SUBKEY: {"F": _f_value(500)}})

    assert [finding.path for finding in findings] == [_F_VALUE_PATH]
    assert ledger.failures() == ()


@pytest.mark.parametrize(
    "account_values",
    [{"F": bytes(20)}, {"F": "not binary"}, {}],
    ids=["too short", "wrong type", "missing"],
)
def test_account_without_a_readable_rid_is_recorded_under_the_check(
    tmp_path: Path, account_values: dict[str, object]
) -> None:
    """An F value too short, of another type or missing is recorded, with no row."""
    assert _scan(tmp_path, {_ACCOUNT_SUBKEY: account_values}) == []
    assert ledger.failures() == (
        CheckFailure(
            check_id="rid_hijacking",
            artifact=_F_VALUE_PATH,
            error="value is missing or too short to hold the account's RID",
        ),
    )


def test_unreadable_account_leaves_the_other_accounts_checked(tmp_path: Path) -> None:
    """One damaged F value loses that account and leaves the hijacked one reported."""
    findings = _scan(
        tmp_path,
        {"000003E8": {"F": bytes(20)}, _ACCOUNT_SUBKEY: {"F": _f_value(500)}},
    )

    assert [finding.path for finding in findings] == [_F_VALUE_PATH]


def test_sam_without_a_users_key_yields_no_row(tmp_path: Path) -> None:
    """A SAM without the Users key yields no row and no failure."""
    plugin = make_plugin(RidHijacking, tmp_path)
    setup_keys(plugin, {})

    assert plugin.run() == []
    assert ledger.failures() == ()
