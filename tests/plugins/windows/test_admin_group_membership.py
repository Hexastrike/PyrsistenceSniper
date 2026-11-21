"""Tests for the admin_group_membership check: Administrators members (T1098)."""

from __future__ import annotations

import struct
from pathlib import Path

from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel, CheckFailure, Finding
from pyrsistencesniper.plugins.windows.T1098.admin_group_membership import (
    AdministratorsGroupMembership,
)

from .conftest import make_node, make_plugin, setup_keys

_USER_LIST_KEY = (
    r"Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList"
)
_ADMINISTRATORS_KEY = r"SAM\Domains\Builtin\Aliases\00000220"
_ADMINISTRATORS_VALUE = rf"HKLM\{_ADMINISTRATORS_KEY}\C"
_ACCOUNT_KEY = r"SAM\Domains\Account"
_USERS_KEY = r"SAM\Domains\Account\Users"
_LOCAL_ALIASES_KEY = r"SAM\Domains\Account\Aliases"
_MACHINE_SID = "S-1-5-21-111-222-333"

_ALIAS_HEADER_SIZE = 0x34
_V_HEADER_SIZE = 0xCC


def _sid_bytes(*subauthorities: int) -> bytes:
    """Build the binary SID the SAM stores for an S-1-5 identifier."""
    return (
        bytes([1, len(subauthorities)])
        + (5).to_bytes(6, "big")
        + b"".join(struct.pack("<I", subauthority) for subauthority in subauthorities)
    )


def _machine_sid_bytes(relative_id: int | None = None) -> bytes:
    """Build a SID in this machine's own domain, optionally naming one account."""
    if relative_id is None:
        return _sid_bytes(21, 111, 222, 333)
    return _sid_bytes(21, 111, 222, 333, relative_id)


def _alias_value(*member_sids: bytes) -> bytes:
    """Build an alias C value whose member list holds the given SIDs."""
    members = b"".join(member_sids)
    header = bytearray(_ALIAS_HEADER_SIZE)
    struct.pack_into("<I", header, 0x28, 0)
    struct.pack_into("<I", header, 0x2C, len(members))
    struct.pack_into("<I", header, 0x30, len(member_sids))
    return bytes(header) + members


def _user_value(account_name: str) -> bytes:
    """Build a SAM user V value carrying the given account name."""
    encoded = account_name.encode("utf-16-le")
    header = bytearray(_V_HEADER_SIZE)
    struct.pack_into("<I", header, 0x0C, 0)
    struct.pack_into("<I", header, 0x10, len(encoded))
    return bytes(header) + encoded


def _users_node(accounts: dict[int, bytes]) -> object:
    """Build the SAM Users key holding one subkey per account, named by RID."""
    children = {
        f"{relative_id:08X}": make_node(
            name=f"{relative_id:08X}", values={"V": user_value}
        )
        for relative_id, user_value in accounts.items()
    }
    children["Names"] = make_node(name="Names")
    return make_node(name="Users", children=children)


def _membership_keys(
    members: tuple[bytes, ...],
    accounts: dict[int, str],
    *,
    hidden: dict[str, int] | None = None,
    group_ids: tuple[int, ...] = (),
) -> dict[str, object]:
    """Wire the SAM and SOFTWARE keys the Administrators membership check reads."""
    keys: dict[str, object] = {
        _ADMINISTRATORS_KEY: make_node(values={"C": _alias_value(*members)}),
        _ACCOUNT_KEY: make_node(values={"V": bytes(40) + _machine_sid_bytes()}),
        _USERS_KEY: _users_node(
            {relative_id: _user_value(name) for relative_id, name in accounts.items()}
        ),
    }
    if group_ids:
        keys[_LOCAL_ALIASES_KEY] = make_node(
            children={
                f"{group_id:08X}": make_node(name=f"{group_id:08X}")
                for group_id in group_ids
            }
        )
    if hidden:
        keys[_USER_LIST_KEY] = make_node(name="UserList", values=dict(hidden))
    return keys


def _scan(tmp_path: Path, keys: dict[str, object]) -> list[Finding]:
    """Run the check over hives answering only the given keys."""
    plugin = make_plugin(AdministratorsGroupMembership, tmp_path)
    setup_keys(plugin, keys)
    return plugin.run()


def test_hidden_administrator_is_reported(tmp_path: Path) -> None:
    """An Administrators member the host hides from the sign-in screen is reported."""
    keys = _membership_keys(
        (_machine_sid_bytes(500), _machine_sid_bytes(1001)),
        {500: "Administrator", 1001: "backdoor"},
        hidden={"backdoor": 0},
    )

    (finding,) = _scan(tmp_path, keys)

    assert finding.path == _ADMINISTRATORS_VALUE
    assert finding.value == (
        f"backdoor ({_MACHINE_SID}-1001) is a member of Administrators "
        "and is hidden from the sign-in screen"
    )
    assert finding.access_gained is AccessLevel.SYSTEM
    assert finding.command == ""
    assert ledger.failures() == ()


def test_ordinary_administrators_stay_quiet(tmp_path: Path) -> None:
    """Members that are visible local accounts are legitimate and stay quiet."""
    keys = _membership_keys(
        (_machine_sid_bytes(500), _machine_sid_bytes(1001)),
        {500: "Administrator", 1001: "operator"},
    )

    assert _scan(tmp_path, keys) == []


def test_member_naming_no_account_is_reported(tmp_path: Path) -> None:
    """A local SID in Administrators that names nothing in the SAM is reported."""
    keys = _membership_keys(
        (_machine_sid_bytes(500), _machine_sid_bytes(4242)), {500: "Administrator"}
    )

    findings = _scan(tmp_path, keys)

    assert [finding.value for finding in findings] == [
        f"{_MACHINE_SID}-4242 is a member of Administrators but names no "
        "account or group in the SAM"
    ]


def test_nested_local_group_stays_quiet(tmp_path: Path) -> None:
    """A local group nested in Administrators is ordinary and is not reported."""
    keys = _membership_keys(
        (_machine_sid_bytes(1002),), {500: "Administrator"}, group_ids=(1002,)
    )

    assert _scan(tmp_path, keys) == []


def test_member_from_another_domain_is_not_evaluated(tmp_path: Path) -> None:
    """A SID outside the machine's own domain is a domain principal and stays quiet."""
    keys = _membership_keys(
        (_sid_bytes(21, 999, 888, 777, 512),), {500: "Administrator"}
    )

    assert _scan(tmp_path, keys) == []
    assert ledger.failures() == ()


def test_absent_sam_reports_nothing(tmp_path: Path) -> None:
    """An image without a SAM hive produces no finding and has nothing to record."""
    assert _scan(tmp_path, {}) == []
    assert ledger.failures() == ()


def test_account_value_ending_with_another_sid_shape_is_recorded(
    tmp_path: Path,
) -> None:
    """A tail with a sub-authority count other than four is recorded as a failure."""
    keys = _membership_keys(
        (_machine_sid_bytes(500), _machine_sid_bytes(4242)), {500: "Administrator"}
    )
    short_sid_then_padding = _sid_bytes(21, 111, 222) + bytes(4)
    keys[_ACCOUNT_KEY] = make_node(values={"V": bytes(40) + short_sid_then_padding})

    assert _scan(tmp_path, keys) == []
    assert ledger.failures() == (
        CheckFailure(
            check_id="admin_group_membership",
            artifact=r"HKLM\SAM\Domains\Account\V",
            error="value does not end with a machine SID, so no member was examined",
        ),
    )


def test_member_list_cut_short_keeps_what_was_read_and_is_recorded(
    tmp_path: Path,
) -> None:
    """A damaged member list costs the SIDs past the damage, and the ledger says so."""
    keys = _membership_keys(
        (_machine_sid_bytes(4242), _machine_sid_bytes(500)), {500: "Administrator"}
    )
    whole_value = _alias_value(_machine_sid_bytes(4242), _machine_sid_bytes(500))
    keys[_ADMINISTRATORS_KEY] = make_node(values={"C": whole_value[:-2]})

    findings = _scan(tmp_path, keys)

    assert [finding.value for finding in findings] == [
        f"{_MACHINE_SID}-4242 is a member of Administrators but names no "
        "account or group in the SAM"
    ]
    assert ledger.failures() == (
        CheckFailure(
            check_id="admin_group_membership",
            artifact=_ADMINISTRATORS_VALUE,
            error="member list could not be read past its first 1 SID(s)",
        ),
    )


def test_account_with_an_unreadable_name_still_exists_and_is_recorded(
    tmp_path: Path,
) -> None:
    """A member whose V value holds no name still counts as an existing account."""
    keys = _membership_keys((_machine_sid_bytes(1001),), {})
    keys[_USERS_KEY] = _users_node({1001: b"\x00" * 8})

    assert _scan(tmp_path, keys) == []
    assert ledger.failures() == (
        CheckFailure(
            check_id="admin_group_membership",
            artifact=r"HKLM\SAM\Domains\Account\Users\000003E9\V",
            error="account name could not be read",
        ),
    )
