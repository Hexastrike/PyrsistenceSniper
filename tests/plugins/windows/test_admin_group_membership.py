"""Tests for the Administrators group membership check (T1098)."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel, CheckFailure, Finding
from pyrsistencesniper.plugins.windows.T1098.admin_group_membership import (
    AdministratorsGroupMembership,
)
from pyrsistencesniper.windows.registry import RegistryNode

from .conftest import make_node, make_plugin, setup_keys

_USER_LIST_KEY = (
    r"Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList"
)
_ACCOUNT_KEY = r"SAM\Domains\Account"
_USERS_KEY = r"SAM\Domains\Account\Users"
_ADMINISTRATORS_KEY = r"SAM\Domains\Builtin\Aliases\00000220"

_USER_RID = 1001
_GROUP_RID = 1002
_ORPHAN_RID = 4242

_ADMINISTRATORS_PATH = r"HKLM\SAM\SAM\Domains\Builtin\Aliases\00000220\C"
_USER_V_PATH = rf"HKLM\SAM\SAM\Domains\Account\Users\{_USER_RID:08X}\V"

_MACHINE_SID = "S-1-5-21-111-222-333"
_MACHINE_SUBAUTHORITIES = (21, 111, 222, 333)
_NO_ATTRIBUTE = (b"", 0)
_SECURITY_DESCRIPTOR = bytes.fromhex("01000480") + bytes(16)


def _sid_bytes(*subauthorities: int) -> bytes:
    """Build the binary form of an S-1-5 SID with these sub-authorities."""
    count = len(subauthorities)
    return (
        bytes([1, count])
        + (5).to_bytes(6, "big")
        + struct.pack(f"<{count}I", *subauthorities)
    )


def _machine_sid_bytes(relative_id: int) -> bytes:
    """Build the SID of one account of this machine's domain."""
    return _sid_bytes(*_MACHINE_SUBAUTHORITIES, relative_id)


def _attribute_table(*attributes: tuple[bytes, int]) -> bytes:
    """Lay out SAM attributes as Windows stores them: their entry table, then data."""
    entries = bytearray()
    data = bytearray()
    for attribute, qualifier in attributes:
        entries += struct.pack("<III", len(data), len(attribute), qualifier)
        data += attribute
    return bytes(entries + data)


def _account_value(domain_sid: bytes, oem_information: bytes = b"") -> bytes:
    """Build an Account V value: security descriptor, domain SID, OEM text, replica."""
    return _attribute_table(
        (_SECURITY_DESCRIPTOR, 0),
        (domain_sid, 0),
        (oem_information, 0),
        _NO_ATTRIBUTE,
    )


def _user_value(account_name: str) -> bytes:
    """Build a user V value: security descriptor, name, fifteen empty attributes."""
    name = (account_name.encode("utf-16-le"), 0)
    empty = [_NO_ATTRIBUTE] * 15
    return _attribute_table((_SECURITY_DESCRIPTOR, 0), name, *empty)


def _administrators_value(*member_sids: bytes) -> bytes:
    """Build the Administrators C value: its RID, then attributes ending in members."""
    name = ("Administrators".encode("utf-16-le"), 0)
    members = (b"".join(member_sids), len(member_sids))
    return (0x220).to_bytes(4, "little") + _attribute_table(
        (_SECURITY_DESCRIPTOR, 0), name, _NO_ATTRIBUTE, members
    )


def _users_node(accounts: dict[int, bytes]) -> RegistryNode:
    """Build the SAM Users key: one subkey per account named by its RID, and Names."""
    children = {
        f"{relative_id:08X}": make_node(values={"V": user_value})
        for relative_id, user_value in accounts.items()
    }
    children["Names"] = make_node()
    return make_node(children=children)


def _membership_keys(
    members: tuple[bytes, ...],
    accounts: dict[int, str],
    *,
    hidden: dict[str, object] | None = None,
) -> dict[str, object]:
    """Wire the SAM and SOFTWARE keys the Administrators membership check reads."""
    keys: dict[str, object] = {
        _ADMINISTRATORS_KEY: make_node(values={"C": _administrators_value(*members)}),
        _ACCOUNT_KEY: make_node(
            values={"V": _account_value(_sid_bytes(*_MACHINE_SUBAUTHORITIES))}
        ),
        _USERS_KEY: _users_node(
            {relative_id: _user_value(name) for relative_id, name in accounts.items()}
        ),
    }
    if hidden:
        keys[_USER_LIST_KEY] = make_node(values=hidden)
    return keys


def _scan(tmp_path: Path, keys: dict[str, object]) -> list[Finding]:
    """Run the check over hives answering only the given keys."""
    plugin = make_plugin(AdministratorsGroupMembership, tmp_path)
    setup_keys(plugin, keys)
    return plugin.run()


def _orphan_row(relative_id: int) -> str:
    """Build the value reported for a local member naming no account or group."""
    return (
        f"{_MACHINE_SID}-{relative_id} is a member of Administrators but names no "
        "account or group in the SAM"
    )


def _member_list_failure(sids_read: int) -> CheckFailure:
    """Build the failure recorded for a member list cut short after sids_read SIDs."""
    return CheckFailure(
        check_id="admin_group_membership",
        artifact=_ADMINISTRATORS_PATH,
        error=f"member list could not be read past its first {sids_read} SID(s)",
    )


def test_hidden_administrator_is_reported(tmp_path: Path) -> None:
    """An Administrators member the host hides from the sign-in screen is reported."""
    keys = _membership_keys(
        (_machine_sid_bytes(500), _machine_sid_bytes(_USER_RID)),
        {500: "Administrator", _USER_RID: "backdoor"},
        hidden={"backdoor": 0},
    )

    (finding,) = _scan(tmp_path, keys)

    assert finding.path == _ADMINISTRATORS_PATH
    assert finding.value == (
        f"backdoor ({_MACHINE_SID}-{_USER_RID}) is a member of Administrators "
        "and is hidden from the sign-in screen"
    )
    assert finding.access_gained is AccessLevel.SYSTEM
    assert finding.command == ""
    assert ledger.failures() == ()


def test_administrator_hidden_by_a_prefix_entry_is_reported(tmp_path: Path) -> None:
    """A UserList entry of 0x10000 named back hides the member named backdoor."""
    keys = _membership_keys(
        (_machine_sid_bytes(_USER_RID),),
        {_USER_RID: "backdoor"},
        hidden={"BACK": 0x00010000},
    )

    assert [finding.value for finding in _scan(tmp_path, keys)] == [
        f"backdoor ({_MACHINE_SID}-{_USER_RID}) is a member of Administrators "
        "and is hidden from the sign-in screen"
    ]


@pytest.mark.parametrize(
    ("account_name", "hidden"),
    [
        pytest.param("backdoor", {"back": 0x00020000}, id="hiword-2"),
        pytest.param("backdoor", {"back": 0}, id="exact-entry-of-a-prefix"),
        pytest.param("ss", {"ß": 0}, id="sharp-s"),
    ],
)
def test_administrator_no_entry_hides_yields_no_row(
    tmp_path: Path, account_name: str, hidden: dict[str, object]
) -> None:
    """A HIWORD of 2, an exact entry naming a prefix, or a ß entry hides no member."""
    keys = _membership_keys(
        (_machine_sid_bytes(_USER_RID),), {_USER_RID: account_name}, hidden=hidden
    )

    assert _scan(tmp_path, keys) == []


def test_visible_local_administrators_yield_no_row(tmp_path: Path) -> None:
    """Administrators members that are visible local accounts yield no row."""
    keys = _membership_keys(
        (_machine_sid_bytes(500), _machine_sid_bytes(_USER_RID)),
        {500: "Administrator", _USER_RID: "operator"},
    )

    assert _scan(tmp_path, keys) == []
    assert ledger.failures() == ()


def test_member_naming_no_account_is_reported(tmp_path: Path) -> None:
    """A local SID in Administrators that names nothing in the SAM is reported."""
    keys = _membership_keys(
        (_machine_sid_bytes(500), _machine_sid_bytes(_ORPHAN_RID)),
        {500: "Administrator"},
    )

    findings = _scan(tmp_path, keys)

    assert [finding.value for finding in findings] == [_orphan_row(_ORPHAN_RID)]


@pytest.mark.parametrize(
    "groups_key",
    [r"SAM\Domains\Account\Aliases", r"SAM\Domains\Account\Groups"],
    ids=["alias", "group"],
)
def test_member_naming_a_local_group_yields_no_row(
    tmp_path: Path, groups_key: str
) -> None:
    """A member naming one of the SAM's own groups or aliases yields no row."""
    keys = _membership_keys((_machine_sid_bytes(_GROUP_RID),), {500: "Administrator"})
    keys[groups_key] = make_node(children={f"{_GROUP_RID:08X}": make_node()})

    assert _scan(tmp_path, keys) == []


@pytest.mark.parametrize(
    "member_sid",
    [
        _sid_bytes(21, 999, 888, 777, 512),
        _sid_bytes(*_MACHINE_SUBAUTHORITIES, _ORPHAN_RID, 7),
    ],
    ids=["another domain", "longer than an account SID"],
)
def test_member_other_than_an_account_of_this_domain_is_left_out(
    tmp_path: Path, member_sid: bytes
) -> None:
    """A SID other than an account SID of the machine's domain is left out."""
    keys = _membership_keys((member_sid,), {500: "Administrator"})

    assert _scan(tmp_path, keys) == []
    assert ledger.failures() == ()


def test_absent_sam_yields_no_row_and_records_nothing(tmp_path: Path) -> None:
    """An image without a SAM hive produces no finding and has nothing to record."""
    assert _scan(tmp_path, {}) == []
    assert ledger.failures() == ()


def test_absent_administrators_alias_yields_no_row(tmp_path: Path) -> None:
    """A SAM without the Builtin Administrators alias key yields no row."""
    keys = _membership_keys((), {500: "Administrator"})
    del keys[_ADMINISTRATORS_KEY]

    assert _scan(tmp_path, keys) == []
    assert ledger.failures() == ()


def test_sam_without_a_users_key_reports_every_local_member(tmp_path: Path) -> None:
    """A SAM missing its Users key leaves every local member naming no account."""
    keys = _membership_keys(
        (_machine_sid_bytes(500), _machine_sid_bytes(_ORPHAN_RID)), {}
    )
    del keys[_USERS_KEY]

    findings = _scan(tmp_path, keys)

    assert [finding.value for finding in findings] == [
        _orphan_row(500),
        _orphan_row(_ORPHAN_RID),
    ]
    assert ledger.failures() == ()


def test_domain_sid_is_read_where_its_attribute_entry_points(tmp_path: Path) -> None:
    """OEM text stored after the domain SID leaves the SID and every member read."""
    keys = _membership_keys((_machine_sid_bytes(_ORPHAN_RID),), {500: "Administrator"})
    account_value = _account_value(
        _sid_bytes(*_MACHINE_SUBAUTHORITIES), "Contoso Ltd".encode("utf-16-le")
    )
    keys[_ACCOUNT_KEY] = make_node(values={"V": account_value})

    findings = _scan(tmp_path, keys)

    assert [finding.value for finding in findings] == [_orphan_row(_ORPHAN_RID)]
    assert ledger.failures() == ()


@pytest.mark.parametrize(
    "account_values",
    [
        {},
        {"V": _account_value(_sid_bytes(*_MACHINE_SUBAUTHORITIES) + bytes(4))},
        {"V": _account_value(_sid_bytes(*_MACHINE_SUBAUTHORITIES))[:-2]},
        {"V": _account_value(_sid_bytes(32))},
        {"V": _account_value(_sid_bytes(*_MACHINE_SUBAUTHORITIES[:-1]))},
    ],
    ids=[
        "missing",
        "SID shorter than its attribute",
        "attribute cut short",
        "Builtin domain SID",
        "three sub-authorities",
    ],
)
def test_unreadable_domain_sid_is_recorded_and_no_member_examined(
    tmp_path: Path, account_values: dict[str, object]
) -> None:
    """An Account V holding no exact machine SID is recorded and yields no row."""
    keys = _membership_keys(
        (_machine_sid_bytes(500), _machine_sid_bytes(_ORPHAN_RID)),
        {500: "Administrator"},
    )
    keys[_ACCOUNT_KEY] = make_node(values=account_values)

    assert _scan(tmp_path, keys) == []
    assert ledger.failures() == (
        CheckFailure(
            check_id="admin_group_membership",
            artifact=r"HKLM\SAM\SAM\Domains\Account\V",
            error="domain SID could not be read, so no member was examined",
        ),
    )


def test_member_sid_without_sub_authorities_leaves_the_rest_read(
    tmp_path: Path,
) -> None:
    """A member SID with no sub-authorities is valid, so the members after it count."""
    keys = _membership_keys(
        (_sid_bytes(), _machine_sid_bytes(_ORPHAN_RID)), {500: "Administrator"}
    )

    findings = _scan(tmp_path, keys)

    assert [finding.value for finding in findings] == [_orphan_row(_ORPHAN_RID)]
    assert ledger.failures() == ()


@pytest.mark.parametrize(
    "lost_bytes",
    [2, 24, 28],
    ids=["inside the sub-authorities", "inside a SID header", "at a SID boundary"],
)
def test_member_list_cut_short_keeps_what_was_read_and_is_recorded(
    tmp_path: Path, lost_bytes: int
) -> None:
    """A damaged member list costs the SIDs past the damage, and the ledger says so."""
    members = (_machine_sid_bytes(_ORPHAN_RID), _machine_sid_bytes(500))
    keys = _membership_keys(members, {500: "Administrator"})
    alias_value = _administrators_value(*members)[:-lost_bytes]
    keys[_ADMINISTRATORS_KEY] = make_node(values={"C": alias_value})

    findings = _scan(tmp_path, keys)

    assert [finding.value for finding in findings] == [_orphan_row(_ORPHAN_RID)]
    assert ledger.failures() == (_member_list_failure(1),)


def test_member_with_too_many_sub_authorities_ends_the_list_and_is_recorded(
    tmp_path: Path,
) -> None:
    """A member claiming sixteen sub-authorities ends the list, which is recorded."""
    members = (
        _machine_sid_bytes(_ORPHAN_RID),
        _sid_bytes(*range(16)),
        _machine_sid_bytes(500),
    )
    keys = _membership_keys(members, {500: "Administrator"})

    findings = _scan(tmp_path, keys)

    assert [finding.value for finding in findings] == [_orphan_row(_ORPHAN_RID)]
    assert ledger.failures() == (_member_list_failure(1),)


@pytest.mark.parametrize(
    "alias_values",
    [{}, {"C": _administrators_value(_machine_sid_bytes(_ORPHAN_RID))[:-2]}],
    ids=["C value missing", "only member cut short"],
)
def test_member_list_without_a_readable_sid_is_recorded_as_unread(
    tmp_path: Path, alias_values: dict[str, object]
) -> None:
    """An alias C value missing or cut inside its first SID is recorded as unread."""
    keys = _membership_keys((), {500: "Administrator"})
    keys[_ADMINISTRATORS_KEY] = make_node(values=alias_values)

    assert _scan(tmp_path, keys) == []
    assert ledger.failures() == (
        CheckFailure(
            check_id="admin_group_membership",
            artifact=_ADMINISTRATORS_PATH,
            error="member list could not be read",
        ),
    )


def test_account_with_an_unreadable_name_still_exists_and_is_recorded(
    tmp_path: Path,
) -> None:
    """A member whose V value holds no name still counts as an existing account."""
    keys = _membership_keys((_machine_sid_bytes(_USER_RID),), {})
    keys[_USERS_KEY] = _users_node({_USER_RID: bytes(8)})

    assert _scan(tmp_path, keys) == []
    assert ledger.failures() == (
        CheckFailure(
            check_id="admin_group_membership",
            artifact=_USER_V_PATH,
            error="account name could not be read",
        ),
    )


def test_account_name_cut_short_is_recorded_as_unreadable(tmp_path: Path) -> None:
    """A name running past the end of its V value is recorded as unreadable."""
    keys = _membership_keys(
        (_machine_sid_bytes(_USER_RID),), {}, hidden={"backdoor": 0}
    )
    keys[_USERS_KEY] = _users_node({_USER_RID: _user_value("backdoor")[:-2]})

    assert _scan(tmp_path, keys) == []
    assert ledger.failures() == (
        CheckFailure(
            check_id="admin_group_membership",
            artifact=_USER_V_PATH,
            error="account name could not be read",
        ),
    )


def test_unreadable_name_is_left_unmatched_by_an_empty_prefix_entry(
    tmp_path: Path,
) -> None:
    """A (Default) prefix entry leaves a member whose name is unreadable unreported."""
    keys = _membership_keys(
        (_machine_sid_bytes(_USER_RID),), {}, hidden={"": 0x00010000}
    )
    keys[_USERS_KEY] = _users_node({_USER_RID: bytes(8)})

    assert _scan(tmp_path, keys) == []
    assert ledger.failures() == (
        CheckFailure(
            check_id="admin_group_membership",
            artifact=_USER_V_PATH,
            error="account name could not be read",
        ),
    )
