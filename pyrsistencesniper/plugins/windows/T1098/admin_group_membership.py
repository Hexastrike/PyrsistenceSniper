"""Detect anomalous membership of the local Administrators group (T1098)."""

from __future__ import annotations

import struct

from pyrsistencesniper.core.ledger import record_artifact_failure
from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.sam import (
    USERS_PATH,
    dword_at,
    hidden_account_names,
    relative_id,
    user_rid_nodes,
)

_ACCOUNT_KEY = r"SAM\Domains\Account"
_ADMINISTRATORS_KEY = r"SAM\Domains\Builtin\Aliases\00000220"
_ADMINISTRATORS_REPORT_KEY = rf"HKLM\{_ADMINISTRATORS_KEY}\C"
_LOCAL_GROUP_CONTAINERS = ("Aliases", "Groups")

# The alias C value opens with a fixed header whose offsets are relative to its
# end; only the member list is read here.
_ALIAS_HEADER_SIZE = 0x34
_ALIAS_MEMBER_OFFSET_FIELD = 0x28
_ALIAS_MEMBER_LENGTH_FIELD = 0x2C

# The user V value opens with a table of (offset, length) pairs relative to 0xCC;
# the account name is the second entry.
_V_DATA_BASE = 0xCC
_V_NAME_OFFSET_FIELD = 0x0C
_V_NAME_LENGTH_FIELD = 0x10

_SID_HEADER_SIZE = 8
_SID_SUBAUTHORITY_SIZE = 4
_SID_MAX_SUBAUTHORITIES = 15
# A machine SID is S-1-5-21 followed by three machine identifiers.
_MACHINE_SID_PREFIX = "S-1-5-21-"
_MACHINE_SID_SUBAUTHORITIES = 4
_MACHINE_SID_SIZE = _SID_HEADER_SIZE + (
    _MACHINE_SID_SUBAUTHORITIES * _SID_SUBAUTHORITY_SIZE
)


def _parse_sid(blob: bytes, offset: int) -> tuple[str, int] | None:
    """Render the binary SID at an offset and report where the next one starts."""
    if len(blob) < offset + _SID_HEADER_SIZE:
        return None
    revision = blob[offset]
    subauthority_count = blob[offset + 1]
    if subauthority_count == 0 or subauthority_count > _SID_MAX_SUBAUTHORITIES:
        return None
    end = offset + _SID_HEADER_SIZE + subauthority_count * _SID_SUBAUTHORITY_SIZE
    if len(blob) < end:
        return None
    authority = int.from_bytes(blob[offset + 2 : offset + _SID_HEADER_SIZE], "big")
    subauthorities = struct.unpack_from(
        f"<{subauthority_count}I", blob, offset + _SID_HEADER_SIZE
    )
    parts = "-".join(str(subauthority) for subauthority in subauthorities)
    return f"S-{revision}-{authority}-{parts}", end


# The value ends with the machine SID. Bytes there that spell another count of
# sub-authorities are refused: taken as the SID, they would make every member
# look foreign and the check return nothing.
def _machine_sid(account_value: object) -> str:
    """Return the machine SID an Account V value ends with, or empty without one."""
    if not isinstance(account_value, bytes) or len(account_value) < _MACHINE_SID_SIZE:
        return ""
    parsed = _parse_sid(account_value[-_MACHINE_SID_SIZE:], 0)
    if parsed is None:
        return ""
    sid, end = parsed
    fills_the_tail = end == _MACHINE_SID_SIZE
    return sid if fills_the_tail and sid.startswith(_MACHINE_SID_PREFIX) else ""


def _alias_member_sids(alias_value: object) -> tuple[list[str], bool]:
    """Return the member SIDs of an alias C value, and whether all of it was read."""
    if not isinstance(alias_value, bytes):
        return [], False
    member_offset = dword_at(alias_value, _ALIAS_MEMBER_OFFSET_FIELD)
    member_length = dword_at(alias_value, _ALIAS_MEMBER_LENGTH_FIELD)
    if member_offset is None or member_length is None:
        return [], False
    start = _ALIAS_HEADER_SIZE + member_offset
    members = alias_value[start : start + member_length]
    sids: list[str] = []
    position = 0
    while position < len(members):
        parsed = _parse_sid(members, position)
        if parsed is None:
            return sids, False
        sid, position = parsed
        sids.append(sid)
    return sids, len(members) == member_length


def _account_name(user_value: object) -> str:
    """Return the account name held in a SAM user V value, or empty without one."""
    if not isinstance(user_value, bytes):
        return ""
    name_offset = dword_at(user_value, _V_NAME_OFFSET_FIELD)
    name_length = dword_at(user_value, _V_NAME_LENGTH_FIELD)
    if name_offset is None or not name_length:
        return ""
    start = _V_DATA_BASE + name_offset
    return user_value[start : start + name_length].decode("utf-16-le", "replace")


def _domain_rid(sid: str, domain_sid: str) -> int | None:
    """Return the RID a SID carries within a domain, or None when it is foreign."""
    prefix = f"{domain_sid}-"
    if not sid.startswith(prefix):
        return None
    try:
        return int(sid[len(prefix) :])
    except ValueError:
        return None


@register_plugin
class AdministratorsGroupMembership(WindowsPlugin):
    """Reports Administrators members that are hidden or name nothing in the SAM."""

    definition = CheckDefinition(
        id="admin_group_membership",
        technique="Administrators Group Membership",
        mitre_id="T1098",
        description=(
            "Adding a SID to the Builtin\\Administrators alias grants administrator "
            "rights without touching any account's own SAM record. Membership alone is "
            "normal, so only a member hidden from the sign-in screen, or a SID naming "
            "no account or group in the SAM, appears here."
        ),
    )

    def run(self) -> list[Finding]:
        """Report the Administrators members a legitimate promotion cannot explain."""
        domain_sid = self._machine_domain_sid()
        if not domain_sid:
            return []

        account_names = self._local_account_names()
        group_ids = self._local_group_ids()
        hidden_names = hidden_account_names(self.context)

        findings: list[Finding] = []
        for member_sid in self._administrator_sids():
            rid = _domain_rid(member_sid, domain_sid)
            if rid is None:
                continue
            anomaly = self._anomaly(
                member_sid, rid, account_names, group_ids, hidden_names
            )
            if anomaly:
                findings.append(
                    self.make_finding(
                        path=_ADMINISTRATORS_REPORT_KEY,
                        value=anomaly,
                        access=AccessLevel.SYSTEM,
                        command="",
                    )
                )
        return findings

    @staticmethod
    def _anomaly(
        member_sid: str,
        rid: int,
        account_names: dict[int, str],
        group_ids: set[int],
        hidden_names: set[str],
    ) -> str:
        """Describe why a member is anomalous, or return empty for an ordinary one."""
        account_name = account_names.get(rid)
        if account_name is None:
            if rid in group_ids:
                return ""
            return (
                f"{member_sid} is a member of Administrators but names no "
                "account or group in the SAM"
            )
        if account_name.casefold() in hidden_names:
            return (
                f"{account_name} ({member_sid}) is a member of Administrators "
                "and is hidden from the sign-in screen"
            )
        return ""

    def _administrator_sids(self) -> list[str]:
        """Return the SIDs listed as members of the Builtin Administrators alias."""
        alias = self.context.machine_key("SAM", _ADMINISTRATORS_KEY)
        if alias is None:
            return []
        sids, complete = _alias_member_sids(alias.get("C"))
        if not complete:
            record_artifact_failure(
                self.definition.id,
                _ADMINISTRATORS_REPORT_KEY,
                f"member list could not be read past its first {len(sids)} SID(s)",
            )
        return sids

    def _machine_domain_sid(self) -> str:
        """Return the machine's own domain SID, stored at the end of the Account V."""
        account = self.context.machine_key("SAM", _ACCOUNT_KEY)
        if account is None:
            return ""
        domain_sid = _machine_sid(account.get("V"))
        if not domain_sid:
            record_artifact_failure(
                self.definition.id,
                rf"HKLM\{_ACCOUNT_KEY}\V",
                "value does not end with a machine SID, so no member was examined",
            )
        return domain_sid

    # An account whose name cannot be read still exists: it is kept under an
    # empty name and recorded, since it can no longer be matched as hidden.
    def _local_account_names(self) -> dict[int, str]:
        """Map each local account's RID to the name held in its SAM V value."""
        users = self.context.machine_key("SAM", USERS_PATH)
        if users is None:
            return {}
        names: dict[int, str] = {}
        for subkey_name, rid, user_node in user_rid_nodes(users):
            names[rid] = _account_name(user_node.get("V"))
            if not names[rid]:
                record_artifact_failure(
                    self.definition.id,
                    rf"HKLM\{USERS_PATH}\{subkey_name}\V",
                    "account name could not be read",
                )
        return names

    # A local group nested inside Administrators is ordinary and its RID is not
    # in the user list, so without these a custom group would be reported as a
    # member naming nothing.
    def _local_group_ids(self) -> set[int]:
        """Return the RIDs of the local groups and aliases the SAM defines."""
        group_ids: set[int] = set()
        for container in _LOCAL_GROUP_CONTAINERS:
            node = self.context.machine_key("SAM", rf"{_ACCOUNT_KEY}\{container}")
            if node is None:
                continue
            group_ids.update(
                rid
                for child_name, _child_node in node.children()
                if (rid := relative_id(child_name)) is not None
            )
        return group_ids
