"""Detect hidden or orphaned members of the local Administrators group (T1098)."""

from __future__ import annotations

import re
import struct

from pyrsistencesniper.core.ledger import record_artifact_failure
from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.sam import (
    USERS_KEY,
    HiddenAccountEntry,
    hidden_accounts,
    rid_subkeys,
)

_ACCOUNT_KEY = r"SAM\Domains\Account"
_ADMINISTRATORS_KEY = r"SAM\Domains\Builtin\Aliases\00000220"
_ADMINISTRATORS_C_REPORT_PATH = rf"HKLM\SAM\{_ADMINISTRATORS_KEY}\C"

_ATTRIBUTE_SPAN = struct.Struct("<II")
_ACCOUNT_V_SID_ENTRY = 0x0C
_ACCOUNT_V_DATA_START = 0x30
_USER_V_NAME_ENTRY = 0x0C
_USER_V_DATA_START = 0xCC
_ALIAS_C_MEMBERS_ENTRY = 0x28
_ALIAS_C_DATA_START = 0x34

_SID_HEADER = struct.Struct("<BB6s")
_SID_MAX_SUBAUTHORITIES = 15
_MACHINE_SID = re.compile(r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+")


def _attribute_data(value: object, entry: int, data_start: int) -> tuple[bytes, bool]:
    """Return the data a SAM attribute entry names, and whether all of it is there."""
    if not isinstance(value, bytes) or len(value) < entry + _ATTRIBUTE_SPAN.size:
        return b"", False
    offset, length = _ATTRIBUTE_SPAN.unpack_from(value, entry)
    start = data_start + offset
    data = value[start : start + length]
    return data, len(data) == length


def _parse_sid(blob: bytes, offset: int) -> tuple[str, int] | None:
    """Render the binary SID at an offset with where it ends, None when malformed."""
    if len(blob) < offset + _SID_HEADER.size:
        return None
    revision, subauthority_count, authority = _SID_HEADER.unpack_from(blob, offset)
    if subauthority_count > _SID_MAX_SUBAUTHORITIES:
        return None
    start = offset + _SID_HEADER.size
    subauthority_format = f"<{subauthority_count}I"
    end = start + struct.calcsize(subauthority_format)
    if len(blob) < end:
        return None
    subauthorities = struct.unpack_from(subauthority_format, blob, start)
    parts = (revision, int.from_bytes(authority, "big"), *subauthorities)
    return "-".join(["S", *map(str, parts)]), end


def _domain_sid(account_value: object) -> str:
    """Return the machine SID filling an Account V's SID attribute, or empty."""
    sid_data, complete = _attribute_data(
        account_value, _ACCOUNT_V_SID_ENTRY, _ACCOUNT_V_DATA_START
    )
    parsed = _parse_sid(sid_data, 0) if complete else None
    if parsed is None:
        return ""
    sid, end = parsed
    return sid if end == len(sid_data) and _MACHINE_SID.fullmatch(sid) else ""


def _alias_member_sids(alias_value: object) -> tuple[list[str], bool]:
    """Return the member SIDs of an alias C value, and whether all of it was read."""
    members, complete = _attribute_data(
        alias_value, _ALIAS_C_MEMBERS_ENTRY, _ALIAS_C_DATA_START
    )
    sids: list[str] = []
    position = 0
    while position < len(members):
        parsed = _parse_sid(members, position)
        if parsed is None:
            return sids, False
        sid, position = parsed
        sids.append(sid)
    return sids, complete


def _account_name(user_value: object) -> str:
    """Return the account name a user V value holds, or empty without a whole one."""
    name, complete = _attribute_data(user_value, _USER_V_NAME_ENTRY, _USER_V_DATA_START)
    return name.decode("utf-16-le", "replace") if complete else ""


def _domain_rid(sid: str, domain_sid: str) -> int | None:
    """Return the RID of an account SID of the domain, or None for any other SID."""
    domain, _, rid = sid.rpartition("-")
    return int(rid) if domain == domain_sid else None


def _anomaly(
    member_sid: str,
    rid: int,
    account_names: dict[int, str],
    group_ids: set[int],
    hidden_entries: list[HiddenAccountEntry],
) -> str:
    """Describe a hidden member or one naming no account or group, else return empty."""
    account_name = account_names.get(rid)
    if account_name and any(entry.hides(account_name) for entry in hidden_entries):
        return (
            f"{account_name} ({member_sid}) is a member of Administrators "
            "and is hidden from the sign-in screen"
        )
    if account_name is None and rid not in group_ids:
        return (
            f"{member_sid} is a member of Administrators but names no "
            "account or group in the SAM"
        )
    return ""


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
        """Report each member of the machine's domain hidden or naming nothing."""
        domain_sid = self._machine_domain_sid()
        if not domain_sid:
            return []

        account_names = self._local_account_names()
        group_ids = self._local_group_ids()
        hidden_entries = hidden_accounts(self.context)

        anomalies = (
            _anomaly(member_sid, rid, account_names, group_ids, hidden_entries)
            for member_sid in self._administrator_sids()
            if (rid := _domain_rid(member_sid, domain_sid)) is not None
        )
        return [
            self.make_finding(
                path=_ADMINISTRATORS_C_REPORT_PATH,
                value=anomaly,
                access=AccessLevel.SYSTEM,
                command="",
            )
            for anomaly in anomalies
            if anomaly
        ]

    def _administrator_sids(self) -> list[str]:
        """Return the Administrators members, recording a list missing or cut short."""
        alias = self.context.machine_key("SAM", _ADMINISTRATORS_KEY)
        if alias is None:
            return []
        sids, complete = _alias_member_sids(alias.get("C"))
        if complete:
            return sids
        reason = "member list could not be read"
        if sids:
            reason = f"{reason} past its first {len(sids)} SID(s)"
        record_artifact_failure(
            self.definition.id, _ADMINISTRATORS_C_REPORT_PATH, reason
        )
        return sids

    def _machine_domain_sid(self) -> str:
        """Return the machine's domain SID, recording an Account V that holds none."""
        account = self.context.machine_key("SAM", _ACCOUNT_KEY)
        if account is None:
            return ""
        domain_sid = _domain_sid(account.get("V"))
        if not domain_sid:
            record_artifact_failure(
                self.definition.id,
                rf"HKLM\SAM\{_ACCOUNT_KEY}\V",
                "domain SID could not be read, so no member was examined",
            )
        return domain_sid

    def _local_account_names(self) -> dict[int, str]:
        """Map each account's RID to its SAM name, empty and recorded if unreadable."""
        users = self.context.machine_key("SAM", USERS_KEY)
        if users is None:
            return {}
        names: dict[int, str] = {}
        for subkey_name, rid, user_node in rid_subkeys(users):
            names[rid] = _account_name(user_node.get("V"))
            if not names[rid]:
                record_artifact_failure(
                    self.definition.id,
                    rf"HKLM\SAM\{USERS_KEY}\{subkey_name}\V",
                    "account name could not be read",
                )
        return names

    def _local_group_ids(self) -> set[int]:
        """Return the RIDs of the local groups and aliases the SAM defines."""
        group_ids: set[int] = set()
        for key_path in (rf"{_ACCOUNT_KEY}\Aliases", rf"{_ACCOUNT_KEY}\Groups"):
            groups = self.context.machine_key("SAM", key_path)
            if groups is None:
                continue
            group_ids.update(rid for _, rid, _ in rid_subkeys(groups))
        return group_ids
