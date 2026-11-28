"""SAM and SpecialAccounts helpers shared by the account-persistence checks."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pyrsistencesniper.windows.registry import RegistryNode

if TYPE_CHECKING:
    from pyrsistencesniper.windows.context import WindowsContext

_SOFTWARE_HIVE = "SOFTWARE"

USERS_KEY = r"SAM\Domains\Account\Users"
USER_LIST_KEY = r"Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList"
USER_LIST_REPORT_KEY = rf"HKLM\{_SOFTWARE_HIVE}\{USER_LIST_KEY}"

_HIDE_BY_NAME = 0x00000000
_HIDE_BY_PREFIX = 0x00010000
_DWORD_SIZE = 4
_RID_KEY_NAME = re.compile(r"[0-9A-Fa-f]{8}")
_LAST_BMP_CODE_POINT = 0xFFFF


@dataclass(frozen=True, slots=True)
class HiddenAccountEntry:
    """A UserList entry hiding the account it names, or every name it prefixes."""

    name: str
    by_prefix: bool

    def hides(self, account_name: str) -> bool:
        """Return whether the entry hides a SAM name by one-to-one BMP upper case."""
        entry_name = _ordinal_upper(self.name)
        sam_name = _ordinal_upper(account_name)
        if self.by_prefix:
            return sam_name.startswith(entry_name)
        return sam_name == entry_name


def _ordinal_upper(text: str) -> str:
    """Upper-case each BMP character whose upper case maps one-to-one back to it."""
    return "".join(
        upper
        if ord(character) <= _LAST_BMP_CODE_POINT
        and len(upper := character.upper()) == 1
        and upper.lower() == character
        else character
        for character in text
    )


def dword_at(blob: bytes, offset: int) -> int | None:
    """Read a little-endian DWORD of a SAM structure, or None when it is too short."""
    end = offset + _DWORD_SIZE
    return None if len(blob) < end else int.from_bytes(blob[offset:end], "little")


def relative_id(subkey_name: str) -> int | None:
    """Return the RID a SAM subkey name spells in eight hex digits, or None."""
    return int(subkey_name, 16) if _RID_KEY_NAME.fullmatch(subkey_name) else None


def rid_subkeys(tree: RegistryNode) -> list[tuple[str, int, RegistryNode]]:
    """Return (subkey name, RID, node) for each subkey of a key named by a RID."""
    return [
        (subkey_name, rid, child_node)
        for subkey_name, child_node in tree.children()
        if (rid := relative_id(subkey_name)) is not None
    ]


def hidden_accounts(context: WindowsContext) -> list[HiddenAccountEntry]:
    """Return the UserList entries that hide accounts from the sign-in screen."""
    user_list = context.machine_key(_SOFTWARE_HIVE, USER_LIST_KEY)
    if user_list is None:
        return []
    entries: list[HiddenAccountEntry] = []
    for entry_name, entry_value in user_list.values():
        if entry_value == _HIDE_BY_PREFIX:
            entries.append(HiddenAccountEntry(entry_name, by_prefix=True))
        elif entry_name and entry_value == _HIDE_BY_NAME:
            entries.append(HiddenAccountEntry(entry_name, by_prefix=False))
    return entries
