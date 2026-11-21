"""Shared SAM account helpers used by more than one account-persistence check."""

from __future__ import annotations

import logging
import struct
from typing import TYPE_CHECKING

from pyrsistencesniper.windows.registry import RegistryNode

if TYPE_CHECKING:
    from pyrsistencesniper.windows.context import WindowsContext

logger = logging.getLogger(__name__)

USERS_PATH = r"SAM\Domains\Account\Users"
USER_LIST_KEY = r"Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList"
USER_LIST_REPORT_KEY = rf"HKLM\SOFTWARE\{USER_LIST_KEY}"

_HIDDEN_FROM_SIGN_IN = 0
_DWORD_SIZE = 4


def dword_at(blob: bytes, offset: int) -> int | None:
    """Read a little-endian DWORD of a SAM structure, or None when it is too short."""
    if offset < 0 or len(blob) < offset + _DWORD_SIZE:
        return None
    value: int = struct.unpack_from("<I", blob, offset)[0]
    return value


def relative_id(subkey_name: str) -> int | None:
    """Return the RID a SAM user subkey name spells in hex, or None for another key."""
    try:
        return int(subkey_name, 16)
    except ValueError:
        return None


def user_rid_nodes(tree: RegistryNode) -> list[tuple[str, int, RegistryNode]]:
    """Return (subkey name, RID, node) for each user subkey of the Users key."""
    return [
        (subkey_name, rid, child_node)
        for subkey_name, child_node in tree.children()
        if (rid := relative_id(subkey_name)) is not None
    ]


def hides_account(entry_value: object) -> bool:
    """Report whether a UserList entry is the zero that hides the account."""
    # Any other setting leaves the account on the sign-in screen, so the
    # technique is not in use.
    return isinstance(entry_value, int) and entry_value == _HIDDEN_FROM_SIGN_IN


def hidden_accounts(context: WindowsContext) -> list[str]:
    """Return the accounts SpecialAccounts hides, named as the hive spells them."""
    user_list = context.machine_key("SOFTWARE", USER_LIST_KEY)
    if user_list is None:
        return []
    return [
        account_name
        for account_name, entry_value in user_list.values()
        if account_name and hides_account(entry_value)
    ]


def hidden_account_names(context: WindowsContext) -> set[str]:
    """Return the casefolded names SpecialAccounts hides from the sign-in screen."""
    # Casefolded for callers that match these against SAM account names,
    # which the UserList entry need not agree with on case.
    return {name.casefold() for name in hidden_accounts(context)}
