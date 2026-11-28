"""Check for local accounts hidden from the sign-in screen (T1564.002)."""

from __future__ import annotations

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.sam import (
    USER_LIST_REPORT_KEY,
    HiddenAccountEntry,
    hidden_accounts,
)


@register_plugin
class HiddenLocalAccount(WindowsPlugin):
    """Reports each account a SpecialAccounts UserList entry hides from sign-in."""

    definition = CheckDefinition(
        id="hidden_account",
        technique="Hidden Local Account",
        mitre_id="T1564.002",
        description=(
            "A SpecialAccounts\\UserList DWORD of 0 removes the account it names, "
            "and one of 0x10000 every account whose name starts with it, from the "
            "sign-in screen and from the account lists of Settings and Control "
            "Panel. Windows creates no such value by default, so each one was set "
            "to keep accounts out of sight, as attackers do for the backdoor "
            "accounts they add."
        ),
    )

    def run(self) -> list[Finding]:
        """Report each hiding entry as a sentence, with no command line to resolve."""
        return [
            self.make_finding(
                path=f"{USER_LIST_REPORT_KEY}\\{entry.name or '(Default)'}",
                value=_hidden_accounts_sentence(entry),
                access=AccessLevel.SYSTEM,
                command="",
            )
            for entry in hidden_accounts(self.context)
        ]


def _hidden_accounts_sentence(entry: HiddenAccountEntry) -> str:
    """Name the accounts a UserList entry hides from the sign-in screen."""
    if not entry.by_prefix:
        return f"{entry.name} is hidden from the sign-in screen"
    if not entry.name:
        return "Every account is hidden from the sign-in screen"
    return (
        f"{entry.name}* (accounts starting with {entry.name}) are hidden "
        "from the sign-in screen"
    )
