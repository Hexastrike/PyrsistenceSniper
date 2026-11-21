"""Check for local accounts hidden from the sign-in screen (T1564.002)."""

from __future__ import annotations

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.sam import USER_LIST_REPORT_KEY, hidden_accounts


@register_plugin
class HiddenLocalAccount(WindowsPlugin):
    """Reports each account a SpecialAccounts UserList entry hides from sign-in."""

    definition = CheckDefinition(
        id="hidden_account",
        technique="Hidden Local Account",
        mitre_id="T1564.002",
        description=(
            "A SpecialAccounts\\UserList entry set to 0 removes the named "
            "account from the sign-in screen and from the Settings user list. "
            "Windows creates no entry here by default, so a zero is a "
            "deliberate decision to keep an account out of sight and is the "
            "standard companion to a backdoor local account."
        ),
    )

    # The value is a sentence about an account. Parsed as a command line, an
    # account name with a dot would be looked up as a file.
    def run(self) -> list[Finding]:
        """Report every account SpecialAccounts hides from the sign-in screen."""
        return [
            self.make_finding(
                path=f"{USER_LIST_REPORT_KEY}\\{account_name}",
                value=f"{account_name} is hidden from the sign-in screen",
                access=AccessLevel.SYSTEM,
                command="",
            )
            for account_name in hidden_accounts(self.context)
        ]
