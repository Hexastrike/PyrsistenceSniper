"""Detection for DSRM Admin Logon Behavior."""

from __future__ import annotations

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin

_LSA_KEY = r"Control\Lsa"
_FLAG_NAME = "DsrmAdminLogonBehavior"
_LOGON_OUTSIDE_RESTORE_MODE: frozenset[int] = frozenset({1, 2})


# The flag is a DWORD, and only 1 and 2 let the account log on outside restore
# mode. Zero is the default behaviour and a value of another type does not set
# the flag, so neither is reported.
@register_plugin
class DsrmBackdoor(WindowsPlugin):
    """Reports DsrmAdminLogonBehavior when it is set to the integer 1 or 2."""

    definition = CheckDefinition(
        id="dsrm_backdoor",
        technique="DSRM Admin Logon Behavior",
        mitre_id="T1547.001",
        description=(
            "DsrmAdminLogonBehavior decides when the DSRM administrator of a domain "
            "controller may log on outside Directory Services Restore Mode. Value 1 "
            "allows it while the directory service is stopped and value 2 at any "
            "time and over the network, which makes the DSRM password a backdoor "
            "that survives domain password resets."
        ),
    )

    def run(self) -> list[Finding]:
        """Report the flag of the active control set when it widens DSRM logon."""
        lsa = self.context.control_set_key(_LSA_KEY)
        behavior = lsa.get(_FLAG_NAME) if lsa else None
        if not isinstance(behavior, int) or behavior not in _LOGON_OUTSIDE_RESTORE_MODE:
            return []
        return [
            self.make_finding(
                path=self.context.control_set_path(f"{_LSA_KEY}\\{_FLAG_NAME}"),
                value=str(behavior),
                access=AccessLevel.SYSTEM,
            )
        ]
