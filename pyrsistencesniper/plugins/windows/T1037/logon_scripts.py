"""Detect user logon script persistence via UserInitMprLogonScript (T1037.001)."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget


@register_plugin
class LogonScripts(WindowsPlugin):
    """Reports the UserInitMprLogonScript value of each user's Environment key."""

    definition = CheckDefinition(
        id="logon_scripts",
        technique="Logon Scripts (UserInitMprLogonScript)",
        mitre_id="T1037.001",
        description=(
            "UserInitMprLogonScript in a user's Environment key runs a "
            "script at logon, before the desktop loads, in that user's own "
            "context."
        ),
        targets=(
            RegistryTarget(
                path="Environment",
                values="UserInitMprLogonScript",
                scope=HiveScope.HKU,
            ),
        ),
    )
