"""The COM DLLs registered under the ClickToRun Office 16.0 Common\\AI key."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget
from pyrsistencesniper.windows.office import CLICK_TO_RUN_MACHINE


@register_plugin
class OfficeAiHijack(WindowsPlugin):
    """Reports every value of the ClickToRun Office 16.0 Common\\AI key."""

    definition = CheckDefinition(
        id="office_ai_hijack",
        technique="Office AI Add-in Hijack",
        mitre_id="T1137.006",
        description=(
            "Values under the ClickToRun Common\\AI key register the COM DLLs Office "
            "loads when its AI features are invoked."
        ),
        targets=(
            RegistryTarget(
                path=(
                    rf"SOFTWARE\{CLICK_TO_RUN_MACHINE}"
                    r"\Software\Microsoft\Office\16.0\Common\AI"
                ),
                scope=HiveScope.HKLM,
            ),
        ),
    )
