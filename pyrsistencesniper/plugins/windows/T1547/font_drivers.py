"""Detection for Font Drivers."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget


@register_plugin
class FontDrivers(WindowsPlugin):
    """Reports every DLL registered under the Font Drivers key."""

    definition = CheckDefinition(
        id="font_drivers",
        technique="Font Drivers",
        mitre_id="T1547",
        description=(
            "The Font Drivers key names DLLs the font subsystem loads at boot. It is a "
            "legacy mechanism that still works on modern Windows."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers",
                scope=HiveScope.HKLM,
            ),
        ),
    )
