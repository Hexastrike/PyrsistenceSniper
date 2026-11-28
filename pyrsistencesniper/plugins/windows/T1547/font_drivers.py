"""Detection for the DLLs the Font Drivers key registers."""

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
            "The Font Drivers key names kernel font driver DLLs that win32k loaded at "
            "boot on older Windows. Windows 10 1709 and later ship no ATMFD.DLL. On "
            "build 26100 no component reads the key, so an entry there is a leftover "
            "or a planted value."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers",
                scope=HiveScope.HKLM,
            ),
        ),
    )
