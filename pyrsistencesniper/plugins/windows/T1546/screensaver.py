"""SCRNSAVE.EXE: the program each user's idle timeout starts as a screensaver."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget


@register_plugin
class Screensaver(WindowsPlugin):
    """Reports the screensaver each user's Desktop key or Desktop policy key names."""

    definition = CheckDefinition(
        id="screensaver",
        technique="Screensaver Hijack",
        mitre_id="T1546.002",
        description=(
            "The SCRNSAVE.EXE value names the screensaver binary, which runs as the "
            "user once the idle timeout expires."
        ),
        targets=(
            RegistryTarget(
                path=r"Control Panel\Desktop",
                values="SCRNSAVE.EXE",
                scope=HiveScope.HKU,
            ),
            RegistryTarget(
                path=r"Software\Policies\Microsoft\Windows\Control Panel\Desktop",
                values="SCRNSAVE.EXE",
                scope=HiveScope.HKU,
            ),
        ),
    )
