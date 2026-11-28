"""Office Test: the DLL the Special\\Perf key makes every Office application load."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget


@register_plugin
class OfficeTestDll(WindowsPlugin):
    """Reports every value of the Office Test\\Special\\Perf key, in both views."""

    definition = CheckDefinition(
        id="office_test_dll",
        technique="Office Test DLL",
        mitre_id="T1137.002",
        description=(
            "The undocumented Office Test\\Special\\Perf key names a DLL Office "
            "applications load at startup, and 32-bit Office reads the machine key's "
            "Wow6432Node copy. The key exists only where something other than Office "
            "created it."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Office Test\Special\Perf",
                scope=HiveScope.BOTH,
                include_wow64=True,
            ),
        ),
    )
