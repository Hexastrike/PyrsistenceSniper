"""Detect VBA monitor DLL hijack persistence (T1137)."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget

_VBA_MONITOR_CLSIDS: tuple[str, ...] = (
    "{13B4E945-2B11-4B60-94A9-B6CDE52F6F93}",
    "{0002E157-0000-0000-C000-000000000046}",
)
_CLASSES_KEY_BY_SCOPE: tuple[tuple[HiveScope, str], ...] = (
    (HiveScope.HKLM, r"SOFTWARE\Classes"),
    (HiveScope.HKU, r"Software\Classes"),
)


@register_plugin
class VbaMonitors(WindowsPlugin):
    """Reports the DLL of each VBA monitor CLSID, machine and user, in both views."""

    definition = CheckDefinition(
        id="vba_monitors",
        technique="VBA Monitor DLL Hijack",
        mitre_id="T1137",
        description=(
            "The InprocServer32 value of a known VBA monitor CLSID names a DLL loaded "
            "whenever VBA executes, so hijacking the COM registration runs code on "
            "every Office macro. 32-bit Office reads the Wow6432Node registration."
        ),
        targets=tuple(
            RegistryTarget(
                path=rf"{classes_key}\CLSID\{clsid}\InprocServer32",
                values="(Default)",
                scope=scope,
                include_wow64=True,
            )
            for scope, classes_key in _CLASSES_KEY_BY_SCOPE
            for clsid in _VBA_MONITOR_CLSIDS
        ),
    )
