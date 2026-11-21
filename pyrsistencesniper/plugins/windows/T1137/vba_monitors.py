"""Detect VBA monitor DLL hijack persistence (T1137)."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget

_VBA_CLSIDS: tuple[str, ...] = (
    "{13B4E945-2B11-4B60-94A9-B6CDE52F6F93}",
    "{0002E157-0000-0000-C000-000000000046}",
)

# Declared once per scope: a target covering both would report the per-user
# key under the machine spelling, SOFTWARE\Classes.
_CLASS_ROOTS: tuple[tuple[str, HiveScope], ...] = (
    (r"SOFTWARE\Classes", HiveScope.HKLM),
    (r"Software\Classes", HiveScope.HKU),
)


@register_plugin
class VbaMonitors(WindowsPlugin):
    """Reports the DLL each known VBA monitor CLSID registers, machine and user."""

    definition = CheckDefinition(
        id="vba_monitors",
        technique="VBA Monitor DLL Hijack",
        mitre_id="T1137",
        description=(
            "The InprocServer32 value of a known VBA monitor CLSID names a DLL loaded "
            "whenever VBA executes, so hijacking the COM registration runs code on "
            "every Office macro."
        ),
        targets=tuple(
            RegistryTarget(
                path=rf"{class_root}\CLSID\{clsid}\InprocServer32",
                values="(Default)",
                scope=scope,
            )
            for class_root, scope in _CLASS_ROOTS
            for clsid in _VBA_CLSIDS
        ),
    )
