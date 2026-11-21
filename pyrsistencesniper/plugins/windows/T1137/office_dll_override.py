"""Detect Office internal DLL overrides: WwlibtDll and PPCoreTDLL (T1137)."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget
from pyrsistencesniper.windows.office import (
    MACHINE_OFFICE_ROOTS,
    USER_OFFICE_ROOT,
    application_keys,
)

# Each application reads only its own override value from its own key.
_OVERRIDES: tuple[tuple[str, str], ...] = (
    ("Word", "WwlibtDll"),
    ("PowerPoint", "PPCoreTDLL"),
)

_OFFICE_ROOTS: tuple[tuple[str, HiveScope], ...] = (
    *(
        (rf"SOFTWARE\{office_root}", HiveScope.HKLM)
        for office_root in MACHINE_OFFICE_ROOTS
    ),
    (USER_OFFICE_ROOT, HiveScope.HKU),
)


@register_plugin
class OfficeDllOverride(WindowsPlugin):
    """Reports the DLL a Word or PowerPoint key names in its override value."""

    definition = CheckDefinition(
        id="office_dll_override",
        technique="Office DLL Override",
        mitre_id="T1137",
        description=(
            "WwlibtDll (Word) and PPCoreTDLL (PowerPoint) are registry overrides "
            "naming a DLL the application loads when it starts. The per-user key needs "
            "no administrator rights."
        ),
        targets=tuple(
            RegistryTarget(path=application_key, values=value_name, scope=scope)
            for office_root, scope in _OFFICE_ROOTS
            for application, value_name in _OVERRIDES
            for application_key in application_keys(office_root, application)
        ),
    )
