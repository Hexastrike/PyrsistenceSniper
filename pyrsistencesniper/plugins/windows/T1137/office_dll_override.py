"""WwlibtDll and PPCoreTDLL: the DLL overrides Word and PowerPoint read at startup."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget
from pyrsistencesniper.windows.office import (
    CLICK_TO_RUN_MACHINE,
    MACHINE_OFFICE_ROOTS,
    USER_OFFICE_ROOT,
    application_keys,
)

_OVERRIDE_VALUE_BY_APPLICATION: dict[str, str] = {
    "Word": "WwlibtDll",
    "PowerPoint": "PPCoreTDLL",
}

_MACHINE_OFFICE_ROOT, _CLICK_TO_RUN_OFFICE_ROOT = MACHINE_OFFICE_ROOTS

_OFFICE_ROOTS: tuple[tuple[str, HiveScope, bool], ...] = (
    (rf"SOFTWARE\{_MACHINE_OFFICE_ROOT}", HiveScope.HKLM, True),
    (rf"SOFTWARE\{_CLICK_TO_RUN_OFFICE_ROOT}", HiveScope.HKLM, False),
    (
        rf"SOFTWARE\{CLICK_TO_RUN_MACHINE}\Software\Wow6432Node\{_MACHINE_OFFICE_ROOT}",
        HiveScope.HKLM,
        False,
    ),
    (USER_OFFICE_ROOT, HiveScope.HKU, False),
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
            RegistryTarget(
                path=application_key,
                values=value_name,
                scope=scope,
                include_wow64=include_wow64,
            )
            for office_root, scope, include_wow64 in _OFFICE_ROOTS
            for application, value_name in _OVERRIDE_VALUE_BY_APPLICATION.items()
            for application_key in application_keys(office_root, application)
        ),
    )
