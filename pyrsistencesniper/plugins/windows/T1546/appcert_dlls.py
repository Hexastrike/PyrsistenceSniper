"""AppCertDlls: the DLLs loaded into every process that creates another."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget


@register_plugin
class AppCertDlls(WindowsPlugin):
    """Reports every DLL registered under the Session Manager AppCertDlls key."""

    definition = CheckDefinition(
        id="appcert_dlls",
        technique="AppCert DLLs",
        mitre_id="T1546.009",
        description=(
            "AppCertDlls are loaded into every process that calls CreateProcess and "
            "the related Win32 process-creation APIs."
        ),
        targets=(
            RegistryTarget(
                path=r"SYSTEM\{controlset}\Control\Session Manager\AppCertDlls",
                scope=HiveScope.HKLM,
            ),
        ),
    )
