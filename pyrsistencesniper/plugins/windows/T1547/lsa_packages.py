"""Detections for the LSA package registrations and protection flags."""

from __future__ import annotations

from dataclasses import replace
from typing import ClassVar

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget
from pyrsistencesniper.windows.paths import library_path, system32_library_file

_LSA_KEY = r"Control\Lsa"
_ACTIVE_LSA_KEY = rf"SYSTEM\{{controlset}}\{_LSA_KEY}"
_PROTECTION_ON_SETTINGS: frozenset[int] = frozenset({1, 2})


def _loaded_library(package: str) -> str:
    """Return the DLL lsass loads for a package, a relative folder below System32."""
    dll = library_path(package)
    return system32_library_file(dll) if "\\" in dll else dll


class _LsaPackageList(WindowsPlugin):
    """Base of the LSA package lists, each package resolved at the DLL lsass loads."""

    def run(self) -> list[Finding]:
        """Report each package, resolved at the DLL LoadLibrary opens in lsass."""
        return [
            replace(finding, command="", resolve_target=_loaded_library(finding.value))
            for finding in super().run()
        ]


@register_plugin
class AuthenticationPackages(_LsaPackageList):
    """Reports the authentication package DLLs LSA loads at system start."""

    definition = CheckDefinition(
        id="authentication_packages",
        technique="Authentication Packages",
        mitre_id="T1547.002",
        description=(
            "Authentication Packages are DLLs LSA loads at system start. The default "
            "is 'msv1_0'."
        ),
        targets=(
            RegistryTarget(
                path=_ACTIVE_LSA_KEY,
                values="Authentication Packages",
                scope=HiveScope.HKLM,
            ),
        ),
    )


@register_plugin
class SecurityPackages(_LsaPackageList):
    """Reports the security support provider DLLs LSA loads into lsass.exe."""

    definition = CheckDefinition(
        id="security_packages",
        technique="Security Packages",
        mitre_id="T1547.005",
        description=(
            "Security Support Providers (SSPs) are DLLs LSA loads into lsass.exe, "
            "where an SSP sees the plaintext credentials of every interactive logon."
        ),
        targets=(
            RegistryTarget(
                path=_ACTIVE_LSA_KEY,
                values="Security Packages",
                scope=HiveScope.HKLM,
            ),
        ),
    )


class _LsaProtectionFlag(WindowsPlugin):
    """Base of the LSA flags reported when their number leaves a protection off."""

    flag_name: ClassVar[str]

    def run(self) -> list[Finding]:
        """Report the flag when it holds a number that leaves the protection off."""
        lsa = self.context.control_set_key(_LSA_KEY)
        flag = lsa.get(self.flag_name) if lsa else None
        if not isinstance(flag, int) or flag in _PROTECTION_ON_SETTINGS:
            return []
        return [
            self.make_finding(
                path=self.context.control_set_path(f"{_LSA_KEY}\\{self.flag_name}"),
                value=str(flag),
                access=AccessLevel.SYSTEM,
            )
        ]


@register_plugin
class LsaRunAsPPL(_LsaProtectionFlag):
    """Reports RunAsPPL when it holds a number that leaves LSASS unprotected."""

    flag_name = "RunAsPPL"
    definition = CheckDefinition(
        id="lsa_run_as_ppl",
        technique="LSASS PPL Protection Status",
        mitre_id="T1547.008",
        description=(
            "RunAsPPL controls whether LSASS runs as a Protected Process Light, which "
            "values 1 and 2 turn on. The value is reported when it holds any other "
            "number, such as the 0 that turns the protection off and leaves LSASS "
            "memory open to credential dumping."
        ),
    )


@register_plugin
class LsaCfgFlags(_LsaProtectionFlag):
    """Reports LsaCfgFlags when it holds a number that leaves Credential Guard off."""

    flag_name = "LsaCfgFlags"
    definition = CheckDefinition(
        id="lsa_cfg_flags",
        technique="Credential Guard Configuration",
        mitre_id="T1547.008",
        description=(
            "LsaCfgFlags controls Credential Guard, which value 1 enables with UEFI "
            "lock and value 2 without. The value is reported when it holds any other "
            "number, such as the 0 that disables Credential Guard and weakens "
            "credential isolation."
        ),
    )
