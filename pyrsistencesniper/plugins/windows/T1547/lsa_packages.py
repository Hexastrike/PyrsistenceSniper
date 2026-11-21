"""Detections for the LSA package registrations and protection flags."""

from __future__ import annotations

from typing import ClassVar

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget

_LSA_KEY = r"Control\Lsa"
_PROTECTION_ENABLED: frozenset[int] = frozenset({1, 2})


@register_plugin
class AuthenticationPackages(WindowsPlugin):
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
                path=r"SYSTEM\{controlset}\Control\Lsa",
                values="Authentication Packages",
                scope=HiveScope.HKLM,
            ),
        ),
    )


@register_plugin
class SecurityPackages(WindowsPlugin):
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
                path=r"SYSTEM\{controlset}\Control\Lsa",
                values="Security Packages",
                scope=HiveScope.HKLM,
            ),
        ),
    )


# Both flags are DWORD values that switch a protection on with 1 or 2. An
# enabled protection weakens nothing and a value of another type does not set
# the flag, so neither is reported.
class _LsaProtectionFlag(WindowsPlugin):
    """Base for the LSA flags that are a finding only when not set to 1 or 2."""

    flag_name: ClassVar[str]

    def run(self) -> list[Finding]:
        """Report the flag when it holds a number that leaves the protection off."""
        lsa = self.context.control_set_key(_LSA_KEY)
        flag = lsa.get(self.flag_name) if lsa else None
        if not isinstance(flag, int) or flag in _PROTECTION_ENABLED:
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
