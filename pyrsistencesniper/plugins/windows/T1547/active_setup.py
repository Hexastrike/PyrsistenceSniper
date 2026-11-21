"""Detection for Active Setup."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget

# StubPath values that are bare flags and run nothing.
_STUB_FLAGS: frozenset[str] = frozenset({"/UserInstall", "U"})


@register_plugin
class ActiveSetup(WindowsPlugin):
    """Reports the StubPath command of every Active Setup installed component."""

    definition = CheckDefinition(
        id="active_setup",
        technique="Active Setup",
        mitre_id="T1547.014",
        description=(
            "An Active Setup StubPath command registered under Installed Components "
            "runs once per user at logon. The key is machine-wide, so writing it needs "
            "administrator rights, and the 32-bit list under Wow6432Node is processed "
            "separately."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Active Setup\Installed Components",
                values="StubPath",
                scope=HiveScope.HKLM,
                recurse=True,
                include_wow64=True,
            ),
        ),
    )

    def run(self) -> list[Finding]:
        """Report every StubPath that holds a command, leaving out the bare flags."""
        return [
            finding
            for finding in super().run()
            if finding.value.strip() not in _STUB_FLAGS
        ]
