"""Netsh helper DLLs: the libraries every netsh.exe start loads."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget


@register_plugin
class NetshHelper(WindowsPlugin):
    """Reports every helper DLL registered under the NetSh key, in both views."""

    definition = CheckDefinition(
        id="netsh_helper",
        technique="Netsh Helper DLL",
        mitre_id="T1546.007",
        description=(
            "Netsh helper DLLs registered under the NetSh key are loaded every time "
            "netsh.exe runs. A 32-bit netsh.exe reads the key's Wow6432Node copy."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\NetSh",
                scope=HiveScope.HKLM,
                include_wow64=True,
            ),
        ),
    )
