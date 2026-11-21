"""Detections for the Load value, Browser Helper Objects and Explorer AppKeys."""

from __future__ import annotations

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget

_BHO_KEY = r"Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects"


@register_plugin
class ExplorerLoad(WindowsPlugin):
    """Reports the Load value of the Windows NT CurrentVersion\\Windows key."""

    definition = CheckDefinition(
        id="explorer_load",
        technique="Explorer Load Value",
        mitre_id="T1547.001",
        description=(
            "The Load value under Windows NT\\CurrentVersion\\Windows names a program "
            "started at user logon, in that user's context."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
                values="Load",
                scope=HiveScope.BOTH,
            ),
        ),
    )


@register_plugin
class ExplorerBrowserHelperObjects(WindowsPlugin):
    """Reports the DLL of every Browser Helper Object, or its CLSID without one."""

    definition = CheckDefinition(
        id="explorer_bho",
        technique="Browser Helper Objects",
        mitre_id="T1547.001",
        description=(
            "Browser Helper Objects are COM DLLs registered under Explorer\\Browser "
            "Helper Objects and loaded into Explorer, and historically Internet "
            "Explorer."
        ),
    )

    def run(self) -> list[Finding]:
        """Report each registered helper by the DLL its class loads in-process."""
        helpers = self.context.machine_key("SOFTWARE", _BHO_KEY)
        if helpers is None:
            return []
        return [
            self.make_finding(
                path=f"HKLM\\SOFTWARE\\{_BHO_KEY}\\{clsid}",
                value=self.context.inproc_server(clsid) or clsid,
                access=AccessLevel.SYSTEM,
            )
            for clsid, _helper in helpers.children()
        ]


@register_plugin
class ExplorerAppKey(WindowsPlugin):
    """Reports the program or association each Explorer AppKey entry launches."""

    definition = CheckDefinition(
        id="explorer_app_key",
        technique="Explorer AppKey Override",
        mitre_id="T1547.001",
        description=(
            "Explorer AppKey entries bind special keyboard keys, such as the mail and "
            "browser keys, to a program through their ShellExecute or Association "
            "value, which runs when the key is pressed."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\AppKey",
                values=("ShellExecute", "Association"),
                scope=HiveScope.HKLM,
                recurse=True,
            ),
        ),
    )
