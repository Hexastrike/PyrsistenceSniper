"""Detections for the Load value, Browser Helper Objects and Explorer AppKeys."""

from __future__ import annotations

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget
from pyrsistencesniper.windows.registry import MACHINE_CLASS_ROOTS

_BHO_KEY = r"Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects"
_NATIVE_MACHINE_CLASSES, _WOW64_MACHINE_CLASSES = MACHINE_CLASS_ROOTS
_CLASS_ROOT_BY_HELPER_LIST: dict[str, str] = {
    _BHO_KEY: _NATIVE_MACHINE_CLASSES,
    rf"Wow6432Node\{_BHO_KEY}": _WOW64_MACHINE_CLASSES,
}


@register_plugin
class ExplorerLoad(WindowsPlugin):
    """Reports the Load and Run values of a user's CurrentVersion\\Windows key."""

    definition = CheckDefinition(
        id="explorer_load",
        technique="Explorer Load Value",
        mitre_id="T1547.001",
        description=(
            "The Load and Run values under a user's Windows NT\\CurrentVersion\\"
            "Windows key name programs Explorer starts at that user's logon, in the "
            "user's context. A user can set them without elevation."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
                values=("Load", "Run"),
                scope=HiveScope.HKU,
            ),
        ),
    )


@register_plugin
class ExplorerBrowserHelperObjects(WindowsPlugin):
    """Reports every Browser Helper Object of both views by its DLL, or its CLSID."""

    definition = CheckDefinition(
        id="explorer_bho",
        technique="Browser Helper Objects",
        mitre_id="T1547.001",
        description=(
            "Browser Helper Objects are COM DLLs registered under Explorer\\Browser "
            "Helper Objects and loaded into Explorer and Internet Explorer. A 32-bit "
            "Internet Explorer reads the list and the classes of the Wow6432Node view."
        ),
    )

    def run(self) -> list[Finding]:
        """Report each helper of both views by the DLL of its class in the same view."""
        software = self.context.machine_hive("SOFTWARE")
        if software is None:
            return []
        findings: list[Finding] = []
        for helper_list, class_root in _CLASS_ROOT_BY_HELPER_LIST.items():
            helpers = self.registry.open_key(software, helper_list)
            if helpers is None:
                continue
            class_roots = [(software, class_root)]
            findings.extend(
                self.make_finding(
                    path=rf"HKLM\SOFTWARE\{helper_list}\{clsid}",
                    value=self.registry.inproc_server(clsid, class_roots) or clsid,
                    access=AccessLevel.SYSTEM,
                )
                for clsid, _helper in helpers.children()
            )
        return findings


@register_plugin
class ExplorerAppKey(WindowsPlugin):
    """Reports the program or association each machine or user AppKey entry launches."""

    definition = CheckDefinition(
        id="explorer_app_key",
        technique="Explorer AppKey Override",
        mitre_id="T1547.001",
        description=(
            "Explorer AppKey entries bind special keyboard keys, such as the mail and "
            "browser keys, to a program through their ShellExecute or Association "
            "value, which runs when the key is pressed. A user's entry needs no "
            "elevation and overrides the machine entry of the same key."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\AppKey",
                values=("ShellExecute", "Association"),
                scope=HiveScope.BOTH,
                recurse=True,
            ),
        ),
    )
