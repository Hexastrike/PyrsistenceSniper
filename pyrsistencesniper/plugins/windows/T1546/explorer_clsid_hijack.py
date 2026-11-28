"""Shell commands on the File Explorer, This PC and My Documents classes."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget

_FILE_EXPLORER_CLSID = "{52205fd8-5dfb-447d-801a-d0b52f2e83e1}"
_THIS_PC_CLSID = "{20D04FE0-3AEA-1069-A2D8-08002B30309D}"
_MY_DOCUMENTS_CLSID = "{450D8FBA-AD25-11D0-98A8-0800361B1103}"
_COMMAND_KEY_BY_CLSID: dict[str, str] = {
    _FILE_EXPLORER_CLSID: r"shell\opennewwindow\command",
    _THIS_PC_CLSID: r"shell\open\command",
    _MY_DOCUMENTS_CLSID: r"shell\open\command",
}


@register_plugin
class ExplorerClsidHijack(WindowsPlugin):
    """Reports the shell command set on three Explorer namespace classes."""

    definition = CheckDefinition(
        id="explorer_clsid_hijack",
        technique="Explorer Desktop CLSID Hijack",
        mitre_id="T1546.015",
        description=(
            "The shell command registered on the File Explorer, This PC or My "
            "Documents CLSID runs when a user opens that Explorer namespace."
        ),
        targets=tuple(
            RegistryTarget(
                path=rf"SOFTWARE\Classes\CLSID\{clsid}\{command_key}",
                values="(Default)",
                scope=HiveScope.BOTH,
            )
            for clsid, command_key in _COMMAND_KEY_BY_CLSID.items()
        ),
    )
