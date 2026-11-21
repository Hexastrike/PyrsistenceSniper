"""COM classes Explorer loads from ShellExecuteHooks and SharedTaskScheduler."""

from __future__ import annotations

import dataclasses

from pyrsistencesniper.core.models import CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget
from pyrsistencesniper.windows.paths import expand_env_vars


# Each value name of these keys is the CLSID Explorer loads. The data is a
# caption or empty, so the name is the finding and the class's DLL its file.
class _ExplorerComList(WindowsPlugin):
    """Base for checks whose key lists COM classes as its value names."""

    def run(self) -> list[Finding]:
        """Report each listed CLSID, with the DLL it loads as the file to inspect."""
        return [
            dataclasses.replace(
                finding,
                resolve_target=expand_env_vars(
                    self.context.inproc_server(finding.value)
                ),
            )
            for finding in super().run()
        ]


@register_plugin
class ShellExecuteHooks(_ExplorerComList):
    """Reports every CLSID registered as a ShellExecute hook."""

    definition = CheckDefinition(
        id="shell_execute_hooks",
        technique="ShellExecuteHooks",
        mitre_id="T1546",
        description=(
            "ShellExecuteHooks DLLs are loaded by Explorer.exe every "
            "time ShellExecute is called (double-clicking files, opening "
            "documents, running programs from the Start menu). The key "
            "is normally empty on modern Windows."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks",
                scope=HiveScope.HKLM,
                report_names=True,
            ),
        ),
    )


@register_plugin
class SharedTaskScheduler(_ExplorerComList):
    """Reports every CLSID registered under SharedTaskScheduler."""

    definition = CheckDefinition(
        id="shared_task_scheduler",
        technique="SharedTaskScheduler",
        mitre_id="T1546",
        description=(
            "SharedTaskScheduler lists COM objects Explorer.exe loads at shell "
            "startup. The key is normally empty on modern Windows."
        ),
        targets=(
            RegistryTarget(
                path=r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\SharedTaskScheduler",
                scope=HiveScope.HKLM,
                report_names=True,
            ),
        ),
    )
