"""COM classes listed under the ShellExecuteHooks and SharedTaskScheduler keys."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget, read_targets
from pyrsistencesniper.windows.paths import expand_env_vars
from pyrsistencesniper.windows.registry import MACHINE_CLASS_ROOTS

_NATIVE_MACHINE_CLASSES, _WOW64_MACHINE_CLASSES = MACHINE_CLASS_ROOTS


def _class_list(key_path: str) -> RegistryTarget:
    """Return the target of a SOFTWARE key that lists COM classes as its value names."""
    return RegistryTarget(
        path=rf"SOFTWARE\{key_path}", scope=HiveScope.HKLM, report_names=True
    )


_SHELL_EXECUTE_HOOKS = _class_list(
    r"Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks"
)
_WOW64_SHELL_EXECUTE_HOOKS = _class_list(
    r"Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\ShellExecuteHooks"
)
_SHARED_TASK_SCHEDULER = _class_list(
    r"Microsoft\Windows\CurrentVersion\Explorer\SharedTaskScheduler"
)
_CLASS_ROOT_BY_LIST: dict[RegistryTarget, str] = {
    _SHELL_EXECUTE_HOOKS: _NATIVE_MACHINE_CLASSES,
    _WOW64_SHELL_EXECUTE_HOOKS: _WOW64_MACHINE_CLASSES,
    _SHARED_TASK_SCHEDULER: _NATIVE_MACHINE_CLASSES,
}


class _ExplorerComList(WindowsPlugin):
    """Base of the checks whose keys list COM classes by CLSID as their value names."""

    def run(self) -> list[Finding]:
        """Report each listed CLSID with the DLL it has in the classes of its view."""
        software = self.context.machine_hive("SOFTWARE")
        if software is None:
            return []
        findings: list[Finding] = []
        for class_list in self.definition.targets:
            view_classes = [(software, _CLASS_ROOT_BY_LIST[class_list])]
            findings.extend(
                self.make_finding(
                    path=hit.path,
                    value=hit.value,
                    access=hit.access,
                    resolve_target=expand_env_vars(
                        self.registry.inproc_server(hit.value, view_classes)
                    ),
                )
                for hit in read_targets((class_list,), self.context)
            )
        return findings


@register_plugin
class ShellExecuteHooks(_ExplorerComList):
    """Reports every CLSID registered as a ShellExecute hook, in both machine views."""

    definition = CheckDefinition(
        id="shell_execute_hooks",
        technique="ShellExecuteHooks",
        mitre_id="T1546",
        description=(
            "ShellExecuteHooks lists COM classes that ShellExecute loads into the "
            "calling process while the EnableShellExecuteHooks Explorer policy is "
            "set. A 32-bit process reads the hooks and classes of the Wow6432Node "
            "view. The key is normally empty on modern Windows."
        ),
        targets=(_SHELL_EXECUTE_HOOKS, _WOW64_SHELL_EXECUTE_HOOKS),
    )


@register_plugin
class SharedTaskScheduler(_ExplorerComList):
    """Reports every CLSID registered under SharedTaskScheduler in the native view."""

    definition = CheckDefinition(
        id="shared_task_scheduler",
        technique="SharedTaskScheduler",
        mitre_id="T1546",
        description=(
            "SharedTaskScheduler lists COM objects for Explorer.exe to load at shell "
            "startup. The key is normally empty on modern Windows."
        ),
        targets=(_SHARED_TASK_SCHEDULER,),
    )
