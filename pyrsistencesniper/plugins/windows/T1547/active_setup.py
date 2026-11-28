"""Detection for Active Setup."""

from __future__ import annotations

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.registry import RegistryNode

_COMPONENT_LIST_KEYS = (
    r"Microsoft\Active Setup\Installed Components",
    r"Wow6432Node\Microsoft\Active Setup\Installed Components",
)
_DWORD_SIZE = 4
_UNINSTALLED_MARKS: tuple[object, ...] = (0, (0).to_bytes(_DWORD_SIZE, "little"))
_DONT_ASK_SKIP_UNINSTALL_MARKS: tuple[object, ...] = (
    1,
    (1).to_bytes(_DWORD_SIZE, "little"),
)
_STUB_PATHS_RUNNING_NOTHING: frozenset[str] = frozenset({"", "/UserInstall", "U"})


def _launched_value(
    component: RegistryNode, processed_by_a_user: bool
) -> tuple[str, str] | None:
    """Return the value name and data shell32 runs for a component at logon."""
    stub_path = component.get("StubPath")
    if not isinstance(stub_path, str):
        return None
    if component.get("IsInstalled") not in _UNINSTALLED_MARKS:
        shell_component = component.get("ShellComponent")
        if isinstance(shell_component, str) and shell_component:
            return "ShellComponent", shell_component
    elif (
        not processed_by_a_user
        or component.get("DontAsk") in _DONT_ASK_SKIP_UNINSTALL_MARKS
    ):
        return None
    if stub_path.strip() in _STUB_PATHS_RUNNING_NOTHING:
        return None
    return "StubPath", stub_path


@register_plugin
class ActiveSetup(WindowsPlugin):
    """Reports the StubPath or ShellComponent DLL each Active Setup component runs."""

    definition = CheckDefinition(
        id="active_setup",
        technique="Active Setup",
        mitre_id="T1547.014",
        description=(
            "An Active Setup component under Installed Components runs its StubPath "
            "command, or loads its ShellComponent DLL into Explorer, once per user at "
            "logon. A component whose IsInstalled is 0 runs its StubPath for each user "
            "who processed it before. The key is machine-wide, so writing it needs "
            "administrator rights, and the 32-bit list under Wow6432Node is processed "
            "separately."
        ),
    )

    def _user_component_lists(self, components_key: str) -> list[RegistryNode]:
        """Return the per-user copy of one component list from every user hive."""
        user_key = rf"Software\{components_key}"
        return [
            user_list
            for _profile, hive in self.context.iter_user_hives()
            if (user_list := self.registry.open_key(hive, user_key)) is not None
        ]

    def run(self) -> list[Finding]:
        """Report what each component of both views runs at a user's logon."""
        findings: list[Finding] = []
        for components_key in _COMPONENT_LIST_KEYS:
            components = self.context.machine_key("SOFTWARE", components_key)
            if components is None:
                continue
            user_lists = self._user_component_lists(components_key)
            for name, component in components.children():
                processed_by_a_user = any(
                    user_list.child(name) is not None for user_list in user_lists
                )
                launched = _launched_value(component, processed_by_a_user)
                if launched is None:
                    continue
                value_name, command = launched
                findings.append(
                    self.make_finding(
                        path=rf"HKLM\SOFTWARE\{components_key}\{name}\{value_name}",
                        value=command,
                        access=AccessLevel.SYSTEM,
                    )
                )
        return findings
