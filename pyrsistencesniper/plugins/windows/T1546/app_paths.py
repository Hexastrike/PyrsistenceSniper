"""App Paths registrations: the executable each program name is mapped onto."""

from __future__ import annotations

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.registry import RegistryNode, registry_value_to_str

_APP_PATHS_KEY = r"Microsoft\Windows\CurrentVersion\App Paths"
_USER_APP_PATHS_KEY = rf"Software\{_APP_PATHS_KEY}"


def _launched_executable(default: object) -> str | None:
    """Return the executable an entry's default names, None for a list or a number."""
    if isinstance(default, list | int):
        return None
    return registry_value_to_str(default)


@register_plugin
class AppPaths(WindowsPlugin):
    """Reports the executable each machine and user App Paths entry names."""

    definition = CheckDefinition(
        id="app_paths",
        technique="App Paths Hijack",
        mitre_id="T1546",
        description=(
            "App Paths entries map a short executable name to a full path, so an entry "
            "decides which binary starts when that name is launched."
        ),
    )

    def run(self) -> list[Finding]:
        """Report each machine and user App Paths entry under the entry's own key."""
        findings = self._entry_findings(
            self.context.machine_key("SOFTWARE", _APP_PATHS_KEY),
            rf"HKLM\SOFTWARE\{_APP_PATHS_KEY}",
            AccessLevel.SYSTEM,
        )
        for user_profile, hive in self.context.iter_user_hives():
            findings.extend(
                self._entry_findings(
                    self.registry.open_key(hive, _USER_APP_PATHS_KEY),
                    rf"HKU\{user_profile.username}\{_USER_APP_PATHS_KEY}",
                    AccessLevel.USER,
                )
            )
        return findings

    def _entry_findings(
        self, app_paths: RegistryNode | None, report_key: str, access: AccessLevel
    ) -> list[Finding]:
        """Report the executable each subkey of one App Paths key names by default."""
        if app_paths is None:
            return []
        findings: list[Finding] = []
        for app_name, entry in app_paths.children():
            executable = _launched_executable(entry.get("(Default)"))
            if executable is not None:
                findings.append(
                    self.make_finding(
                        path=rf"{report_key}\{app_name}",
                        value=executable,
                        access=access,
                    )
                )
        return findings
