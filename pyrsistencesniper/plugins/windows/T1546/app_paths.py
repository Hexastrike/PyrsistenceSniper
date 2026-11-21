"""App Paths registrations: the executable each program name is mapped onto."""

from __future__ import annotations

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.registry import registry_value_to_str

_APP_PATHS = r"Microsoft\Windows\CurrentVersion\App Paths"


@register_plugin
class AppPaths(WindowsPlugin):
    """Reports the executable every machine-wide App Paths entry points at."""

    definition = CheckDefinition(
        id="app_paths",
        technique="App Paths Hijack",
        mitre_id="T1546",
        description=(
            "App Paths entries map a short executable name to a full path, so an entry "
            "decides which binary starts when that name is launched."
        ),
    )

    # Hand-written because the entry is reported under its own key: the engine
    # would name the unnamed value and report ...\App Paths\<name>\(Default).
    def run(self) -> list[Finding]:
        """Report the executable each App Paths entry maps a program name onto."""
        app_paths = self.context.machine_key("SOFTWARE", _APP_PATHS)
        if app_paths is None:
            return []

        findings: list[Finding] = []
        for app_name, node in app_paths.children():
            executable = registry_value_to_str(node.get("(Default)"))
            if executable is not None:
                findings.append(
                    self.make_finding(
                        path=f"HKLM\\SOFTWARE\\{_APP_PATHS}\\{app_name}",
                        value=executable,
                        access=AccessLevel.SYSTEM,
                    )
                )
        return findings
