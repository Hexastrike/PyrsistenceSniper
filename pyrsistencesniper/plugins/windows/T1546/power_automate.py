"""Power Automate Desktop flows and scripts stored in each user profile."""

from __future__ import annotations

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin

_STORE_ROOT = r"AppData\Local\Microsoft\Power Automate Desktop"
_STORES: tuple[str, ...] = ("Flows", "Scripts")


@register_plugin
class PowerAutomate(WindowsPlugin):
    """Reports each flow and script folder in a user's Power Automate Desktop store."""

    definition = CheckDefinition(
        id="power_automate",
        technique="Power Automate Desktop Flows",
        mitre_id="T1546",
        description=(
            "Power Automate Desktop stores flow definitions and scripts in the Flows "
            "and Scripts folders under the user's AppData, and a flow runs the actions "
            "it defines as that user."
        ),
    )

    def run(self) -> list[Finding]:
        """Report every desktop flow and script stored under a user's profile."""
        findings: list[Finding] = []
        for profile in self.context.user_profiles:
            for store in _STORES:
                directory = self.filesystem.resolve(
                    f"Users\\{profile.username}\\{_STORE_ROOT}\\{store}"
                )
                if directory is None:
                    continue
                # The value is a folder name. Parsed as a command line, a flow
                # called cmd.exe would borrow that file.
                findings.extend(
                    self.make_finding(
                        path=self.filesystem.image_relative(entry),
                        value=entry.name,
                        access=AccessLevel.USER,
                        command="",
                    )
                    for entry in self.filesystem.directories(directory)
                )
        return findings
