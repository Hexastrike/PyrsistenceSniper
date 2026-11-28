"""Power Automate Desktop flows and scripts stored in each user profile."""

from __future__ import annotations

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin

_STORE_ROOT = r"AppData\Local\Microsoft\Power Automate Desktop"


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
        """Report each folder of the Flows and Scripts stores of every user."""
        findings: list[Finding] = []
        for profile in self.context.user_profiles:
            store_root = rf"{profile.home}\{_STORE_ROOT}"
            for store_folder in ("Flows", "Scripts"):
                store = self.filesystem.resolve(rf"{store_root}\{store_folder}")
                if store is None:
                    continue
                findings.extend(
                    self.make_finding(
                        path=self.filesystem.image_relative(entry),
                        value=entry.name,
                        access=AccessLevel.USER,
                        command="",
                    )
                    for entry in self.filesystem.directories(store)
                )
        return findings
