"""Assistive Technology registrations and the lists that start them automatically."""

from __future__ import annotations

import re

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.registry import RegistryNode, registry_value_to_str

_ATS_KEY = r"Microsoft\Windows NT\CurrentVersion\Accessibility\ATs"
_BUILTIN_SETTING_NUMBER = re.compile("[0-9]+")
_ACCESSIBILITY_KEY = r"Software\Microsoft\Windows NT\CurrentVersion\Accessibility"


@register_plugin
class AssistiveTechnology(WindowsPlugin):
    """Reports registered Assistive Technology programs and the auto-started ATs."""

    definition = CheckDefinition(
        id="assistive_technology",
        technique="Accessibility Features",
        mitre_id="T1546.008",
        description=(
            "Assistive Technology applications registered under the Accessibility ATs "
            "key start when an accessibility feature is enabled. The Configuration "
            "value lists the ATs Windows starts by itself: per user at logon, and from "
            "the DEFAULT hive on the sign-in desktop before any user authenticates."
        ),
        references=(
            "https://www.hexacorn.com/blog/2016/07/22/beyond-good-ol-run-key-part-42/",
        ),
    )

    def run(self) -> list[Finding]:
        """Report registered ATs and the ATs each user and the sign-in desktop start."""
        findings: list[Finding] = []
        for ats_key in (_ATS_KEY, rf"Wow6432Node\{_ATS_KEY}"):
            findings.extend(self._registered_ats(ats_key))
        for profile, hive in self.context.iter_user_hives():
            findings.extend(
                self._auto_started_ats(
                    self.registry.open_key(hive, _ACCESSIBILITY_KEY),
                    f"HKU\\{profile.username}",
                    AccessLevel.USER,
                )
            )
        findings.extend(
            self._auto_started_ats(
                self.context.machine_key("DEFAULT", _ACCESSIBILITY_KEY),
                r"HKU\.DEFAULT",
                AccessLevel.SYSTEM,
            )
        )
        return findings

    def _registered_ats(self, ats_key: str) -> list[Finding]:
        """Report every AT that one view of the ATs key registers a program for."""
        ats = self.context.machine_key("SOFTWARE", ats_key)
        if ats is None:
            return []
        findings: list[Finding] = []
        for at_name, node in ats.children():
            start_exe = node.get("StartExe")
            if isinstance(start_exe, int):
                continue
            command = registry_value_to_str(start_exe)
            if command is None or _BUILTIN_SETTING_NUMBER.fullmatch(command):
                continue
            parameters = node.get("StartParams")
            if isinstance(parameters, str) and parameters.strip():
                command = f"{command} {parameters.strip()}"
            findings.append(
                self.make_finding(
                    path=f"HKLM\\SOFTWARE\\{ats_key}\\{at_name}\\StartExe",
                    value=command,
                    access=AccessLevel.SYSTEM,
                )
            )
        return findings

    def _auto_started_ats(
        self, node: RegistryNode | None, report_key: str, access: AccessLevel
    ) -> list[Finding]:
        """Split one Accessibility Configuration list into a finding per AT name."""
        if node is None:
            return []
        configuration = registry_value_to_str(node.get("Configuration"))
        if configuration is None:
            return []
        path = f"{report_key}\\{_ACCESSIBILITY_KEY}\\Configuration"
        return [
            self.make_finding(path=path, value=at_name.strip(), access=access)
            for at_name in configuration.split(",")
            if at_name.strip()
        ]
