"""Assistive Technology registrations and the lists that start them automatically."""

from __future__ import annotations

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.registry import RegistryNode, registry_value_to_str

_ATS_KEY = r"Microsoft\Windows NT\CurrentVersion\Accessibility\ATs"
_ATS_VIEW_KEYS: tuple[str, ...] = (_ATS_KEY, rf"Wow6432Node\{_ATS_KEY}")
_CONFIG_KEY = r"Software\Microsoft\Windows NT\CurrentVersion\Accessibility"
_CONFIG_VALUE = "Configuration"
_DEFAULT_HIVE = "DEFAULT"
_DEFAULT_USERNAME = ".DEFAULT"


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
        """Report registered ATs and every Configuration list that auto-starts one."""
        findings: list[Finding] = []
        for ats_key in _ATS_VIEW_KEYS:
            findings.extend(self._registered_ats(ats_key))
        for profile, hive in self.context.iter_user_hives():
            findings.extend(
                self._auto_started_ats(
                    self.registry.open_key(hive, _CONFIG_KEY),
                    profile.username,
                    AccessLevel.USER,
                )
            )
        # The DEFAULT hive's list runs on the Winlogon desktop before anyone
        # authenticates, so an AT named there executes as SYSTEM without a logon.
        findings.extend(
            self._auto_started_ats(
                self.context.machine_key(_DEFAULT_HIVE, _CONFIG_KEY),
                _DEFAULT_USERNAME,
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
            # Shipped ATs with nothing to launch store a number in StartExe.
            if isinstance(start_exe, int):
                continue
            command = registry_value_to_str(start_exe)
            if command is None or command.isdigit():
                continue
            parameters = node.get("StartParams")
            if isinstance(parameters, str) and parameters.strip():
                command = f"{command} {parameters.strip()}"
            findings.append(
                self.make_finding(
                    path=rf"HKLM\SOFTWARE\{ats_key}\{at_name}\StartExe",
                    value=command,
                    access=AccessLevel.SYSTEM,
                )
            )
        return findings

    def _auto_started_ats(
        self, node: RegistryNode | None, username: str, access: AccessLevel
    ) -> list[Finding]:
        """Split one Accessibility Configuration list into a finding per AT name."""
        configuration = registry_value_to_str(node.get(_CONFIG_VALUE)) if node else None
        if configuration is None:
            return []
        return [
            self.make_finding(
                path=rf"HKU\{username}\{_CONFIG_KEY}\{_CONFIG_VALUE}",
                value=at_name.strip(),
                access=access,
            )
            for at_name in configuration.split(",")
            if at_name.strip()
        ]
