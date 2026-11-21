"""TelemetryController entries: the DLL and commands CompatTelRunner.exe runs."""

from __future__ import annotations

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.registry import RegistryNode, registry_value_to_str

_TELEMETRY_PATH = (
    r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TelemetryController"
)
_PAYLOAD_VALUES: tuple[str, ...] = ("Binary", "Command", "MaintenanceCommand")


@register_plugin
class TelemetryController(WindowsPlugin):
    """Reports the Binary and both command values of every telemetry controller."""

    definition = CheckDefinition(
        id="telemetry_controller",
        technique="Telemetry Controller Command",
        mitre_id="T1546",
        description=(
            "TelemetryController subkeys under AppCompatFlags name the DLL "
            "CompatTelRunner.exe loads and the command it runs on the Microsoft "
            "Compatibility Appraiser schedule, both as SYSTEM."
        ),
    )

    def run(self) -> list[Finding]:
        """Report every binary and command registered under TelemetryController."""
        controllers = self.context.machine_key("SOFTWARE", _TELEMETRY_PATH)
        if controllers is None:
            return []

        findings = self._payloads_in(controllers, _TELEMETRY_PATH)
        for controller, node in controllers.children():
            findings.extend(self._payloads_in(node, f"{_TELEMETRY_PATH}\\{controller}"))
        return findings

    def _payloads_in(self, node: RegistryNode, key_path: str) -> list[Finding]:
        """Return a finding for each payload value carried directly by one key."""
        findings: list[Finding] = []
        for value_name in _PAYLOAD_VALUES:
            payload = registry_value_to_str(node.get(value_name))
            if payload is not None:
                findings.append(
                    self.make_finding(
                        path=f"HKLM\\SOFTWARE\\{key_path}\\{value_name}",
                        value=payload,
                        access=AccessLevel.SYSTEM,
                    )
                )
        return findings
