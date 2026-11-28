"""TelemetryController entries: the DLL and commands CompatTelRunner.exe runs."""

from __future__ import annotations

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.registry import RegistryNode, registry_value_to_str

_TELEMETRY_CONTROLLER_KEY = (
    r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags\TelemetryController"
)
_TELEMETRY_CONTROLLER_REPORT_KEY = rf"HKLM\SOFTWARE\{_TELEMETRY_CONTROLLER_KEY}"


@register_plugin
class TelemetryController(WindowsPlugin):
    """Reports the Binary and command values of TelemetryController and each subkey."""

    definition = CheckDefinition(
        id="telemetry_controller",
        technique="Telemetry Controller Command",
        mitre_id="T1546",
        description=(
            "The TelemetryController key under AppCompatFlags and its subkeys name "
            "the DLL CompatTelRunner.exe loads and the command it runs on the "
            "Microsoft Compatibility Appraiser schedule, both as SYSTEM."
        ),
    )

    def run(self) -> list[Finding]:
        """Report the payloads of the TelemetryController key and of each subkey."""
        controllers = self.context.machine_key("SOFTWARE", _TELEMETRY_CONTROLLER_KEY)
        if controllers is None:
            return []
        findings = self._payloads(controllers, _TELEMETRY_CONTROLLER_REPORT_KEY)
        for name, controller in controllers.children():
            canonical_path = f"{_TELEMETRY_CONTROLLER_REPORT_KEY}\\{name}"
            findings.extend(self._payloads(controller, canonical_path))
        return findings

    def _payloads(self, key: RegistryNode, canonical_path: str) -> list[Finding]:
        """Report each payload value of one key under that key's reported path."""
        findings: list[Finding] = []
        for value_name in ("Binary", "Command", "MaintenanceCommand"):
            payload = registry_value_to_str(key.get(value_name))
            if payload is not None:
                findings.append(
                    self.make_finding(
                        path=f"{canonical_path}\\{value_name}",
                        value=payload,
                        access=AccessLevel.SYSTEM,
                    )
                )
        return findings
