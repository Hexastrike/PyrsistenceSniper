"""Check for the command a service is configured to run when it fails."""

from __future__ import annotations

import struct

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.registry import RegistryNode, registry_value_strings

_FAILURE_ACTIONS_HEADER = struct.Struct("<5I")
_SC_ACTION = struct.Struct("<2I")
_SC_ACTION_RUN_COMMAND = 3
_RESET_AT_EVERY_FAILURE = 0


def _may_run_command(failure_actions: object) -> bool:
    """Report whether FailureActions may run FailureCommand; text hides the layout."""
    if isinstance(failure_actions, str | list):
        return True
    header_size = _FAILURE_ACTIONS_HEADER.size
    if not isinstance(failure_actions, bytes) or len(failure_actions) < header_size:
        return False
    reset_period, _reboot_message, _command, action_count, _actions = (
        _FAILURE_ACTIONS_HEADER.unpack_from(failure_actions)
    )
    if len(failure_actions) != header_size + action_count * _SC_ACTION.size:
        return False
    actions = list(_SC_ACTION.iter_unpack(failure_actions[header_size:]))
    reachable = actions[:1] if reset_period == _RESET_AT_EVERY_FAILURE else actions
    return any(
        action_type == _SC_ACTION_RUN_COMMAND for action_type, _delay in reachable
    )


def _failure_commands(service: RegistryNode) -> list[str]:
    """Return a service's FailureCommand strings if its FailureActions may run them."""
    if not _may_run_command(service.get("FailureActions")):
        return []
    return registry_value_strings(service.get("FailureCommand"))


@register_plugin
class ServiceFailureCommand(WindowsPlugin):
    """Reports the FailureCommand of every service whose FailureActions may run it."""

    definition = CheckDefinition(
        id="service_failure_command",
        technique="Service Failure Command",
        mitre_id="T1543.003",
        description=(
            "When the FailureActions entry for a failure is the run-command action, "
            "the service control manager runs FailureCommand under the service's "
            "account."
        ),
    )

    def run(self) -> list[Finding]:
        """Report the FailureCommand that each service's FailureActions may run."""
        findings: list[Finding] = []
        for service_name, service in self.context.services():
            service_path = self.context.service_path(service_name)
            findings.extend(
                self.make_finding(
                    path=f"{service_path}\\FailureCommand",
                    value=command,
                    access=AccessLevel.SYSTEM,
                )
                for command in _failure_commands(service)
            )
        return findings
