"""Open commands of URL protocol handlers, machine-wide and per user."""

from __future__ import annotations

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.context import ClassRoot
from pyrsistencesniper.windows.registry import registry_key_join

_PROTOCOLS_READ_BY_NAME: tuple[str, ...] = (
    "http",
    "https",
    "mailto",
    "ms-msdt",
    "ms-officecmd",
    "search-ms",
)


@register_plugin
class ProtocolHandlerHijack(WindowsPlugin):
    """Reports the open command of each URL protocol handler, per class root."""

    definition = CheckDefinition(
        id="protocol_handler_hijack",
        technique="Protocol Handler Hijacking",
        mitre_id="T1546.001",
        description=(
            "A protocol handler's open command names the executable started when a URI "
            "of that protocol is opened. A per-user class key can shadow a "
            "machine-registered protocol even without a URL Protocol value of its own."
        ),
    )

    def run(self) -> list[Finding]:
        """Report the open command of each protocol a root registers or shadows."""
        findings: list[Finding] = []
        machine_marked: frozenset[str] = frozenset()
        for root in self.context.class_roots():
            classes = self.registry.open_key(root.hive, root.key_path)
            class_keys = dict(classes.children()) if classes else {}
            marked = machine_marked | {
                name.lower()
                for name, class_key in class_keys.items()
                if class_key.get("URL Protocol") is not None
            }
            if root.access is AccessLevel.SYSTEM:
                machine_marked = marked
            inspected = marked.difference(_PROTOCOLS_READ_BY_NAME)
            listed = [name for name in class_keys if name.lower() in inspected]
            for protocol in (*_PROTOCOLS_READ_BY_NAME, *listed):
                finding = self._open_command(root, protocol)
                if finding is not None:
                    findings.append(finding)
        return findings

    def _open_command(self, root: ClassRoot, protocol: str) -> Finding | None:
        """Return a finding for the open command a protocol registers, or None."""
        command_key = registry_key_join(protocol, r"shell\open\command")
        command = self.registry.default_value(
            root.hive, registry_key_join(root.key_path, command_key)
        )
        if not command:
            return None
        return self.make_finding(
            path=registry_key_join(root.canonical_path, command_key),
            value=command,
            access=root.access,
        )
