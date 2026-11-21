"""Open commands of URL protocol handlers, machine-wide and per user."""

from __future__ import annotations

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.context import ClassRoot
from pyrsistencesniper.windows.registry import registry_key_join

# Inspected in every class root, whether or not the key is marked as a protocol.
_KNOWN_PROTOCOLS: tuple[str, ...] = (
    "http",
    "https",
    "mailto",
    "ms-msdt",
    "ms-officecmd",
    "search-ms",
)
_URL_PROTOCOL_MARKER = "URL Protocol"
_OPEN_COMMAND: tuple[str, ...] = ("shell", "open", "command")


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
        """Report the open command of every protocol handler worth inspecting."""
        findings: list[Finding] = []
        machine_protocols: frozenset[str] = frozenset()
        for root in self.context.class_roots():
            classes = self.registry.open_key(root.hive, root.key_path)
            class_keys = dict(classes.children()) if classes else {}
            marked = frozenset(
                name.lower()
                for name, node in class_keys.items()
                if node.get(_URL_PROTOCOL_MARKER) is not None
            )
            # A per-user key shadows a machine protocol without carrying the
            # marker itself, so a user root also inspects the machine's names.
            inspected = marked | machine_protocols
            if root.access is AccessLevel.SYSTEM:
                machine_protocols = marked
            custom = [
                name
                for name in class_keys
                if name.lower() in inspected and name.lower() not in _KNOWN_PROTOCOLS
            ]
            for protocol in (*_KNOWN_PROTOCOLS, *custom):
                finding = self._open_command(root, protocol)
                if finding is not None:
                    findings.append(finding)
        return findings

    def _open_command(self, root: ClassRoot, protocol: str) -> Finding | None:
        """Return the open command one protocol registers, if it registers one."""
        command = self.registry.default_value(
            root.hive, registry_key_join(root.key_path, protocol, *_OPEN_COMMAND)
        )
        if not command:
            return None
        return self.make_finding(
            path=registry_key_join(root.canonical_path, protocol, *_OPEN_COMMAND),
            value=command,
            access=root.access,
        )
