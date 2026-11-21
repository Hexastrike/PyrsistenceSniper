"""Open commands registered for the file extensions most worth hijacking."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.context import ClassRoot
from pyrsistencesniper.windows.registry import registry_key_join

_HIGH_RISK_EXTENSIONS: tuple[str, ...] = (
    ".txt",
    ".pdf",
    ".doc",
    ".docx",
    ".html",
    ".htm",
    ".js",
    ".vbs",
    ".hta",
    ".exe",
    ".bat",
    ".cmd",
    ".ps1",
)
_OPEN_COMMAND: tuple[str, ...] = ("shell", "open", "command")


@register_plugin
class FileAssociationHijack(WindowsPlugin):
    """Reports the open command behind each high-risk extension, per class root."""

    definition = CheckDefinition(
        id="file_association_hijack",
        technique="File Association Hijacking",
        mitre_id="T1546.001",
        description=(
            "The open command registered for a file extension runs whenever a file of "
            "that type is opened, either directly on the extension or through the "
            "ProgID it points to. A per-user registration overrides the system-wide "
            "one."
        ),
    )

    def run(self) -> list[Finding]:
        """Report the open command behind every high-risk extension, per hive."""
        findings: list[Finding] = []
        for root in self.context.class_roots():
            # Two extensions often share one ProgID, whose command is one finding.
            by_path: dict[str, Finding] = {}
            for extension in _HIGH_RISK_EXTENSIONS:
                for class_key in self._handler_keys(root, extension):
                    finding = self._open_command(root, class_key)
                    if finding is not None:
                        by_path.setdefault(finding.path, finding)
            findings.extend(by_path.values())
        return findings

    def _handler_keys(self, root: ClassRoot, extension: str) -> list[str]:
        """Return the class keys whose open command governs one extension."""
        progid = self.registry.default_value(
            root.hive, registry_key_join(root.key_path, extension)
        )
        if not progid or "\\" in progid or progid.startswith('"'):
            return [extension]
        return [extension, progid]

    def _open_command(self, root: ClassRoot, class_key: str) -> Finding | None:
        """Return the open command registered under one class key, if there is one."""
        command = self.registry.default_value(
            root.hive, registry_key_join(root.key_path, class_key, *_OPEN_COMMAND)
        )
        if not command:
            return None
        return self.make_finding(
            path=registry_key_join(root.canonical_path, class_key, *_OPEN_COMMAND),
            value=command,
            access=root.access,
        )
