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


def _is_progid(default_value: str) -> bool:
    """Report whether an extension key's default value is the name of a ProgID key."""
    return (
        bool(default_value)
        and "\\" not in default_value
        and not default_value.startswith('"')
    )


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
        """Report each class root's open commands, user ProgIDs over the machine's."""
        findings: list[Finding] = []
        machine_progids: dict[str, str] = {}
        for root in self.context.class_roots():
            progids = machine_progids | self._progids(root)
            if not root.username:
                machine_progids = progids
            findings.extend(self._open_commands(root, progids))
        return findings

    def _progids(self, root: ClassRoot) -> dict[str, str]:
        """Map each high-risk extension to the ProgID its key in a class root names."""
        progids: dict[str, str] = {}
        for extension in _HIGH_RISK_EXTENSIONS:
            default_value = self.registry.default_value(
                root.hive, registry_key_join(root.key_path, extension)
            )
            if _is_progid(default_value):
                progids[extension] = default_value
        return progids

    def _open_commands(self, root: ClassRoot, progids: dict[str, str]) -> list[Finding]:
        """Return the open commands a root registers on the extensions and ProgIDs."""
        class_keys = dict.fromkeys(
            class_key
            for extension in _HIGH_RISK_EXTENSIONS
            for class_key in (extension, progids.get(extension, ""))
            if class_key
        )
        findings: list[Finding] = []
        for class_key in class_keys:
            finding = self._open_command(root, class_key)
            if finding is not None:
                findings.append(finding)
        return findings

    def _open_command(self, root: ClassRoot, class_key: str) -> Finding | None:
        """Return the open command registered under one class key, if there is one."""
        command = self.registry.default_value(
            root.hive,
            registry_key_join(root.key_path, class_key, r"shell\open\command"),
        )
        if not command:
            return None
        return self.make_finding(
            path=registry_key_join(
                root.canonical_path, class_key, r"shell\open\command"
            ),
            value=command,
            access=root.access,
        )
