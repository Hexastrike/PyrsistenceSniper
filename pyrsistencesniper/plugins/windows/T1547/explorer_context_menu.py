"""Detection for the context menu handlers of folders, drives and all files."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.context import ClassRoot
from pyrsistencesniper.windows.registry import registry_key_join, registry_value_to_str

_SUBJECT_CLASSES: tuple[str, ...] = (
    "Directory",
    r"Directory\Background",
    "Folder",
    "Drive",
    "AllFilesystemObjects",
    "*",
)


def _named_classes_and_files(handler_name: str, default_value: object) -> list[str]:
    """Return the distinct CLSIDs and paths a handler names, its key name first."""
    named = [handler_name] if handler_name.startswith("{") else []
    default = registry_value_to_str(default_value) or ""
    names_class_or_file = default.startswith("{") or "\\" in default
    if names_class_or_file and default.casefold() != handler_name.casefold():
        named.append(default)
    return named


@register_plugin
class ExplorerContextMenu(WindowsPlugin):
    """Reports each DLL behind a context menu handler, per view, else what it names."""

    definition = CheckDefinition(
        id="explorer_context_menu",
        technique="Explorer Context Menu Handlers",
        mitre_id="T1547.001",
        description=(
            "ContextMenuHandlers are COM DLLs loaded on right-click: in Explorer from "
            "the native view of the class registration, and in 32-bit programs such "
            "as their file dialogs from the Wow6432Node view. A handler registered in "
            "a user's UsrClass.dat wins over the machine-wide SOFTWARE\\Classes entry "
            "and needs no administrator rights."
        ),
    )

    def run(self) -> list[Finding]:
        """Report the handlers of the machine class root, then of each user's own."""
        findings: list[Finding] = []
        for class_root in self.context.class_roots():
            for subject in _SUBJECT_CLASSES:
                findings.extend(self._handler_findings(class_root, subject))
        return findings

    def _handler_findings(self, class_root: ClassRoot, subject: str) -> list[Finding]:
        """Report each server of the handlers a class root registers for one subject."""
        handlers_key = registry_key_join(subject, r"shellex\ContextMenuHandlers")
        handlers = self.registry.open_key(
            class_root.hive, registry_key_join(class_root.key_path, handlers_key)
        )
        if handlers is None:
            return []
        handlers_path = registry_key_join(class_root.canonical_path, handlers_key)
        findings: list[Finding] = []
        for handler_name, handler in handlers.children():
            path = registry_key_join(handlers_path, handler_name)
            default_value = handler.get("(Default)")
            for named in _named_classes_and_files(handler_name, default_value):
                findings.extend(
                    self.make_finding(path=path, value=server, access=class_root.access)
                    for server in self._servers(class_root, named)
                )
        return findings

    def _servers(self, class_root: ClassRoot, named: str) -> list[str]:
        """Return the distinct DLLs a class loads across both views, else the name."""
        servers: dict[str, str] = {}
        for view, wow64 in ((class_root, False), (class_root.wow64_view(), True)):
            server = self.context.view_inproc_server(view, named, wow64)
            if server:
                servers.setdefault(server.casefold(), server)
        return list(servers.values()) or [named]
