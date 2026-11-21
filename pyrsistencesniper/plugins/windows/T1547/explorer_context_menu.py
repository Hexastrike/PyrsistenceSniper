"""Detection for Explorer Context Menu Handlers."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.context import ClassRoot
from pyrsistencesniper.windows.registry import (
    MACHINE_CLASS_ROOTS,
    HiveProtocol,
    registry_key_join,
    registry_value_to_str,
)

_CTX_MENU_SUBJECTS: tuple[str, ...] = (
    "Directory",
    r"Directory\Background",
    "Folder",
    "Drive",
    "AllFilesystemObjects",
    "*",
)
_SHELLEX_SUFFIX = r"shellex\ContextMenuHandlers"
_WOW64_KEY = "Wow6432Node"

_ClassView = tuple[HiveProtocol, str]


# A handler subkey names its class in its key name or in its default value.
# Windows registers its own under the CLSID with a caption as the default. When
# the two name different things both are reported, so that a harmless default
# cannot hide the class in the key name, or the other way round.
def _named_code(handler: str, default_value: object) -> list[str]:
    """Return the CLSIDs and paths a handler subkey names, its key name first."""
    named = [handler] if handler.startswith("{") else []
    default = registry_value_to_str(default_value) or ""
    names_code = default.startswith("{") or "\\" in default
    if names_code and default.casefold() != handler.casefold():
        named.append(default)
    return named


@register_plugin
class ExplorerContextMenu(WindowsPlugin):
    """Reports the DLL or CLSID behind every Explorer context menu handler."""

    definition = CheckDefinition(
        id="explorer_context_menu",
        technique="Explorer Context Menu Handlers",
        mitre_id="T1547.001",
        description=(
            "ContextMenuHandlers are COM DLLs Explorer loads on right-click. A handler "
            "registered in a user's UsrClass.dat wins over the machine-wide "
            "SOFTWARE\\Classes entry and needs no administrator rights."
        ),
    )

    def run(self) -> list[Finding]:
        """Report the handlers of the machine class root, then of each user's own."""
        software = self.context.machine_hive("SOFTWARE")
        machine_views: list[_ClassView] = (
            []
            if software is None
            else [(software, class_root) for class_root in MACHINE_CLASS_ROOTS]
        )
        findings: list[Finding] = []
        for class_root in self.context.class_roots():
            # A user's handler may name a class only that user registered, so
            # the user's own views are asked before the machine's.
            own_views: list[_ClassView] = (
                [(class_root.hive, ""), (class_root.hive, _WOW64_KEY)]
                if class_root.username
                else []
            )
            findings.extend(
                self._handler_findings(class_root, [*own_views, *machine_views])
            )
        return findings

    def _handler_findings(
        self, class_root: ClassRoot, class_views: list[_ClassView]
    ) -> list[Finding]:
        """Report every handler one class root registers for the Explorer subjects."""
        findings: list[Finding] = []
        for subject in _CTX_MENU_SUBJECTS:
            handlers = self.registry.open_key(
                class_root.hive,
                registry_key_join(class_root.key_path, subject, _SHELLEX_SUFFIX),
            )
            if handlers is None:
                continue
            for handler, node in handlers.children():
                path = registry_key_join(
                    class_root.canonical_path, subject, _SHELLEX_SUFFIX, handler
                )
                findings.extend(
                    self.make_finding(
                        path=path,
                        value=self.registry.inproc_server(named, class_views) or named,
                        access=class_root.access,
                    )
                    for named in _named_code(handler, node.get("(Default)"))
                )
        return findings
