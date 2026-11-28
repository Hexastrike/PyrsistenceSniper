"""Shell verbs and shell extension handlers registered on the Recycle Bin class."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.context import ClassRoot
from pyrsistencesniper.windows.paths import expand_env_vars
from pyrsistencesniper.windows.registry import registry_key_join, registry_value_strings

_RECYCLE_BIN_KEY = r"CLSID\{645FF040-5081-101B-9F08-00AA002F954E}"
_VERB_COMMAND_KEYS: tuple[str, ...] = (
    rf"{_RECYCLE_BIN_KEY}\shell\open\command",
    rf"{_RECYCLE_BIN_KEY}\shell\empty\command",
    rf"{_RECYCLE_BIN_KEY}\shell\explore\command",
)
_HANDLER_TYPE_KEYS: tuple[str, ...] = (
    rf"{_RECYCLE_BIN_KEY}\shellex\ContextMenuHandlers",
    rf"{_RECYCLE_BIN_KEY}\shellex\DragDropHandlers",
)


def _names_class_or_file(text: str) -> bool:
    """Report whether a handler string names a class by CLSID or a file by path."""
    return text.startswith("{") or "\\" in text


@register_plugin
class RecycleBinComExtension(WindowsPlugin):
    """Reports Recycle Bin verb commands and handlers, also those named by key alone."""

    definition = CheckDefinition(
        id="recycle_bin_com_extension",
        technique="Recycle Bin COM Extension Handler",
        mitre_id="T1546.015",
        description=(
            "Shell verb commands and shell extension handlers registered on the "
            "Recycle Bin's CLSID run when a user opens, empties or right-clicks the "
            "Recycle Bin or right-drags files onto it: in Explorer from the native "
            "view, and in 32-bit programs such as their file dialogs from the "
            "Wow6432Node view. A registration in a user's own classes overrides the "
            "machine's and needs no administrator rights."
        ),
    )

    def run(self) -> list[Finding]:
        """Report what the machine and each user registered, in both views."""
        findings: list[Finding] = []
        for class_root in self.context.class_roots():
            findings.extend(self._view_findings(class_root, wow64=False))
            findings.extend(self._view_findings(class_root.wow64_view(), wow64=True))
        return findings

    def _view_findings(self, view: ClassRoot, wow64: bool) -> list[Finding]:
        """Report the verb commands and handlers one view of a class root registers."""
        findings: list[Finding] = []
        for command_key in _VERB_COMMAND_KEYS:
            findings.extend(self._verb_commands(view, command_key))
        for handler_type_key in _HANDLER_TYPE_KEYS:
            findings.extend(self._handlers(view, handler_type_key, wow64))
        return findings

    def _verb_commands(self, view: ClassRoot, command_key: str) -> list[Finding]:
        """Report each string the default value of one verb's command key holds."""
        node = self.registry.open_key(
            view.hive, registry_key_join(view.key_path, command_key)
        )
        if node is None:
            return []
        return [
            self.make_finding(
                path=f"{view.canonical_path}\\{command_key}",
                value=command,
                access=view.access,
            )
            for command in registry_value_strings(node.get("(Default)"))
        ]

    def _handlers(
        self, view: ClassRoot, handler_type_key: str, wow64: bool
    ) -> list[Finding]:
        """Report each class or file a handler names by key name or default value."""
        handlers = self.registry.open_key(
            view.hive, registry_key_join(view.key_path, handler_type_key)
        )
        if handlers is None:
            return []
        handlers_path = f"{view.canonical_path}\\{handler_type_key}"
        findings: list[Finding] = []
        for handler_name, handler in handlers.children():
            handler_path = f"{handlers_path}\\{handler_name}"
            named = [
                (f"{handler_path}\\(Default)", text)
                for text in registry_value_strings(handler.get("(Default)"))
                if _names_class_or_file(text)
            ]
            named_by_value = {
                class_or_file.casefold() for _path, class_or_file in named
            }
            if (
                handler_name.startswith("{")
                and handler_name.casefold() not in named_by_value
            ):
                named.insert(0, (handler_path, handler_name))
            findings.extend(
                self.make_finding(
                    path=path,
                    value=class_or_file,
                    access=view.access,
                    resolve_target=expand_env_vars(
                        self.context.view_inproc_server(view, class_or_file, wow64),
                        view.username,
                    ),
                )
                for path, class_or_file in named
            )
        return findings
