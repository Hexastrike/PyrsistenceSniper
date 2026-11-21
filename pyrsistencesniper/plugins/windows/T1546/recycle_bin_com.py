"""Shell verbs and shell extension handlers registered on the Recycle Bin class."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.context import ClassRoot
from pyrsistencesniper.windows.paths import expand_env_vars
from pyrsistencesniper.windows.registry import (
    registry_key_join,
    registry_value_strings,
)

_RECYCLE_BIN_KEY = r"CLSID\{645FF040-5081-101B-9F08-00AA002F954E}"
_VERBS: tuple[str, ...] = ("open", "empty", "explore")
_HANDLER_KEYS: tuple[str, ...] = (
    r"shellex\ContextMenuHandlers",
    r"shellex\DragDropHandlers",
)


@register_plugin
class RecycleBinComExtension(WindowsPlugin):
    """Reports verb commands and extension handlers set on the Recycle Bin class."""

    definition = CheckDefinition(
        id="recycle_bin_com_extension",
        technique="Recycle Bin COM Extension Handler",
        mitre_id="T1546.015",
        description=(
            "Shell verb commands and shell extension handlers registered on the "
            "Recycle Bin's CLSID run in Explorer when a user opens, empties or "
            "right-clicks the Recycle Bin. A registration in a user's own classes "
            "overrides the machine's and needs no administrator rights."
        ),
    )

    # Hand-written because a handler may be registered by key name alone, with
    # no value at all, which a target selecting values cannot report.
    def run(self) -> list[Finding]:
        """Report what the machine and each user registered on the Recycle Bin."""
        findings: list[Finding] = []
        for root in self.context.class_roots():
            for verb in _VERBS:
                findings.extend(
                    self.make_finding(path=path, value=command, access=root.access)
                    for path, command in self._default_values(
                        root, rf"{_RECYCLE_BIN_KEY}\shell\{verb}\command"
                    )
                )
            for handler_key in _HANDLER_KEYS:
                findings.extend(
                    self._handlers(root, rf"{_RECYCLE_BIN_KEY}\{handler_key}")
                )
        return findings

    def _default_values(self, root: ClassRoot, key: str) -> list[tuple[str, str]]:
        """Return the reported path and each string of one key's default value."""
        node = self.registry.open_key(root.hive, registry_key_join(root.key_path, key))
        if node is None:
            return []
        path = f"{root.canonical_path}\\{key}"
        return [(path, text) for text in registry_value_strings(node.get("(Default)"))]

    # A handler subkey names its class in its key name or in its default value,
    # and the other half is often a caption. Only what names a class or a file
    # is reported, and both halves are when they name different things.
    def _handlers(self, root: ClassRoot, handlers_key: str) -> list[Finding]:
        """Report every handler one shellex key of a class root registers."""
        handlers = self.registry.open_key(
            root.hive, registry_key_join(root.key_path, handlers_key)
        )
        if handlers is None:
            return []
        handlers_path = f"{root.canonical_path}\\{handlers_key}"
        findings: list[Finding] = []
        for handler, node in handlers.children():
            named = [
                (f"{handlers_path}\\{handler}\\(Default)", text)
                for text in registry_value_strings(node.get("(Default)"))
                if text.startswith("{") or "\\" in text
            ]
            registered = {text.casefold() for _path, text in named}
            if handler.startswith("{") and handler.casefold() not in registered:
                named.insert(0, (f"{handlers_path}\\{handler}", handler))
            findings.extend(
                self.make_finding(
                    path=path,
                    value=code,
                    access=root.access,
                    resolve_target=self._server(root, code),
                )
                for path, code in named
            )
        return findings

    def _server(self, root: ClassRoot, clsid: str) -> str:
        """Return the DLL a handler CLSID loads, its own class root asked first."""
        own = self.registry.inproc_server(clsid, [(root.hive, root.key_path)])
        return expand_env_vars(own or self.context.inproc_server(clsid), root.username)
