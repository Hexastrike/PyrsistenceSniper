"""COM class hijacks: TreatAs redirections and per-user servers shadowing a class."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.paths import expand_command_line, parse_command
from pyrsistencesniper.windows.registry import (
    RegistryNode,
    registry_key_join,
    registry_value_to_str,
)

_SERVER_KEYS: tuple[str, ...] = ("InprocServer32", "LocalServer32")
_CROSS_BITNESS_SERVER_KEYS: tuple[str, ...] = tuple(reversed(_SERVER_KEYS))


@dataclass(frozen=True, slots=True)
class _ClsidView:
    """One CLSID key of a class root, its reported path, writer, owner and bitness."""

    tree: RegistryNode
    canonical_path: str
    access: AccessLevel
    username: str
    wow64: bool


def _subkey_default(clsid_node: RegistryNode, subkey: str) -> str | None:
    """Return the text of a subkey's default value, None without the subkey or text."""
    node = clsid_node.child(subkey)
    return None if node is None else registry_value_to_str(node.get("(Default)"))


def _server_image(
    clsid_node: RegistryNode, username: str, server_keys: tuple[str, ...]
) -> str:
    """Return a CLSID's first server image in key order, expanded for one user."""
    for server_key in server_keys:
        server = _subkey_default(clsid_node, server_key)
        if server is not None:
            line = expand_command_line(server, username)
            return parse_command(line).target or line
    return ""


def _target_views(
    treat_as_view: _ClsidView, views: list[_ClsidView]
) -> list[_ClsidView]:
    """Order the owner's HKCR views by bitness; a machine TreatAs adds each user's."""
    owner = treat_as_view.username
    candidates = [view for view in views if not owner or view.username in (owner, "")]
    return sorted(
        candidates,
        key=lambda view: (view.wow64 != treat_as_view.wow64, view.username != owner),
    )


def _forwarded_server(
    treat_as_view: _ClsidView, views: list[_ClsidView], target_clsid: str
) -> str:
    """Return the server a TreatAs target starts, local server first across bitness."""
    for view in _target_views(treat_as_view, views):
        target_node = view.tree.child(target_clsid)
        if target_node is None:
            continue
        loading_user = treat_as_view.username or view.username
        server_keys = (
            _CROSS_BITNESS_SERVER_KEYS
            if view.wow64 != treat_as_view.wow64
            else _SERVER_KEYS
        )
        server_image = _server_image(target_node, loading_user, server_keys)
        if server_image:
            return server_image
    return ""


@register_plugin
class ComHijack(WindowsPlugin):
    """Reports TreatAs redirections and per-user servers that shadow a machine class."""

    definition = CheckDefinition(
        id="com_treat_as",
        technique="COM Object Hijack",
        mitre_id="T1546.015",
        description=(
            "A TreatAs subkey under a CLSID redirects activation of that COM class to "
            "the CLSID it names, so the programs that read these classes run the "
            "substitute's server."
        ),
    )

    def run(self) -> list[Finding]:
        """Report every TreatAs and each per-user server shadowing a machine class."""
        views = self._clsid_views()
        machine_clsids = frozenset(
            clsid.casefold()
            for view in views
            if view.access is AccessLevel.SYSTEM
            for clsid, _clsid_node in view.tree.children()
        )
        return [
            finding
            for view in views
            for finding in self._view_findings(view, views, machine_clsids)
        ]

    def _view_findings(
        self,
        view: _ClsidView,
        views: list[_ClsidView],
        machine_clsids: frozenset[str],
    ) -> Iterator[Finding]:
        """Yield the TreatAs of each CLSID in one view, then its shadowing servers."""
        for clsid, clsid_node in view.tree.children():
            treat_as = _subkey_default(clsid_node, "TreatAs")
            if treat_as is not None:
                yield self.make_finding(
                    path=f"{view.canonical_path}\\{clsid}\\TreatAs",
                    value=treat_as,
                    access=view.access,
                    resolve_target=_forwarded_server(view, views, treat_as),
                )
            if view.access is AccessLevel.USER and clsid.casefold() in machine_clsids:
                yield from self._shadowing_servers(view, clsid, clsid_node)

    def _shadowing_servers(
        self, view: _ClsidView, clsid: str, clsid_node: RegistryNode
    ) -> Iterator[Finding]:
        """Yield each server a per-user CLSID registers over a machine class."""
        for server_key in _SERVER_KEYS:
            server = _subkey_default(clsid_node, server_key)
            if server is not None:
                yield self.make_finding(
                    path=f"{view.canonical_path}\\{clsid}\\{server_key}",
                    value=server,
                    access=view.access,
                    description=(
                        "A per-user CLSID registers a COM server for a class that "
                        "is also registered machine-wide. COM reads the user's "
                        "classes before the machine's, so the user's programs that "
                        "use the class load this server, and writing it requires "
                        "no administrator rights."
                    ),
                )

    def _clsid_views(self) -> list[_ClsidView]:
        """Read both CLSID views of every class root, the machine's first."""
        views: list[_ClsidView] = []
        for root in self.context.class_roots():
            for clsid_key in ("CLSID", r"Wow6432Node\CLSID"):
                tree = self.registry.open_key(
                    root.hive, registry_key_join(root.key_path, clsid_key)
                )
                if tree is not None:
                    views.append(
                        _ClsidView(
                            tree=tree,
                            canonical_path=f"{root.canonical_path}\\{clsid_key}",
                            access=root.access,
                            username=root.username,
                            wow64=clsid_key != "CLSID",
                        )
                    )
        return views
