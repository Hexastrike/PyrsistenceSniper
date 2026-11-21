"""COM class hijacks: TreatAs redirections and per-user servers shadowing a class."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.paths import expand_env_vars, parse_command
from pyrsistencesniper.windows.registry import (
    RegistryNode,
    registry_key_join,
    registry_value_to_str,
)

_TREAT_AS_KEY = "TreatAs"
_SERVER_KEYS: tuple[str, ...] = ("InprocServer32", "LocalServer32")

# The CLSID key of each registry view below a class root, native view first.
_CLSID_KEYS: tuple[str, ...] = ("CLSID", r"Wow6432Node\CLSID")

_SHADOW_DESCRIPTION = (
    "A per-user CLSID registers a COM server for a class that is also "
    "registered machine-wide. Activation resolves the user hive first, so "
    "every process using the class loads this server, and writing it requires "
    "no administrator rights."
)


@dataclass(frozen=True, slots=True)
class _ClsidView:
    """One CLSID key, the path it is reported under, and who may write it."""

    tree: RegistryNode
    canonical_path: str
    access: AccessLevel


def _registered(clsid_node: RegistryNode, subkey: str) -> str | None:
    """Return the default value of one subkey of a CLSID, None when it has none."""
    node = clsid_node.child(subkey)
    return registry_value_to_str(node.get("(Default)")) if node else None


def _server_image(clsid_node: RegistryNode) -> str:
    """Return the COM server image a CLSID registers, in-process server first."""
    for server_key in _SERVER_KEYS:
        server = _registered(clsid_node, server_key)
        if server is not None:
            return expand_env_vars(parse_command(server).target or server)
    return ""


def _forwarded_server(views: list[_ClsidView], target_clsid: str) -> str:
    """Return the COM server image that a TreatAs target ultimately loads."""
    # A bare CLSID matches nothing on disk: left unresolved, the signer stays
    # empty and every allowlist rule naming a signer degrades to a partial match.
    # All views are searched because a TreatAs forwards across the machine/user
    # boundary in both directions.
    for view in views:
        target_node = view.tree.child(target_clsid)
        server_image = _server_image(target_node) if target_node else ""
        if server_image:
            return server_image
    return ""


def _hijack_values(
    clsid_node: RegistryNode, *, shadows_machine_class: bool
) -> Iterator[tuple[str, str]]:
    """Yield the subkey and value pairs on one CLSID that constitute a hijack."""
    # TreatAs is always reported: it exists only to redirect activation and stays
    # rare, 17 entries across all four CLSID views of a live Windows 11 profile.
    # A server key is reported only when a per-user CLSID shadows a machine class,
    # because the override is what makes it the technique. Reporting every
    # per-user server key instead surfaced 69 stock OneDrive, Paint and shell
    # registrations at MEDIUM on that same host.
    hijack_keys = (_TREAT_AS_KEY, *(_SERVER_KEYS if shadows_machine_class else ()))
    for key_name in hijack_keys:
        value = _registered(clsid_node, key_name)
        if value is not None:
            yield key_name, value


@register_plugin
class ComHijack(WindowsPlugin):
    """Reports TreatAs redirections and per-user servers that shadow a machine class."""

    definition = CheckDefinition(
        id="com_treat_as",
        technique="COM Object Hijack",
        mitre_id="T1546.015",
        description=(
            "A TreatAs subkey under a CLSID redirects activation of that COM class to "
            "a different one, so the substitute's server runs whenever the original "
            "CLSID is activated. A per-user CLSID that registers its own server for a "
            "class also registered machine-wide takes over that class for the user."
        ),
    )

    def run(self) -> list[Finding]:
        """Report every CLSID hijack across the machine and per-user views."""
        views = self._clsid_views()
        machine_clsids = frozenset(
            clsid.casefold()
            for view in views
            if view.access is AccessLevel.SYSTEM
            for clsid, _clsid_node in view.tree.children()
        )
        findings: list[Finding] = []
        for view in views:
            findings.extend(self._view_findings(view, views, machine_clsids))
        return findings

    def _view_findings(
        self,
        view: _ClsidView,
        views: list[_ClsidView],
        machine_clsids: frozenset[str],
    ) -> Iterator[Finding]:
        """Yield every hijack recorded under one CLSID key."""
        for clsid, clsid_node in view.tree.children():
            shadows_machine_class = (
                view.access is AccessLevel.USER and clsid.casefold() in machine_clsids
            )
            for key_name, value in _hijack_values(
                clsid_node, shadows_machine_class=shadows_machine_class
            ):
                is_treat_as = key_name == _TREAT_AS_KEY
                yield self.make_finding(
                    path=f"{view.canonical_path}\\{clsid}\\{key_name}",
                    value=value,
                    access=view.access,
                    description="" if is_treat_as else _SHADOW_DESCRIPTION,
                    resolve_target=(
                        _forwarded_server(views, value) if is_treat_as else ""
                    ),
                )

    def _clsid_views(self) -> list[_ClsidView]:
        """Read both CLSID views of every class root, the machine's first."""
        views: list[_ClsidView] = []
        for root in self.context.class_roots():
            # A user's root has always been reported as SOFTWARE\Classes by this
            # check, and rules written against its paths match that spelling.
            reported_root = (
                root.canonical_path
                if root.access is AccessLevel.SYSTEM
                else f"HKU\\{root.username}\\SOFTWARE\\Classes"
            )
            for clsid_key in _CLSID_KEYS:
                tree = self.registry.open_key(
                    root.hive, registry_key_join(root.key_path, clsid_key)
                )
                if tree is not None:
                    views.append(
                        _ClsidView(tree, f"{reported_root}\\{clsid_key}", root.access)
                    )
        return views
