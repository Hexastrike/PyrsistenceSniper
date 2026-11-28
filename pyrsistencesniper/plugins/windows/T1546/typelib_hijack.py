"""Per-user TypeLib registrations, which take precedence over the machine's."""

from __future__ import annotations

import re
from collections.abc import Iterator

from pyrsistencesniper.core.models import CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.paths import expand_env_vars
from pyrsistencesniper.windows.registry import (
    RegistryNode,
    registry_key_join,
    registry_value_to_str,
)

_RESOURCE_INDEX_RE = re.compile(r"\\[0-9]+\Z")


def _library_file(library: str, username: str) -> str:
    """Return the file a TypeLib registration loads, or empty for a script: moniker."""
    if library.lower().startswith("script:"):
        return ""
    return expand_env_vars(_RESOURCE_INDEX_RE.sub("", library), username)


def _registrations(typelib: RegistryNode) -> Iterator[tuple[str, str]]:
    """Yield the key path below TypeLib and the library of every registration."""
    for libid, libid_node in typelib.children():
        for version, version_node in libid_node.children():
            for lcid, lcid_node in version_node.children():
                for platform in ("win32", "win64"):
                    platform_node = lcid_node.child(platform)
                    if platform_node is None:
                        continue
                    library = registry_value_to_str(platform_node.get("(Default)"))
                    if library is not None:
                        yield f"{libid}\\{version}\\{lcid}\\{platform}", library


@register_plugin
class TypeLibHijack(WindowsPlugin):
    """Reports every type library a user registered in their own classes."""

    definition = CheckDefinition(
        id="typelib_hijack",
        technique="TypeLib COM Hijacking",
        mitre_id="T1546.015",
        description=(
            "A TypeLib entry under HKCU\\Software\\Classes\\TypeLib takes precedence "
            "over any machine-wide registration of the same library, so a user can "
            "point a type library at any file or scriptlet without administrator "
            "rights."
        ),
    )

    def run(self) -> list[Finding]:
        """Report the library behind each user's TypeLib registrations."""
        findings: list[Finding] = []
        for class_root in self.context.user_class_roots():
            typelib = self.registry.open_key(
                class_root.hive, registry_key_join(class_root.key_path, "TypeLib")
            )
            if typelib is None:
                continue
            findings.extend(
                self.make_finding(
                    path=f"{class_root.canonical_path}\\TypeLib\\{key_path}",
                    value=library,
                    access=class_root.access,
                    command="",
                    resolve_target=_library_file(library, class_root.username),
                )
                for key_path, library in _registrations(typelib)
            )
        return findings
