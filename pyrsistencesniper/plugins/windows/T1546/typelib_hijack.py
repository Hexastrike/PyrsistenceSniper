"""Per-user TypeLib registrations, which override the machine's type libraries."""

from __future__ import annotations

import re
from collections.abc import Iterator

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.paths import expand_env_vars
from pyrsistencesniper.windows.registry import RegistryNode, registry_value_to_str

_SCRIPT_MONIKER = "script:"
_RESOURCE_INDEX_RE = re.compile(r"\\\d+$")
_PLATFORMS: tuple[str, ...] = ("win32", "win64")


def _library_file(registered_value: str, username: str) -> str:
    """Return the file a TypeLib registration points at, ready to look up on disk."""
    if registered_value.lower().startswith(_SCRIPT_MONIKER):
        return ""
    return expand_env_vars(_RESOURCE_INDEX_RE.sub("", registered_value), username)


def _registrations(typelib: RegistryNode) -> Iterator[tuple[str, str]]:
    """Yield the key path below TypeLib and the library of every registration."""
    for guid, guid_node in typelib.children():
        for version, version_node in guid_node.children():
            for lcid, lcid_node in version_node.children():
                for platform in _PLATFORMS:
                    platform_node = lcid_node.child(platform)
                    if platform_node is None:
                        continue
                    library = registry_value_to_str(platform_node.get("(Default)"))
                    if library is not None:
                        yield f"{guid}\\{version}\\{lcid}\\{platform}", library


@register_plugin
class TypeLibHijack(WindowsPlugin):
    """Reports every type library a user registered in their own classes."""

    definition = CheckDefinition(
        id="typelib_hijack",
        technique="TypeLib COM Hijacking",
        mitre_id="T1546.015",
        description=(
            "A TypeLib entry under HKCU\\Software\\Classes\\TypeLib overrides the "
            "machine-wide registration, so a user can repoint a type library at a path "
            "of their choosing without administrator rights."
        ),
    )

    def run(self) -> list[Finding]:
        """Report the library behind each user's TypeLib registrations."""
        findings: list[Finding] = []
        for profile, hive in self.context.iter_usrclass_hives():
            typelib = self.registry.open_key(hive, "TypeLib")
            if typelib is None:
                continue
            findings.extend(
                self.make_finding(
                    path=(
                        f"HKU\\{profile.username}\\Software\\Classes\\TypeLib"
                        f"\\{key_path}"
                    ),
                    value=library,
                    access=AccessLevel.USER,
                    resolve_target=_library_file(library, profile.username),
                )
                for key_path, library in _registrations(typelib)
            )
        return findings
