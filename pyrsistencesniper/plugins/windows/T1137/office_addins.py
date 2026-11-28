"""Office add-in registrations and the file or COM server DLL each one loads."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.office import (
    CLICK_TO_RUN_MACHINE,
    USER_OFFICE_ROOT,
    application_keys,
)
from pyrsistencesniper.windows.paths import ascii_upper
from pyrsistencesniper.windows.registry import (
    HiveProtocol,
    RegistryNode,
    registry_key_join,
    registry_value_strings,
    registry_value_to_str,
)

_SOFTWARE_ROOTS: tuple[str, ...] = ("", rf"{CLICK_TO_RUN_MACHINE}\Software")
_OFFICE_APPS: tuple[str, ...] = ("Word", "Excel", "PowerPoint", "Outlook", "Access")
_FILE_VALUES: tuple[str, ...] = ("Manifest", "FileName", "Path")

_LOAD_STATES: dict[int, str] = {
    0: "unloaded, loads when a user enables it",
    1: "loaded, skipped at the next startup",
    2: "unloaded, loads at startup once a user enables it",
    3: "loads automatically at application startup",
    8: "unloaded, loads on demand once a user enables it",
    9: "loads on demand",
    16: "loads at the first application start, then on demand",
}


@dataclass(frozen=True, slots=True)
class _View:
    """A registry view: the key it adds below each root, and the name of its servers."""

    key: str
    server_label: str


_VIEWS: tuple[_View, ...] = (
    _View(key="", server_label="COM server"),
    _View(key="Wow6432Node", server_label="32-bit COM server"),
)


@dataclass(frozen=True, slots=True)
class _OfficeRoot:
    """One Office key of one hive, its report path, and where its classes resolve."""

    hive: HiveProtocol
    key_path: str
    reported_prefix: str
    access: AccessLevel
    class_roots: tuple[tuple[HiveProtocol, str], ...]
    views: tuple[_View, ...]


def _describe_load_behavior(raw_behavior: object) -> str:
    """Render a LoadBehavior DWORD as the load state it sets, other data as text."""
    if raw_behavior is None:
        return "absent"
    if isinstance(raw_behavior, int):
        load_state = _LOAD_STATES.get(raw_behavior, "undocumented load state")
        return f"{raw_behavior} ({load_state})"
    return f"{registry_value_to_str(raw_behavior) or ''} (unrecognized)"


@register_plugin
class OfficeAddins(WindowsPlugin):
    """Reports each Office add-in registration by the file or COM server it loads."""

    definition = CheckDefinition(
        id="office_addins",
        technique="Office Add-in Registration",
        mitre_id="T1137.006",
        description=(
            "Each add-in key under an Office application's Addins key names code that "
            "application loads: the file of a Manifest, FileName or Path value or, for "
            "a COM add-in, the DLL its ProgID or CLSID leads to in Software\\Classes. "
            "LoadBehavior sets when it loads."
        ),
    )

    def run(self) -> list[Finding]:
        """Report every add-in the machine, ClickToRun and per-user keys register."""
        return [
            finding
            for office_root in self._office_roots()
            for addin_path, node in self._registrations(office_root)
            for finding in self._addin_findings(office_root, addin_path, node)
        ]

    def _office_roots(self) -> Iterator[_OfficeRoot]:
        """Yield the machine's Office keys per view, then each user's in both views."""
        machine_classes: tuple[tuple[HiveProtocol, str], ...] = ()
        software = self.context.machine_hive("SOFTWARE")
        if software is not None:
            machine_classes = tuple(
                (software, registry_key_join(software_root, "Classes"))
                for software_root in _SOFTWARE_ROOTS
            )
            for view in _VIEWS:
                for software_root in _SOFTWARE_ROOTS:
                    yield _OfficeRoot(
                        software,
                        registry_key_join(software_root, view.key, r"Microsoft\Office"),
                        r"HKLM\SOFTWARE",
                        AccessLevel.SYSTEM,
                        machine_classes,
                        (view,),
                    )
        usrclass_hives = {
            profile.username: hive
            for profile, hive in self.context.iter_usrclass_hives()
        }
        for profile, user_hive in self.context.iter_user_hives():
            usrclass = usrclass_hives.get(profile.username)
            user_classes: tuple[tuple[HiveProtocol, str], ...] = (
                () if usrclass is None else ((usrclass, ""),)
            )
            yield _OfficeRoot(
                user_hive,
                USER_OFFICE_ROOT,
                f"HKU\\{profile.username}",
                AccessLevel.USER,
                (*user_classes, *machine_classes),
                _VIEWS,
            )

    def _registrations(
        self, office_root: _OfficeRoot
    ) -> Iterator[tuple[str, RegistryNode]]:
        """Yield the reported path and key of every add-in below one Office key."""
        for application in _OFFICE_APPS:
            for application_key in application_keys(office_root.key_path, application):
                addins_path = f"{application_key}\\Addins"
                addins = self.registry.open_key(office_root.hive, addins_path)
                if addins is None:
                    continue
                for addin, node in addins.children():
                    yield f"{office_root.reported_prefix}\\{addins_path}\\{addin}", node

    def _addin_findings(
        self, office_root: _OfficeRoot, addin_path: str, node: RegistryNode
    ) -> list[Finding]:
        """Report an add-in's files, else its COM servers if it carries LoadBehavior."""
        raw_behavior = node.get("LoadBehavior")
        load_state = f"LoadBehavior: {_describe_load_behavior(raw_behavior)}"
        findings = [
            self.make_finding(
                path=f"{addin_path}\\{value_name}",
                value=file_path,
                access=office_root.access,
                description=self._described(load_state),
            )
            for value_name in _FILE_VALUES
            for file_path in registry_value_strings(node.get(value_name))
        ]
        if findings or raw_behavior is None:
            return findings
        return self._com_addin_findings(office_root, addin_path, node.name, load_state)

    def _com_addin_findings(
        self, office_root: _OfficeRoot, addin_path: str, addin: str, load_state: str
    ) -> list[Finding]:
        """Report each DLL a COM add-in loads, else its unresolved class or ProgID."""
        clsid = (
            addin
            if addin.startswith("{")
            else self._progid_clsid(addin, office_root.class_roots)
        )
        servers = self._servers(clsid, office_root)
        if servers:
            return [
                self.make_finding(
                    path=addin_path,
                    value=server,
                    access=office_root.access,
                    description=self._described(
                        f"{load_state}; {view.server_label} {clsid}"
                    ),
                )
                for server, view in servers
            ]
        unresolved = (
            f"COM class {clsid} registers no in-process server"
            if clsid
            else f"ProgID {addin} registers no COM class"
        )
        return [
            self.make_finding(
                path=addin_path,
                value=clsid or addin,
                access=office_root.access,
                description=self._described(
                    f"{load_state}; {unresolved} in the hives that were read"
                ),
                command="",
            )
        ]

    def _servers(self, clsid: str, office_root: _OfficeRoot) -> list[tuple[str, _View]]:
        """Return each distinct DLL of the class, with the first view that names it."""
        servers: dict[str, tuple[str, _View]] = {}
        for view in office_root.views:
            view_roots = [
                (hive, registry_key_join(class_root, view.key))
                for hive, class_root in office_root.class_roots
            ]
            server = self.registry.inproc_server(clsid, view_roots)
            if server:
                servers.setdefault(ascii_upper(server), (server, view))
        return list(servers.values())

    def _described(self, details: str) -> str:
        """Return the check's description with one add-in's details appended."""
        return f"{self.definition.description} ({details})"

    def _progid_clsid(
        self, progid: str, class_roots: tuple[tuple[HiveProtocol, str], ...]
    ) -> str:
        """Return the CLSID an add-in ProgID maps to, or empty when unregistered."""
        for hive, class_root in class_roots:
            clsid = self.registry.default_value(
                hive, registry_key_join(class_root, progid, "CLSID")
            )
            if clsid.startswith("{"):
                return clsid
        return ""
