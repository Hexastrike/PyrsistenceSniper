"""Detect Office add-in registrations in the machine, ClickToRun and per-user keys."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.office import (
    CLICK_TO_RUN_MACHINE,
    MACHINE_OFFICE_ROOTS,
    USER_OFFICE_ROOT,
    application_keys,
)
from pyrsistencesniper.windows.registry import (
    MACHINE_CLASS_ROOTS,
    HiveProtocol,
    RegistryNode,
    registry_key_join,
    registry_value_strings,
    registry_value_to_str,
)

_OFFICE_APPS: tuple[str, ...] = ("Word", "Excel", "PowerPoint", "Outlook", "Access")

_REGISTRATION_VALUES: tuple[str, ...] = ("Manifest", "FileName", "Path")

_USRCLASS_CLASS_ROOTS: tuple[str, ...] = ("", "Wow6432Node")
_SOFTWARE_CLASS_ROOTS: tuple[str, ...] = (
    *MACHINE_CLASS_ROOTS,
    *(f"{CLICK_TO_RUN_MACHINE}\\Software\\{root}" for root in MACHINE_CLASS_ROOTS),
)

_LOAD_BEHAVIORS: dict[int, str] = {
    0: "registered but not loaded",
    1: "loaded, no startup load",
    2: "loads at application startup, currently disconnected",
    3: "loads automatically at application startup",
    8: "loads on demand, currently disconnected",
    9: "loads on demand",
    16: "loads once on first use, then on demand",
}


@dataclass(frozen=True, slots=True)
class _OfficeRoot:
    """One Office key of one hive, and how the add-ins below it are reported."""

    hive: HiveProtocol
    key_path: str
    reported_prefix: str
    access: AccessLevel
    # Where a COM add-in's ProgID and class are looked up, the first match winning
    class_roots: tuple[tuple[HiveProtocol, str], ...]


def _describe_load_behavior(raw_value: object) -> str:
    """Render a LoadBehavior value as the load state Office reads it as."""
    if raw_value is None:
        return "absent"
    text = registry_value_to_str(raw_value) or ""
    try:
        behavior = int(text, 0)
    except ValueError:
        return f"{text} (unrecognized)"
    return f"{behavior} ({_LOAD_BEHAVIORS.get(behavior, 'undocumented load state')})"


@register_plugin
class OfficeAddins(WindowsPlugin):
    """Reports each Office add-in registration by the file or COM server it loads."""

    definition = CheckDefinition(
        id="office_addins",
        technique="Office Add-in Registration",
        mitre_id="T1137.006",
        description=(
            "Office add-in registrations under per-application Addins keys load code "
            "at application startup, either directly through a Manifest, FileName or "
            "Path value or, for a classic COM add-in, through the ProgID to CLSID to "
            "InprocServer32 chain in Software\\Classes. LoadBehavior records whether "
            "the add-in loads automatically."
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

    # A user's own class registration overrides the machine's, so a per-user
    # add-in is resolved through UsrClass.dat before the SOFTWARE hive.
    def _office_roots(self) -> Iterator[_OfficeRoot]:
        """Yield every Office key that can hold add-ins, the machine's first."""
        machine_classes: tuple[tuple[HiveProtocol, str], ...] = ()
        software = self.context.machine_hive("SOFTWARE")
        if software is not None:
            machine_classes = tuple(
                (software, class_root) for class_root in _SOFTWARE_CLASS_ROOTS
            )
            for key_path in MACHINE_OFFICE_ROOTS:
                yield _OfficeRoot(
                    software,
                    key_path,
                    "HKLM\\SOFTWARE",
                    AccessLevel.SYSTEM,
                    machine_classes,
                )
        usrclass_hives = {
            profile.username: hive
            for profile, hive in self.context.iter_usrclass_hives()
        }
        for profile, user_hive in self.context.iter_user_hives():
            usrclass = usrclass_hives.get(profile.username)
            user_classes: tuple[tuple[HiveProtocol, str], ...] = ()
            if usrclass is not None:
                user_classes = tuple(
                    (usrclass, class_root) for class_root in _USRCLASS_CLASS_ROOTS
                )
            yield _OfficeRoot(
                user_hive,
                USER_OFFICE_ROOT,
                f"HKU\\{profile.username}",
                AccessLevel.USER,
                (*user_classes, *machine_classes),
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
        """Report the files one add-in key names, or failing those its COM class."""
        raw_behavior = node.get("LoadBehavior")
        load_state = f"LoadBehavior: {_describe_load_behavior(raw_behavior)}"
        findings = [
            self.make_finding(
                path=f"{addin_path}\\{value_name}",
                value=image,
                access=office_root.access,
                description=self._described(load_state),
            )
            for value_name in _REGISTRATION_VALUES
            for image in registry_value_strings(node.get(value_name))
        ]
        # A key naming no file and carrying no LoadBehavior loads nothing.
        if findings or raw_behavior is None:
            return findings
        return [self._com_addin_finding(office_root, addin_path, node.name, load_state)]

    # A class that cannot be followed is still reported: the hive that registers
    # it may be the one the collection lacks, and the add-in still loads.
    def _com_addin_finding(
        self, office_root: _OfficeRoot, addin_path: str, addin: str, load_state: str
    ) -> Finding:
        """Report a COM add-in by its DLL, or by the class or ProgID left unresolved."""
        clsid = (
            addin
            if addin.startswith("{")
            else self._progid_clsid(addin, office_root.class_roots)
        )
        server = self.registry.inproc_server(clsid, office_root.class_roots)
        if server:
            return self.make_finding(
                path=addin_path,
                value=server,
                access=office_root.access,
                description=self._described(f"{load_state}; COM server {clsid}"),
            )
        unresolved = (
            f"COM class {clsid} registers no in-process server"
            if clsid
            else f"ProgID {addin} registers no COM class"
        )
        return self.make_finding(
            path=addin_path,
            value=clsid or addin,
            access=office_root.access,
            description=self._described(
                f"{load_state}; {unresolved} in the hives that were read"
            ),
            command="",
        )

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
