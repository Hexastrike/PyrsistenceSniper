"""Checks for the image a Windows service runs and the DLL its host process loads."""

from __future__ import annotations

import re
from collections import Counter

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.registry import RegistryNode, registry_value_to_str
from pyrsistencesniper.windows.timeline import EventLogTime

_KERNEL_DRIVER = 0x1
_FILE_SYSTEM_DRIVER = 0x2
_RECOGNIZER_DRIVER = 0x8
_DRIVER_SERVICE_TYPES: frozenset[int] = frozenset(
    {_KERNEL_DRIVER, _FILE_SYSTEM_DRIVER, _RECOGNIZER_DRIVER}
)
_DWORD_SIZE = 4
_DWORD_AS_TEXT = re.compile(
    r"0[xX](?P<hex>[0-9a-fA-F]{1,8})|(?P<decimal>[1-9][0-9]{0,9})"
)
_DRIVER_IMAGE_DIRECTORY = r"\SystemRoot\System32\drivers"
_SERVICE_INSTALLED_EVENT = 7045

_SERVICE_PROGRAMS_REFERENCE = (
    "https://learn.microsoft.com/en-us/windows/win32/services/service-programs"
)


def _service_type(raw_type: object) -> int | None:
    """Return a service's Type as the SCM reads it, or from text that spells a DWORD."""
    if isinstance(raw_type, int):
        return raw_type
    if isinstance(raw_type, bytes):
        if len(raw_type) > _DWORD_SIZE:
            return None
        return int.from_bytes(raw_type, "little")
    spelled = _DWORD_AS_TEXT.fullmatch(registry_value_to_str(raw_type) or "")
    if spelled is None:
        return None
    if spelled["hex"] is not None:
        return int(spelled["hex"], 16)
    return int(spelled["decimal"])


def _match_key(text: str) -> str:
    """Fold text as event log matching does: casefolded, leading backslashes dropped."""
    return text.casefold().lstrip("\\")


def _shared_image_paths(services: list[tuple[str, RegistryNode]]) -> frozenset[str]:
    """Return the match keys of the ImagePaths that more than one service carries."""
    services_per_image = Counter(
        _match_key(image_path)
        for _service_name, service in services
        if (image_path := registry_value_to_str(service.get("ImagePath")))
    )
    return frozenset(key for key, count in services_per_image.items() if count > 1)


def _installation_evidence(
    service_name: str, service: RegistryNode, shared_image_paths: frozenset[str]
) -> tuple[EventLogTime, ...]:
    """Name a service's 7045 records by key name, display name or unshared ImagePath."""
    identifiers = [("ServiceName", service_name)]
    display_name = registry_value_to_str(service.get("DisplayName"))
    if display_name is not None and display_name.casefold() != service_name.casefold():
        identifiers.append(("ServiceName", display_name))
    image_path = registry_value_to_str(service.get("ImagePath"))
    if image_path is not None and _match_key(image_path) not in shared_image_paths:
        identifiers.append(("ImagePath", image_path))
    return tuple(
        EventLogTime(
            channel="System",
            event_ids=(_SERVICE_INSTALLED_EVENT,),
            match_field=match_field,
            match_value=match_value,
        )
        for match_field, match_value in identifiers
    )


def _service_dll(service: RegistryNode) -> tuple[str, str] | None:
    """Return the value path and DLL svchost uses, the key's if Parameters is absent."""
    parameters = service.child("Parameters")
    if parameters is None:
        value_path, dll_key = "ServiceDll", service
    else:
        value_path, dll_key = r"Parameters\ServiceDll", parameters
    service_dll = registry_value_to_str(dll_key.get("ServiceDll"))
    return None if service_dll is None else (value_path, service_dll)


@register_plugin
class WindowsServiceImagePath(WindowsPlugin):
    """Reports each service's ImagePath, or the driver image its key name implies."""

    definition = CheckDefinition(
        id="windows_service_image_path",
        technique="Windows Service (ImagePath)",
        mitre_id="T1543.003",
        description=(
            "ImagePath names the executable or driver image Windows loads for a "
            "service, at boot or when the service is started."
        ),
        references=(_SERVICE_PROGRAMS_REFERENCE,),
    )

    def run(self) -> list[Finding]:
        """Report the image of every service of the active control set."""
        services = list(self.context.services())
        shared_image_paths = _shared_image_paths(services)
        findings: list[Finding] = []
        for service_name, service in services:
            evidence = _installation_evidence(service_name, service, shared_image_paths)
            image_path = registry_value_to_str(service.get("ImagePath"))
            if image_path is not None:
                findings.append(
                    self._image_path_finding(service_name, image_path, evidence)
                )
            elif _service_type(service.get("Type")) in _DRIVER_SERVICE_TYPES:
                findings.append(self._implied_driver_finding(service_name, evidence))
        return findings

    def _image_path_finding(
        self, service_name: str, image_path: str, evidence: tuple[EventLogTime, ...]
    ) -> Finding:
        """Report the image a service's ImagePath value names."""
        return self.make_finding(
            path=f"{self.context.service_path(service_name)}\\ImagePath",
            value=image_path,
            access=AccessLevel.SYSTEM,
            time_evidence=evidence,
        )

    def _implied_driver_finding(
        self, service_name: str, evidence: tuple[EventLogTime, ...]
    ) -> Finding:
        """Report the image Windows loads for a driver service lacking an ImagePath."""
        driver_image = f"{service_name}.sys"
        implied_path = f"{_DRIVER_IMAGE_DIRECTORY}\\{driver_image}"
        return self.make_finding(
            path=self.context.service_path(service_name),
            value=driver_image,
            access=AccessLevel.SYSTEM,
            description=(
                "Driver service without an ImagePath value. When the driver starts, "
                f"Windows loads {implied_path}, the image its key name implies."
            ),
            resolve_target=implied_path,
            time_evidence=evidence,
        )


@register_plugin
class WindowsServiceDll(WindowsPlugin):
    """Reports the ServiceDll of Parameters, or of a service key with no Parameters."""

    definition = CheckDefinition(
        id="windows_service_dll",
        technique="Windows Service (ServiceDll)",
        mitre_id="T1543.003",
        description=(
            "A svchost.exe-hosted service loads the DLL its ServiceDll value names "
            "when the service starts."
        ),
        references=(_SERVICE_PROGRAMS_REFERENCE,),
    )

    def run(self) -> list[Finding]:
        """Report the ServiceDll of every service of the active control set."""
        services = list(self.context.services())
        shared_image_paths = _shared_image_paths(services)
        findings: list[Finding] = []
        for service_name, service in services:
            located = _service_dll(service)
            if located is None:
                continue
            value_path, service_dll = located
            findings.append(
                self.make_finding(
                    path=f"{self.context.service_path(service_name)}\\{value_path}",
                    value=service_dll,
                    access=AccessLevel.SYSTEM,
                    time_evidence=_installation_evidence(
                        service_name, service, shared_image_paths
                    ),
                )
            )
        return findings
