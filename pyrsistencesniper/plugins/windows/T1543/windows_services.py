"""Checks for the image and the service DLL every Windows service runs."""

from __future__ import annotations

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.registry import RegistryNode, registry_value_to_str
from pyrsistencesniper.windows.timeline import EventLogTime

_KERNEL_DRIVER = 0x1
_FILE_SYSTEM_DRIVER = 0x2
_RECOGNIZER_DRIVER = 0x8
_DRIVER_SERVICE_TYPES = frozenset(
    {_KERNEL_DRIVER, _FILE_SYSTEM_DRIVER, _RECOGNIZER_DRIVER}
)
_DRIVER_IMAGE_DIRECTORY = r"\SystemRoot\System32\drivers"
_SERVICE_INSTALLED_EVENT = 7045


# The type is parsed from its text so that a number stored as a string still
# counts: a driver key with a mistyped Type is better reported than passed over.
def _implied_driver_image(service_name: str, node: RegistryNode) -> str | None:
    """Name the .sys a driver service boot-loads when it declares no ImagePath."""
    try:
        service_type = int(registry_value_to_str(node.get("Type")) or "", 0)
    except ValueError:
        return None
    return f"{service_name}.sys" if service_type in _DRIVER_SERVICE_TYPES else None


# Event 7045 carries the service's display name: key
# GoogleUpdaterService149.0.7814.5 appears as "Google Updater Service
# (GoogleUpdaterService149.0.7814.5)". Every identifier the record could carry is
# offered, and the executor keeps whichever one hits.
def _installation_evidence(
    service_name: str, node: RegistryNode, image_path: str | None
) -> tuple[EventLogTime, ...]:
    """Name the 7045 installation records that could date this service."""
    identifiers = [("ServiceName", service_name)]
    display_name = registry_value_to_str(node.get("DisplayName"))
    if display_name is not None and display_name != service_name:
        identifiers.append(("ServiceName", display_name))
    if image_path:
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
        references=(
            "https://docs.microsoft.com/en-us/windows/win32/services/service-programs",
        ),
    )

    def run(self) -> list[Finding]:
        """Report the image of every service of the active control set."""
        findings: list[Finding] = []
        for service_name, node in self.context.services():
            image_path = registry_value_to_str(node.get("ImagePath"))
            if image_path is not None:
                findings.append(
                    self.make_finding(
                        path=f"{self.context.service_path(service_name)}\\ImagePath",
                        value=image_path,
                        access=AccessLevel.SYSTEM,
                        time_evidence=_installation_evidence(
                            service_name, node, image_path
                        ),
                    )
                )
                continue
            driver_image = _implied_driver_image(service_name, node)
            if driver_image is not None:
                findings.append(
                    self._implied_driver_finding(service_name, node, driver_image)
                )
        return findings

    def _implied_driver_finding(
        self, service_name: str, node: RegistryNode, driver_image: str
    ) -> Finding:
        """Report a driver service whose image only its own key name identifies."""
        return self.make_finding(
            path=self.context.service_path(service_name),
            value=driver_image,
            access=AccessLevel.SYSTEM,
            description=(
                "Driver service registered without an ImagePath value. Windows "
                f"boot-loads {_DRIVER_IMAGE_DIRECTORY}\\{driver_image} by naming "
                "convention, so kernel code runs with no registry value naming it."
            ),
            resolve_target=f"{_DRIVER_IMAGE_DIRECTORY}\\{driver_image}",
            time_evidence=_installation_evidence(service_name, node, None),
        )


# ServiceDll lies in the Parameters subkey, two keys below Services, and a
# recurse target reads the direct subkeys only.
@register_plugin
class WindowsServiceDll(WindowsPlugin):
    """Reports the ServiceDll of every service whose Parameters subkey names one."""

    definition = CheckDefinition(
        id="windows_service_dll",
        technique="Windows Service (ServiceDll)",
        mitre_id="T1543.003",
        description=(
            "A svchost.exe-hosted service loads the DLL its ServiceDll value names "
            "when the service starts."
        ),
        references=(
            "https://docs.microsoft.com/en-us/windows/win32/services/service-programs",
        ),
    )

    def run(self) -> list[Finding]:
        """Report the ServiceDll of every service of the active control set."""
        findings: list[Finding] = []
        for service_name, node in self.context.services():
            parameters = node.child("Parameters")
            if parameters is None:
                continue
            service_dll = registry_value_to_str(parameters.get("ServiceDll"))
            if service_dll is None:
                continue
            findings.append(
                self.make_finding(
                    path=(
                        f"{self.context.service_path(service_name)}"
                        "\\Parameters\\ServiceDll"
                    ),
                    value=service_dll,
                    access=AccessLevel.SYSTEM,
                    time_evidence=_installation_evidence(
                        service_name, node, registry_value_to_str(node.get("ImagePath"))
                    ),
                )
            )
        return findings
