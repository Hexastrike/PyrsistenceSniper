"""Check for the password filter DLLs LSA loads as notification packages."""

from __future__ import annotations

from dataclasses import replace

from pyrsistencesniper.core.models import CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget
from pyrsistencesniper.windows.paths import library_path, system32_library_file


@register_plugin
class LsaPasswordFilter(WindowsPlugin):
    """Reports every LSA notification package, the stock ones included."""

    definition = CheckDefinition(
        id="lsa_password_filter",
        technique="LSA Password Filter",
        mitre_id="T1556.002",
        description=(
            "LSA password filter DLLs (Notification Packages) are called on every "
            "password change with the new password in plaintext. The stock packages "
            "are 'scecli' and, on Windows Server, 'rassfm'."
        ),
        targets=(
            RegistryTarget(
                path=r"SYSTEM\{controlset}\Control\Lsa",
                values="Notification Packages",
                scope=HiveScope.HKLM,
            ),
        ),
    )

    def _package_dll(self, package_name: str) -> str:
        """Return the file LoadLibraryExW opens for a package, with System32 as cwd."""
        module_path = library_path(package_name.rstrip(" "))
        loaded_dll = system32_library_file(module_path)
        folder, folder_end, _ = package_name.rpartition("\\")
        if not folder_end or loaded_dll == module_path or module_path.startswith("\\"):
            return loaded_dll
        folder_path = folder.replace("/", "\\")
        altered_search_path = system32_library_file(rf"{folder_path}\{module_path}")
        if self.filesystem.exists(altered_search_path):
            return altered_search_path
        return loaded_dll

    def run(self) -> list[Finding]:
        """Report each package, resolved at the file LSA tries to load for it."""
        return [
            replace(
                finding,
                command="",
                resolve_target=self._package_dll(finding.value),
            )
            for finding in super().run()
        ]
