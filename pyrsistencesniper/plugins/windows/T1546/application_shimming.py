"""Custom shim databases: the ones installed, and the executables bound to them."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget, read_targets
from pyrsistencesniper.windows.paths import expand_env_vars
from pyrsistencesniper.windows.registry import registry_value_to_str

_APPCOMPAT_FLAGS_KEY = r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags"
_INSTALLED_SDB_KEY = rf"{_APPCOMPAT_FLAGS_KEY}\InstalledSDB"
_DATABASE_PATH_VALUE = "DatabasePath"
_DATABASE_EXTENSION = ".sdb"


@register_plugin
class InstalledSdb(WindowsPlugin):
    """Reports the file of every shim database registered under InstalledSDB."""

    definition = CheckDefinition(
        id="installed_sdb",
        technique="Application Shimming",
        mitre_id="T1546.011",
        description=(
            "InstalledSDB registers a custom application compatibility database. "
            "A shim database can inject a DLL or redirect execution whenever the "
            "shimmed program starts. Windows ships its shims inside the system "
            "database, so an entry here is always a database someone installed."
        ),
        targets=(
            RegistryTarget(
                path=rf"SOFTWARE\{_INSTALLED_SDB_KEY}",
                values=_DATABASE_PATH_VALUE,
                scope=HiveScope.HKLM,
                recurse=True,
            ),
        ),
    )


@register_plugin
class ShimCustom(WindowsPlugin):
    """Reports each custom shim database bound to an executable name."""

    definition = CheckDefinition(
        id="shim_custom",
        technique="Application Shimming",
        mitre_id="T1546.011",
        description=(
            "AppCompatFlags\\Custom binds an executable name to one or more custom "
            "shim databases. Each value name is a .sdb whose shims apply when that "
            "executable starts, so this key names what a custom shim targets."
        ),
        targets=(
            RegistryTarget(
                path=rf"SOFTWARE\{_APPCOMPAT_FLAGS_KEY}\Custom",
                scope=HiveScope.HKLM,
                recurse=True,
                report_names=True,
            ),
        ),
    )

    def run(self) -> list[Finding]:
        """Report each bound database with the .sdb InstalledSDB registers for it."""
        return [
            self.make_finding(
                path=hit.path,
                value=hit.value,
                access=hit.access,
                command="",
                resolve_target=self._database_file(hit.value),
            )
            for hit in read_targets(self.definition.targets, self.context)
            if hit.value.lower().endswith(_DATABASE_EXTENSION)
        ]

    def _database_file(self, binding: str) -> str:
        """Return the file InstalledSDB registers for a bound database, if any."""
        database_id = binding[: -len(_DATABASE_EXTENSION)]
        installed = self.context.machine_key(
            "SOFTWARE", rf"{_INSTALLED_SDB_KEY}\{database_id}"
        )
        if installed is None:
            return ""
        database_path = registry_value_to_str(installed.get(_DATABASE_PATH_VALUE))
        return expand_env_vars(database_path or "")
