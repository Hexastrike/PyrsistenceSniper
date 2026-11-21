"""Custom shim databases: the ones installed, and the executables bound to them."""

from __future__ import annotations

import dataclasses

from pyrsistencesniper.core.models import CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget
from pyrsistencesniper.windows.paths import expand_env_vars
from pyrsistencesniper.windows.registry import registry_value_to_str

_APPCOMPAT = r"Microsoft\Windows NT\CurrentVersion\AppCompatFlags"
_INSTALLED_SDB = rf"{_APPCOMPAT}\InstalledSDB"
_DATABASE_PATH = "DatabasePath"
_SDB_SUFFIX = ".sdb"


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
                path=rf"SOFTWARE\{_INSTALLED_SDB}",
                values=_DATABASE_PATH,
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
            "shim databases. Each value name is the .sdb that runs when that "
            "executable starts, so this key names what a custom shim targets."
        ),
        targets=(
            RegistryTarget(
                path=rf"SOFTWARE\{_APPCOMPAT}\Custom",
                scope=HiveScope.HKLM,
                recurse=True,
                report_names=True,
            ),
        ),
    )

    # The binding names a database and runs nothing itself, so the file columns
    # describe the database InstalledSDB registers and never the shimmed program.
    def run(self) -> list[Finding]:
        """Report every database bound to an executable, with its file to inspect."""
        return [
            dataclasses.replace(
                finding, command="", resolve_target=self._database_file(finding.value)
            )
            for finding in super().run()
            if finding.value.lower().endswith(_SDB_SUFFIX)
        ]

    def _database_file(self, binding: str) -> str:
        """Return the file InstalledSDB registers for a bound database, if any."""
        database_id = binding[: -len(_SDB_SUFFIX)]
        installed = self.context.machine_key(
            "SOFTWARE", rf"{_INSTALLED_SDB}\{database_id}"
        )
        if installed is None:
            return ""
        return expand_env_vars(
            registry_value_to_str(installed.get(_DATABASE_PATH)) or ""
        )
