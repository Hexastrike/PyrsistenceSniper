"""Detections for the Startup folders and the registry values that relocate them."""

from __future__ import annotations

from dataclasses import replace

from pyrsistencesniper.core.ledger import record_artifact_failure
from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import HiveScope, RegistryTarget
from pyrsistencesniper.windows.paths import expand_env_vars, image_relative_path
from pyrsistencesniper.windows.registry import (
    HiveProtocol,
    registry_key_join,
    registry_value_strings,
)
from pyrsistencesniper.windows.shortcut import (
    describe_shortcut_entry,
    resolve_shortcut_target,
)

_EXPLORER_KEY = r"Microsoft\Windows\CurrentVersion\Explorer"
_USER_SHELL_FOLDERS_KEY = f"{_EXPLORER_KEY}\\User Shell Folders"
_SHELL_FOLDERS_KEY = f"{_EXPLORER_KEY}\\Shell Folders"
_COMMON_STARTUP_VALUE = "Common Startup"
_USER_STARTUP_VALUE = "Startup"

_DEFAULT_COMMON_STARTUP = r"ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
_DEFAULT_USER_STARTUP = (
    r"Users\{username}\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
)

# A redirect turns every file in the target directory into a hashed, PE-parsed
# finding. The densest Start Menu folder measured on a loaded workstation holds
# 24 files, so 256 clears any real Startup folder by an order of magnitude and
# still refuses to walk a 4,609-file redirect.
_MAX_ENTRIES_PER_FOLDER = 256

# A registry value has no useful length limit, and the ledger shows this text
# on one report line.
_MAX_REPORTED_PATH_CHARS = 260


def _folder_identity(windows_path: str) -> str:
    """Return a folder path in the form every spelling of that folder shares."""
    return image_relative_path(windows_path).rstrip("\\").casefold()


def _is_redirect(finding: Finding) -> bool:
    """Report whether a Startup value names a folder other than the default one."""
    if finding.access_gained is AccessLevel.SYSTEM:
        username, default = "", _DEFAULT_COMMON_STARTUP
    else:
        # The engine reports a per-user value under HKU\<profile name>.
        username = finding.path.split("\\")[1]
        default = _DEFAULT_USER_STARTUP.format(username=username)
    named = expand_env_vars(finding.value, username)
    return _folder_identity(named) != _folder_identity(default)


# One check owns the files and the other the redirect, so that no file is
# listed twice: this one walks the folder in use, redirected or not.
@register_plugin
class StartupFolder(WindowsPlugin):
    """Reports every file in the Startup folder the machine and each profile use."""

    definition = CheckDefinition(
        id="startup_folder",
        technique="Startup Folder",
        mitre_id="T1547.001",
        description=(
            "Programs and shortcuts in the per-user and system-wide Startup folders "
            "run automatically at logon."
        ),
    )

    def run(self) -> list[Finding]:
        """Report the files of the machine-wide Startup folder, then of each user's."""
        named = self._named_folder(
            self.context.machine_hive("SOFTWARE"), "", _COMMON_STARTUP_VALUE
        )
        findings = self._folder_findings(
            named or _DEFAULT_COMMON_STARTUP, AccessLevel.SYSTEM
        )
        # A profile whose hive is missing or unreadable still has a Startup
        # folder that runs, so it is walked at the default location.
        user_hives = {
            profile.username: hive for profile, hive in self.context.iter_user_hives()
        }
        for profile in self.context.user_profiles:
            username = profile.username
            named = self._named_folder(
                user_hives.get(username), "Software", _USER_STARTUP_VALUE, username
            )
            default = _DEFAULT_USER_STARTUP.format(username=username)
            findings.extend(
                self._folder_findings(named or default, AccessLevel.USER, username)
            )
        return findings

    def _named_folder(
        self,
        hive: HiveProtocol | None,
        hive_root: str,
        value_name: str,
        username: str = "",
    ) -> str:
        """Return the folder the shell folder values name, empty when they name none."""
        if hive is None:
            return ""
        for key in (_USER_SHELL_FOLDERS_KEY, _SHELL_FOLDERS_KEY):
            node = self.registry.open_key(hive, registry_key_join(hive_root, key))
            named = registry_value_strings(node.get(value_name)) if node else []
            if named:
                return expand_env_vars(named[0], username)
        return ""

    def _folder_findings(
        self, startup_path: str, access: AccessLevel, username: str = ""
    ) -> list[Finding]:
        """Report every file of one Startup folder as an entry that runs at logon."""
        folder = self.filesystem.resolve(startup_path)
        if folder is None:
            record_artifact_failure(
                self.definition.id,
                startup_path[:_MAX_REPORTED_PATH_CHARS],
                "the Startup folder is not a path inside the image, so the files "
                "that run from it were not examined",
            )
            return []
        findings: list[Finding] = []
        for entry in self._folder_files(folder, _MAX_ENTRIES_PER_FOLDER):
            artifact = self.filesystem.image_relative(entry)
            target, arguments = resolve_shortcut_target(
                self.definition.id, entry, artifact, username
            )
            findings.append(
                self.make_finding(
                    path=artifact,
                    value=describe_shortcut_entry(entry, target, arguments),
                    access=access,
                    resolve_target=target or artifact,
                )
            )
        return findings


@register_plugin
class ShellFoldersStartup(WindowsPlugin):
    """Reports each Startup value that names a folder other than the default one."""

    definition = CheckDefinition(
        id="shell_folders_startup",
        technique="Shell Folders Startup Redirect",
        mitre_id="T1547.001",
        description=(
            "The Startup values under Shell Folders and User Shell Folders name the "
            "Startup folder, so redirecting one makes every file in the new directory "
            "run at logon. The files in it are listed by the startup_folder check."
        ),
        targets=(
            RegistryTarget(
                path=f"SOFTWARE\\{_USER_SHELL_FOLDERS_KEY}",
                values=_COMMON_STARTUP_VALUE,
                scope=HiveScope.HKLM,
            ),
            RegistryTarget(
                path=f"Software\\{_SHELL_FOLDERS_KEY}",
                values=_USER_STARTUP_VALUE,
                scope=HiveScope.HKU,
            ),
            RegistryTarget(
                path=f"Software\\{_USER_SHELL_FOLDERS_KEY}",
                values=_USER_STARTUP_VALUE,
                scope=HiveScope.HKU,
            ),
        ),
    )

    def run(self) -> list[Finding]:
        """Report the declared Startup values that leave the default folder."""
        # The value names a folder, so there is no command line to resolve.
        return [
            replace(finding, command="")
            for finding in super().run()
            if _is_redirect(finding)
        ]
