"""Detections for the Startup folders and the registry values that relocate them."""

from __future__ import annotations

from pathlib import Path

from pyrsistencesniper.core.ledger import record_artifact_failure
from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.engine import (
    HiveScope,
    RegistryHit,
    RegistryTarget,
    read_targets,
)
from pyrsistencesniper.windows.paths import (
    ascii_lower,
    expand_env_vars,
    image_relative_path,
    path_drive,
    win32_names,
)
from pyrsistencesniper.windows.registry import HiveProtocol, registry_value_strings
from pyrsistencesniper.windows.shortcut import (
    describe_shortcut_entry,
    resolve_shortcut_target,
)

_USER_SHELL_FOLDERS_KEY = (
    r"Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
)
_NTUSER_USER_SHELL_FOLDERS_KEY = rf"Software\{_USER_SHELL_FOLDERS_KEY}"
_DEFAULT_COMMON_STARTUP = r"ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"
_DEFAULT_USER_STARTUP_FORMAT = (
    r"Users\{username}\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"
)

_MAX_FILES_EXAMINED_PER_FOLDER = 256
_MAX_REPORTED_PATH_CHARS = 260


def _folder_identity(windows_path: str) -> str:
    """Return the folder Win32 opens for a path, drive-less with A to Z lowered."""
    relative = image_relative_path(windows_path)
    names = win32_names(relative)
    return ascii_lower(relative if names is None else "\\".join(names))


def _names_other_drive(windows_path: str) -> bool:
    """Report whether a path names a drive letter other than the system drive C:."""
    drive = path_drive(windows_path)
    return bool(drive) and ascii_lower(drive) != "c:"


def _is_redirect(hit: RegistryHit) -> bool:
    """Report whether a Startup value names a folder other than its default one."""
    if hit.access is AccessLevel.SYSTEM:
        username, default = "", _DEFAULT_COMMON_STARTUP
    else:
        username = hit.path.removeprefix("HKU\\").partition("\\")[0]
        default = _DEFAULT_USER_STARTUP_FORMAT.format(username=username)
    named = expand_env_vars(hit.value, username)
    return _names_other_drive(named) or (
        _folder_identity(named) != _folder_identity(default)
    )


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
        """Report the files of the machine's Startup folder, then of every profile's."""
        common_startup = self._startup_folder(
            self.context.machine_hive("SOFTWARE"),
            _USER_SHELL_FOLDERS_KEY,
            "Common Startup",
            _DEFAULT_COMMON_STARTUP,
        )
        findings = self._folder_findings(common_startup, AccessLevel.SYSTEM)
        user_hives = {
            profile.username: hive for profile, hive in self.context.iter_user_hives()
        }
        for profile in self.context.user_profiles:
            username = profile.username
            user_startup = self._startup_folder(
                user_hives.get(username),
                _NTUSER_USER_SHELL_FOLDERS_KEY,
                "Startup",
                _DEFAULT_USER_STARTUP_FORMAT.format(username=username),
                username,
            )
            findings.extend(
                self._folder_findings(user_startup, AccessLevel.USER, username)
            )
        return findings

    def _startup_folder(
        self,
        hive: HiveProtocol | None,
        key_path: str,
        value_name: str,
        default: str,
        username: str = "",
    ) -> str:
        """Return the folder a User Shell Folders value names, else the default one."""
        if hive is None:
            return default
        node = self.registry.open_key(hive, key_path)
        named = [] if node is None else registry_value_strings(node.get(value_name))
        return expand_env_vars(named[0], username) if named else default

    def _folder_findings(
        self, startup_path: str, access: AccessLevel, username: str = ""
    ) -> list[Finding]:
        """Report every file of one Startup folder as an entry that runs at logon."""
        folder = (
            None
            if _names_other_drive(startup_path)
            else self.filesystem.resolve(startup_path)
        )
        if folder is None:
            record_artifact_failure(
                self.definition.id,
                startup_path[:_MAX_REPORTED_PATH_CHARS],
                "the Startup folder maps to no folder below the image root, so the "
                "files that run from it were left unexamined",
            )
            return []
        return [
            self._entry_finding(entry, access, username)
            for entry in self._folder_files(folder, _MAX_FILES_EXAMINED_PER_FOLDER)
        ]

    def _entry_finding(
        self, entry: Path, access: AccessLevel, username: str
    ) -> Finding:
        """Report one Startup entry by the program it runs, a shortcut by its target."""
        artifact = self.filesystem.image_relative(entry)
        target, arguments = resolve_shortcut_target(
            self.definition.id, entry, artifact, username
        )
        return self.make_finding(
            path=artifact,
            value=describe_shortcut_entry(entry, target, arguments),
            access=access,
            resolve_target=target or artifact,
        )


@register_plugin
class ShellFoldersStartup(WindowsPlugin):
    """Reports each Startup value that names a folder other than the default one."""

    definition = CheckDefinition(
        id="shell_folders_startup",
        technique="Shell Folders Startup Redirect",
        mitre_id="T1547.001",
        description=(
            "The Common Startup and Startup values under User Shell Folders name the "
            "Startup folders, so redirecting one makes the files in the new folder "
            "run at logon. The startup_folder check lists the files in it."
        ),
        targets=(
            RegistryTarget(
                path=rf"SOFTWARE\{_USER_SHELL_FOLDERS_KEY}",
                values="Common Startup",
                scope=HiveScope.HKLM,
            ),
            RegistryTarget(
                path=_NTUSER_USER_SHELL_FOLDERS_KEY,
                values="Startup",
                scope=HiveScope.HKU,
            ),
        ),
    )

    def run(self) -> list[Finding]:
        """Report each Startup value naming another folder; a folder runs no command."""
        return [
            self.make_finding(
                path=hit.path, value=hit.value, access=hit.access, command=""
            )
            for hit in read_targets(self.definition.targets, self.context)
            if _is_redirect(hit)
        ]
