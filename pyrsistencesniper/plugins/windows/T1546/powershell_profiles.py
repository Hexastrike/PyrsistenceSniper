"""PowerShell profile scripts that every session of a host or a user loads."""

from __future__ import annotations

from pathlib import Path

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.context import UserProfile
from pyrsistencesniper.windows.paths import expand_env_vars
from pyrsistencesniper.windows.registry import HiveProtocol, registry_value_to_str

# Every host loads profile.ps1 plus its own Microsoft.<Host>_profile.ps1, so the
# directories are enumerated by suffix. That also finds the ISE and VSCode
# profiles.
_PROFILE_FILE_SUFFIX = "profile.ps1"

_WINDOWS_POWERSHELL_HOMES: tuple[str, ...] = (
    r"Windows\System32\WindowsPowerShell\v1.0",
    r"Windows\SysWOW64\WindowsPowerShell\v1.0",
)

# $PSHOME for PowerShell Core is versioned (7, 7-preview, 6), so the install
# roots are found by walking.
_POWERSHELL_CORE_INSTALL_ROOTS: tuple[str, ...] = (
    r"Program Files\PowerShell",
    r"Program Files (x86)\PowerShell",
)

_USER_PROFILE_DIRECTORIES: tuple[str, ...] = ("WindowsPowerShell", "PowerShell")

_DEFAULT_DOCUMENTS = "Documents"

# The redirection a user set, then the location Explorer last resolved it to.
_SHELL_FOLDERS_KEYS: tuple[str, ...] = (
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders",
)
_DOCUMENTS_VALUE = "Personal"

_ONEDRIVE_PREFIX = "onedrive"


@register_plugin
class PowerShellProfiles(WindowsPlugin):
    """Reports each profile script in a $PSHOME or a user's Documents folders."""

    definition = CheckDefinition(
        id="powershell_profiles",
        technique="PowerShell Profile",
        mitre_id="T1546.013",
        description=(
            "PowerShell profile scripts (profile.ps1, "
            "Microsoft.PowerShell_profile.ps1) run at the start of every PowerShell "
            "session, system-wide or per user, for both Windows PowerShell and "
            "PowerShell Core."
        ),
    )

    # Every folder is reached through resolve(): a Documents or profile folder
    # may be a link, and resolve() refuses one that leads out of the image.
    def run(self) -> list[Finding]:
        """Report every PowerShell profile script a session would auto-load."""
        machine_scripts = [
            script
            for home in self._machine_homes()
            for script in self._profile_scripts(home)
        ]
        hives = {
            profile.username: hive for profile, hive in self.context.iter_user_hives()
        }
        user_scripts = [
            script
            for profile in self.context.user_profiles
            for documents in self._documents_folders(
                profile, hives.get(profile.username)
            )
            for directory_name in _USER_PROFILE_DIRECTORIES
            for script in self._profile_scripts(
                self.filesystem.resolve(f"{documents}\\{directory_name}")
            )
        ]
        return [
            *self._file_findings(machine_scripts, AccessLevel.SYSTEM),
            *self._file_findings(user_scripts, AccessLevel.USER),
        ]

    def _machine_homes(self) -> list[Path | None]:
        """Return every $PSHOME on the image, for Windows PowerShell and Core alike."""
        homes = [self.filesystem.resolve(home) for home in _WINDOWS_POWERSHELL_HOMES]
        for install_root in _POWERSHELL_CORE_INSTALL_ROOTS:
            root = self.filesystem.resolve(install_root)
            if root is not None:
                homes.extend(self.filesystem.directories(root))
        return homes

    def _documents_folders(
        self, profile: UserProfile, hive: HiveProtocol | None
    ) -> list[str]:
        """Return every Documents folder this user's profile scripts could sit in."""
        # $PROFILE follows the MyDocuments shell folder, which OneDrive Known
        # Folder Move repoints out of the profile root, so the recorded
        # redirection is authoritative and the default path only a fallback.
        home = f"Users\\{profile.username}"
        folders = [f"{home}\\{_DEFAULT_DOCUMENTS}"]
        redirected = self._redirected_documents(profile, hive)
        if redirected:
            folders.append(redirected)
        # An image whose NTUSER.DAT was never collected still shows the sync root
        # on disk, so the redirected profile scripts stay reachable without it.
        home_directory = self.filesystem.resolve(home)
        if home_directory is not None:
            folders.extend(
                f"{home}\\{entry.name}\\{_DEFAULT_DOCUMENTS}"
                for entry in self.filesystem.directories(home_directory)
                if entry.name.casefold().startswith(_ONEDRIVE_PREFIX)
            )
        return folders

    def _redirected_documents(
        self, profile: UserProfile, hive: HiveProtocol | None
    ) -> str:
        """Read the user's MyDocuments location out of their own NTUSER.DAT."""
        if hive is None:
            return ""
        for key_path in _SHELL_FOLDERS_KEYS:
            node = self.registry.open_key(hive, key_path)
            documents = (
                registry_value_to_str(node.get(_DOCUMENTS_VALUE)) if node else ""
            )
            if documents:
                return expand_env_vars(documents, profile.username).rstrip("\\")
        return ""

    def _profile_scripts(self, directory: Path | None) -> list[str]:
        """Return the image path of every profile script one directory holds."""
        if directory is None:
            return []
        return [
            self.filesystem.image_relative(entry)
            for entry in self.filesystem.files(directory)
            if entry.name.casefold().endswith(_PROFILE_FILE_SUFFIX)
        ]
