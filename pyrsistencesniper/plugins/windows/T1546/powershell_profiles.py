"""PowerShell profile scripts that every session of a host or a user loads."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.context import UserProfile
from pyrsistencesniper.windows.paths import ascii_lower
from pyrsistencesniper.windows.registry import HiveProtocol, registry_value_to_str

_ALL_HOSTS_PROFILE = "profile.ps1"
_HOST_PROFILE_SUFFIX = f"_{_ALL_HOSTS_PROFILE}"

_WINDOWS_POWERSHELL_HOMES: tuple[str, ...] = (
    r"Windows\System32\WindowsPowerShell\v1.0",
    r"Windows\SysWOW64\WindowsPowerShell\v1.0",
)
_POWERSHELL_INSTALL_ROOTS: tuple[str, ...] = (
    r"Program Files\PowerShell",
    r"Program Files (x86)\PowerShell",
)


def _is_profile_script(file_name: str) -> bool:
    """Report whether a file is profile.ps1 or a host's <ShellId>_profile.ps1."""
    folded = ascii_lower(file_name)
    return folded == _ALL_HOSTS_PROFILE or (
        folded.endswith(_HOST_PROFILE_SUFFIX)
        and len(folded) > len(_HOST_PROFILE_SUFFIX)
    )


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

    def run(self) -> list[Finding]:
        """Report the profile scripts of every $PSHOME and of each user's Documents."""
        machine_scripts = self._profile_scripts(self._machine_homes())
        user_scripts = self._profile_scripts(self._user_script_folders())
        return [
            *self._file_findings(machine_scripts, AccessLevel.SYSTEM),
            *self._file_findings(user_scripts, AccessLevel.USER),
        ]

    def _machine_homes(self) -> list[Path | None]:
        """Return both Windows PowerShell homes and each folder of an install root."""
        homes = [self.filesystem.resolve(home) for home in _WINDOWS_POWERSHELL_HOMES]
        for install_root in _POWERSHELL_INSTALL_ROOTS:
            root = self.filesystem.resolve(install_root)
            if root is not None:
                homes.extend(self.filesystem.directories(root))
        return homes

    def _user_script_folders(self) -> list[Path | None]:
        """Return each Documents folder's WindowsPowerShell and PowerShell folder."""
        hives = {
            profile.username: hive for profile, hive in self.context.iter_user_hives()
        }
        return [
            self.filesystem.resolve(rf"{documents}\{folder_name}")
            for profile in self.context.user_profiles
            for documents in self._documents_folders(
                profile, hives.get(profile.username)
            )
            for folder_name in ("WindowsPowerShell", "PowerShell")
        ]

    def _documents_folders(
        self, profile: UserProfile, hive: HiveProtocol | None
    ) -> list[str]:
        """Return the Documents folder NTUSER.DAT names, else each one it could be."""
        default = rf"{profile.home}\Documents"
        if hive is not None:
            return [self._recorded_documents(profile, hive) or default]
        return [default, *self._onedrive_documents(profile.home)]

    def _onedrive_documents(self, home: str) -> list[str]:
        """Return the Documents folder of each OneDrive folder in a home folder."""
        home_folder = self.filesystem.resolve(home)
        if home_folder is None:
            return []
        return [
            rf"{home}\{entry.name}\Documents"
            for entry in self.filesystem.directories(home_folder)
            if ascii_lower(entry.name).startswith("onedrive")
        ]

    def _recorded_documents(self, profile: UserProfile, hive: HiveProtocol) -> str:
        """Return the Documents folder User Shell Folders records, else empty."""
        shell_folders = self.registry.open_key(
            hive,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders",
        )
        if shell_folders is None:
            return ""
        documents = registry_value_to_str(shell_folders.get("Personal"))
        return "" if documents is None else profile.expand_variables(documents)

    def _profile_scripts(self, folders: Iterable[Path | None]) -> list[str]:
        """Return the image path of each profile script directly in the folders."""
        return [
            self.filesystem.image_relative(entry)
            for folder in folders
            if folder is not None
            for entry in self.filesystem.files(folder)
            if _is_profile_script(entry.name)
        ]
