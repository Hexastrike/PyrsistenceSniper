"""Office default templates and the startup folders whose every file Office loads."""

from __future__ import annotations

from collections.abc import Iterator

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin

_USER_TEMPLATES: tuple[str, ...] = (
    r"AppData\Roaming\Microsoft\Templates\Normal.dotm",
    r"AppData\Roaming\Microsoft\Templates\NormalEmail.dotm",
)
_USER_STARTUP_FOLDERS: tuple[str, ...] = (
    r"AppData\Roaming\Microsoft\Word\STARTUP",
    r"AppData\Roaming\Microsoft\Excel\XLSTART",
)
_MACHINE_STARTUP_FOLDERS: tuple[str, ...] = ("STARTUP", "XLSTART")
_OFFICE_INSTALL_ROOTS: tuple[str, ...] = (
    r"Program Files\Microsoft Office",
    r"Program Files (x86)\Microsoft Office",
)
_PROGRAM_FOLDER_PARENTS: tuple[str, ...] = tuple(
    parent
    for install_root in _OFFICE_INSTALL_ROOTS
    for parent in (install_root, rf"{install_root}\root")
)

_MAX_FILES_EXAMINED_PER_FOLDER = 128


@register_plugin
class OfficeTemplates(WindowsPlugin):
    """Reports the default templates and startup-folder files Office auto-loads."""

    definition = CheckDefinition(
        id="office_templates",
        technique="Office Default Templates",
        mitre_id="T1137.001",
        description=(
            "Normal.dotm (Word), NormalEmail.dotm (Outlook) and every file in the "
            "Word STARTUP and Excel XLSTART startup folders load when the application "
            "starts, so their auto macros and add-in code run every time it opens."
        ),
    )

    def run(self) -> list[Finding]:
        """Report the templates and startup-folder files Office loads at launch."""
        return [
            *self._file_findings(self._machine_files(), AccessLevel.SYSTEM),
            *self._file_findings(self._user_files(), AccessLevel.USER),
        ]

    def _machine_files(self) -> Iterator[str]:
        """Yield the STARTUP and XLSTART files of every Office program folder found."""
        for parent in _PROGRAM_FOLDER_PARENTS:
            parent_directory = self.filesystem.resolve(parent)
            if parent_directory is None:
                continue
            for program_folder in self.filesystem.directories(parent_directory):
                for startup_folder in _MACHINE_STARTUP_FOLDERS:
                    yield from self._folder_artifacts(
                        f"{parent}\\{program_folder.name}\\{startup_folder}"
                    )

    def _user_files(self) -> Iterator[str]:
        """Yield the users' default templates and the files of their startup folders."""
        for profile in self.context.user_profiles:
            for template in _USER_TEMPLATES:
                artifact = f"{profile.home}\\{template}"
                if self.filesystem.exists(artifact):
                    yield artifact
            for startup_folder in _USER_STARTUP_FOLDERS:
                yield from self._folder_artifacts(f"{profile.home}\\{startup_folder}")

    def _folder_artifacts(self, folder: str) -> list[str]:
        """Return the image paths of the files in one startup folder, up to the cap."""
        return [
            self.filesystem.image_relative(entry)
            for entry in self._folder_files(
                self.filesystem.resolve(folder), _MAX_FILES_EXAMINED_PER_FOLDER
            )
        ]
