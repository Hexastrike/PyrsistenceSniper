"""Detect persistence via Office default templates and global template folders."""

from __future__ import annotations

from collections.abc import Iterator

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin

_USER_TEMPLATE_FILES: tuple[str, ...] = (
    r"AppData\Roaming\Microsoft\Templates\Normal.dotm",
    r"AppData\Roaming\Microsoft\Templates\NormalEmail.dotm",
)

_USER_TEMPLATE_FOLDERS: tuple[str, ...] = (
    r"AppData\Roaming\Microsoft\Word\STARTUP",
    r"AppData\Roaming\Microsoft\Excel\XLSTART",
)

_OFFICE_INSTALL_ROOTS: tuple[str, ...] = (
    r"Program Files\Microsoft Office",
    r"Program Files (x86)\Microsoft Office",
)

_CLICK_TO_RUN_DIRECTORY = "root"

_MACHINE_TEMPLATE_FOLDERS: tuple[str, ...] = ("STARTUP", "XLSTART")

# Word loads every file in STARTUP and Excel opens every file in XLSTART, so
# every file in those folders is listed. A real install holds a handful of
# vendor add-ins there, so this bound is an order of magnitude above any
# legitimate folder and still refuses to hash one an attacker filled.
_MAX_ENTRIES_PER_FOLDER = 128


@register_plugin
class OfficeTemplates(WindowsPlugin):
    """Reports the default templates and startup-folder files Office auto-loads."""

    definition = CheckDefinition(
        id="office_templates",
        technique="Office Default Templates",
        mitre_id="T1137.001",
        description=(
            "Normal.dotm (Word) and every file in the Word STARTUP and Excel "
            "XLSTART global template folders load automatically on application "
            "start, so a macro embedded in one runs every time the application "
            "opens."
        ),
    )

    def run(self) -> list[Finding]:
        """Report the templates and startup-folder files Office loads at launch."""
        return [
            *self._file_findings(self._machine_files(), AccessLevel.SYSTEM),
            *self._file_findings(self._user_files(), AccessLevel.USER),
        ]

    # Click-to-Run nests the program directory under "root" while the MSI layout
    # does not, and the version folder is named per release, so the install roots
    # are found by walking.
    def _machine_files(self) -> Iterator[str]:
        """Yield the files in the STARTUP and XLSTART folders of every install."""
        for install_root in _OFFICE_INSTALL_ROOTS:
            for parent in (install_root, f"{install_root}\\{_CLICK_TO_RUN_DIRECTORY}"):
                parent_directory = self.filesystem.resolve(parent)
                if parent_directory is None:
                    continue
                for program_directory in self.filesystem.directories(parent_directory):
                    for folder_name in _MACHINE_TEMPLATE_FOLDERS:
                        yield from self._folder_artifacts(
                            f"{parent}\\{program_directory.name}\\{folder_name}"
                        )

    def _user_files(self) -> Iterator[str]:
        """Yield each user's default templates and the files of their load folders."""
        for profile in self.context.user_profiles:
            home = f"Users\\{profile.username}"
            for template in _USER_TEMPLATE_FILES:
                artifact = f"{home}\\{template}"
                if self.filesystem.exists(artifact):
                    yield artifact
            for folder in _USER_TEMPLATE_FOLDERS:
                yield from self._folder_artifacts(f"{home}\\{folder}")

    # The folder goes through resolve(): a folder that is a link out of the
    # image resolves to nothing, so nothing outside the image is listed.
    def _folder_artifacts(self, folder: str) -> list[str]:
        """Return the image paths of the files in a folder Office loads wholesale."""
        return [
            self.filesystem.image_relative(entry)
            for entry in self._folder_files(
                self.filesystem.resolve(folder), _MAX_ENTRIES_PER_FOLDER
            )
        ]
