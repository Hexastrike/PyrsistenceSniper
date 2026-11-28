"""ErrorHandler.cmd: the script Windows Setup runs when it hits a fatal error."""

from __future__ import annotations

from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin

_ERROR_HANDLER_SCRIPT = r"Windows\Setup\Scripts\ErrorHandler.cmd"


@register_plugin
class ErrorHandlerCmd(WindowsPlugin):
    """Reports the Windows Setup error script when the image holds one."""

    definition = CheckDefinition(
        id="error_handler_cmd",
        technique="ErrorHandler.cmd Persistence",
        mitre_id="T1546",
        description=(
            "Windows Setup runs %WINDIR%\\Setup\\Scripts\\ErrorHandler.cmd with local "
            "system permission when it encounters a fatal error. Windows ships "
            "without this file."
        ),
        references=(
            "https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/"
            "add-a-custom-script-to-windows-setup",
        ),
    )

    def run(self) -> list[Finding]:
        """Report the script as one SYSTEM row when the image holds it as a file."""
        if not self.filesystem.exists(_ERROR_HANDLER_SCRIPT):
            return []
        return self._file_findings([_ERROR_HANDLER_SCRIPT], AccessLevel.SYSTEM)
