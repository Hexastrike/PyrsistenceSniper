"""Detect Group Policy script persistence via scripts.ini and psscripts.ini."""

from __future__ import annotations

import codecs
import re
from collections.abc import Iterator

from pyrsistencesniper.core.filesystem import read_bounded
from pyrsistencesniper.core.ledger import record_artifact_failure
from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin

_GP_DIRECTORY = r"Windows\System32\GroupPolicy"
_GP_USERS_DIRECTORY = r"Windows\System32\GroupPolicyUsers"

_MAX_INI_BYTES = 1 << 20
# A section name is repeated in every description, and an image sets its length.
_MAX_SECTION_CHARS = 64

_USER_SCRIPT_FILES: tuple[tuple[str, str, AccessLevel], ...] = (
    (r"User\Scripts\scripts.ini", "User", AccessLevel.USER),
    (r"User\Scripts\psscripts.ini", "User (PowerShell)", AccessLevel.USER),
)

_SCRIPT_FILES: tuple[tuple[str, str, AccessLevel], ...] = (
    (r"Machine\Scripts\scripts.ini", "Machine", AccessLevel.SYSTEM),
    (r"Machine\Scripts\psscripts.ini", "Machine (PowerShell)", AccessLevel.SYSTEM),
    *_USER_SCRIPT_FILES,
)

_SECTION_PATTERN = re.compile(r"^\[(?P<name>[^\]]*)\]")
_COMMENT_PREFIXES: tuple[str, ...] = (";", "#")
_COMMAND_KEY = "cmdline"
_PARAMETERS_KEY = "parameters"


# No branch can raise: the bytes come from the image, and a decode error would
# cost the findings of every other file. A UTF-16 file without a byte order
# mark is read little-endian, as Windows writes it, whatever the host's order.
def _decode_ini_text(raw_bytes: bytes) -> str:
    """Decode INI bytes the way Windows' own profile parser tolerates them."""
    if raw_bytes.startswith(codecs.BOM_UTF8):
        return raw_bytes.decode("utf-8-sig", errors="replace")
    if raw_bytes.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return raw_bytes.decode("utf-16", errors="replace")
    if b"\x00" in raw_bytes:
        return raw_bytes.decode("utf-16-le", errors="replace")
    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return raw_bytes.decode("cp1252", errors="replace")


def _parse_ini_text(text: str) -> tuple[dict[str, list[tuple[str, str]]], int]:
    """Split INI text into per-section pairs, counting the lines that hold none."""
    sections: dict[str, list[tuple[str, str]]] = {}
    unreadable_lines = 0
    current_section: list[tuple[str, str]] | None = None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(_COMMENT_PREFIXES):
            continue
        section_match = _SECTION_PATTERN.match(line)
        if section_match is not None:
            current_section = sections.setdefault(
                section_match.group("name").strip(), []
            )
            continue
        key_name, separator, raw_value = line.partition("=")
        if not separator or not key_name.strip() or current_section is None:
            unreadable_lines += 1
            continue
        current_section.append((key_name.strip(), raw_value.strip()))

    return sections, unreadable_lines


def _script_commands(section_items: list[tuple[str, str]]) -> list[str]:
    """Return each CmdLine of a section joined with the Parameters of its index."""
    values: dict[str, str] = {}
    for key_name, value in section_items:
        values.setdefault(key_name.lower(), value)

    commands: list[str] = []
    for key_name, command_line in section_items:
        key_lower = key_name.lower()
        if not key_lower.endswith(_COMMAND_KEY) or not command_line:
            continue
        index = key_lower.removesuffix(_COMMAND_KEY)
        parameters = values.get(f"{index}{_PARAMETERS_KEY}", "")
        commands.append(f"{command_line} {parameters}" if parameters else command_line)
    return commands


@register_plugin
class GpScripts(WindowsPlugin):
    """Reports every CmdLine the local Group Policy script INI files register."""

    definition = CheckDefinition(
        id="gp_scripts",
        technique="Group Policy Scripts",
        mitre_id="T1037.001",
        description=(
            "Group Policy scripts.ini and psscripts.ini define startup/shutdown and "
            "logon/logoff scripts, so a CmdLine entry runs at boot or at logon."
        ),
    )

    def run(self) -> list[Finding]:
        """Report the scripts of the machine GPO and of each per-user local GPO."""
        return [
            finding
            for ini_path, scope_label, access in self._ini_files()
            for finding in self._ini_findings(ini_path, scope_label, access)
        ]

    def _ini_files(self) -> Iterator[tuple[str, str, AccessLevel]]:
        """Yield the image path, scope label and access of each script INI file."""
        for relative_path, scope_label, access in _SCRIPT_FILES:
            yield f"{_GP_DIRECTORY}\\{relative_path}", scope_label, access
        users_directory = self.filesystem.resolve(_GP_USERS_DIRECTORY)
        if users_directory is None:
            return
        for account_directory in self.filesystem.directories(users_directory):
            account = account_directory.name
            for relative_path, scope_label, access in _USER_SCRIPT_FILES:
                yield (
                    f"{_GP_USERS_DIRECTORY}\\{account}\\{relative_path}",
                    f"{scope_label}, local GPO for {account}",
                    access,
                )

    def _ini_findings(
        self, ini_path: str, scope_label: str, access: AccessLevel
    ) -> list[Finding]:
        """Report every script one Group Policy INI file registers, by section."""
        host_path = self.filesystem.resolve(ini_path)
        if host_path is None:
            return []
        try:
            raw_bytes = read_bounded(host_path, _MAX_INI_BYTES)
        except (OSError, ValueError) as error:
            record_artifact_failure(self.definition.id, ini_path, error)
            return []

        sections, unreadable_lines = _parse_ini_text(_decode_ini_text(raw_bytes))
        if unreadable_lines:
            record_artifact_failure(
                self.definition.id,
                ini_path,
                f"{unreadable_lines} line(s) held no key=value pair and were not read",
            )
        return [
            self.make_finding(
                path=ini_path,
                value=command,
                access=access,
                description=(
                    f"{self.definition.description} (scope: {scope_label}; "
                    f"section: [{section[:_MAX_SECTION_CHARS]}])"
                ),
            )
            for section, section_items in sections.items()
            for command in _script_commands(section_items)
        ]
