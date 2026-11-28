"""Detect Group Policy script persistence via scripts.ini and psscripts.ini."""

from __future__ import annotations

import codecs
import functools
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import PureWindowsPath

from pyrsistencesniper.core.filesystem import read_bounded
from pyrsistencesniper.core.ledger import record_artifact_failure
from pyrsistencesniper.core.models import AccessLevel, CheckDefinition, Finding
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.windows.base import WindowsPlugin
from pyrsistencesniper.windows.paths import ascii_lower

_GROUP_POLICY_DIRECTORY = "Windows\\System32\\GroupPolicy"
_GROUP_POLICY_USERS_DIRECTORY = "Windows\\System32\\GroupPolicyUsers"
_INI_FILES: tuple[tuple[str, str], ...] = (
    ("scripts.ini", ""),
    ("psscripts.ini", " (PowerShell)"),
)

_MAX_INI_BYTES = 1 << 20
_ANSI_CHARACTERS = {
    byte: bytes([byte]).decode("cp1252", errors="ignore") or chr(byte)
    for byte in range(256)
}
_ANSI_UNIT_BYTES = 1
_UTF16_UNIT_BYTES = 2
_PROFILE_LENGTH_WRAP_BYTES = 1 << 16
_PROFILE_BLANKS = "".join(chr(code) for code in range(ord(" ") + 1))
_GPSCRIPT_BUFFER_UNITS = 780
_MAX_GPSCRIPT_VALUE_UNITS = _GPSCRIPT_BUFFER_UNITS - len("\x00")


@dataclass(frozen=True, slots=True)
class _PolicyHalf:
    """The machine or user half of a policy: its folder name, access and sections."""

    name: str
    access: AccessLevel
    sections: tuple[str, ...]


_MACHINE_HALF = _PolicyHalf("Machine", AccessLevel.SYSTEM, ("Startup", "Shutdown"))
_USER_HALF = _PolicyHalf("User", AccessLevel.USER, ("Logon", "Logoff"))


@dataclass(frozen=True, slots=True)
class _Reading:
    """A decoded INI file and the file bytes each of its UTF-16 units stands for."""

    text: str
    unit_bytes: int


def _first_units(text: str, count: int) -> str:
    """Return the part of a text that its first count UTF-16 units hold."""
    head = text[:count].encode("utf-16-le")[: count * _UTF16_UNIT_BYTES]
    return head.decode("utf-16-le", errors="replace")


def _wrapped(text: str, unit_bytes: int) -> str:
    """Cut a name or value to its byte length mod 65536, as the profile API does."""
    byte_length = len(text.encode("utf-16-le")) // _UTF16_UNIT_BYTES * unit_bytes
    if byte_length < _PROFILE_LENGTH_WRAP_BYTES:
        return text
    return _first_units(text, byte_length % _PROFILE_LENGTH_WRAP_BYTES // unit_bytes)


def _readings(raw_bytes: bytes) -> list[_Reading]:
    """Return the ANSI and, at an even size, UTF-16LE texts IsTextUnicode picks from."""
    ansi_text = raw_bytes.decode("latin-1").translate(_ANSI_CHARACTERS)
    readings = [_Reading(ansi_text, _ANSI_UNIT_BYTES)]
    if len(raw_bytes) % _UTF16_UNIT_BYTES == 0:
        utf16_bytes = raw_bytes.removeprefix(codecs.BOM_UTF16_LE)
        utf16_text = utf16_bytes.decode("utf-16-le", errors="replace")
        readings.append(_Reading(utf16_text, _UTF16_UNIT_BYTES))
    return readings


def _section_name(header: str, unit_bytes: int) -> str:
    """Return the name a header opens up to its first ], trimmed, wrapped and folded."""
    name = header.removeprefix("[").partition("]")[0]
    return ascii_lower(_wrapped(name.strip(_PROFILE_BLANKS), unit_bytes))


def _profile_value(text: str, unit_bytes: int) -> str:
    """Wrap the text after an =, then drop leading blanks and one pair of quotes."""
    value = _wrapped(text, unit_bytes).lstrip(_PROFILE_BLANKS)
    if len(value) > 1 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def _profile_sections(reading: _Reading) -> dict[str, dict[str, str]]:
    """Map the first section of each name to the first value of each of its keys."""
    sections: dict[str, dict[str, str]] = {}
    keys: dict[str, str] | None = None
    for raw_line in re.split(r"[\r\n]", reading.text):
        line = raw_line.strip(_PROFILE_BLANKS)
        if not line or line.startswith(";"):
            continue
        if line.startswith("["):
            name = _section_name(line, reading.unit_bytes)
            keys = None if name in sections else sections.setdefault(name, {})
            continue
        key, separator, value = line.partition("=")
        if keys is not None and separator:
            key_name = ascii_lower(
                _wrapped(key.rstrip(_PROFILE_BLANKS), reading.unit_bytes)
            )
            keys.setdefault(key_name, _profile_value(value, reading.unit_bytes))
    return sections


def _gpscript_value(keys: dict[str, str], key: str) -> str:
    """Return a value as gpscript.dll reads it into its buffer, ending at a NUL."""
    value = _first_units(keys.get(ascii_lower(key), ""), _MAX_GPSCRIPT_VALUE_UNITS)
    return value.partition("\x00")[0]


def _section_scripts(keys: dict[str, str]) -> Iterator[tuple[str, str]]:
    """Yield each script and its parameters by index, up to the first empty CmdLine."""
    index = 0
    while script := _gpscript_value(keys, f"{index}CmdLine"):
        yield script, _gpscript_value(keys, f"{index}Parameters")
        index += 1


def _ini_scripts(
    raw_bytes: bytes, section_names: tuple[str, ...]
) -> Iterator[tuple[str, str, str]]:
    """Yield the section, script and parameters of each entry either reading holds."""
    for reading in _readings(raw_bytes):
        sections = _profile_sections(reading)
        for name in section_names:
            for script, parameters in _section_scripts(
                sections.get(ascii_lower(name), {})
            ):
                yield name, script, parameters


@register_plugin
class GpScripts(WindowsPlugin):
    """Reports each script the local Group Policy script INI files make Windows run."""

    definition = CheckDefinition(
        id="gp_scripts",
        technique="Group Policy Scripts",
        mitre_id="T1037.001",
        description=(
            "Windows runs each CmdLine entry of a Group Policy scripts.ini or "
            "psscripts.ini at the event its section names: startup, shutdown, "
            "logon or logoff."
        ),
    )

    def run(self) -> list[Finding]:
        """Report the scripts of the local policy and of each account's local policy."""
        findings = self._policy_findings(
            _GROUP_POLICY_DIRECTORY, (_MACHINE_HALF, _USER_HALF)
        )
        for account in self._local_policy_accounts():
            findings.extend(
                self._policy_findings(
                    f"{_GROUP_POLICY_USERS_DIRECTORY}\\{account}",
                    (_USER_HALF,),
                    f", local GPO for {account}",
                )
            )
        return findings

    def _local_policy_accounts(self) -> list[str]:
        """Return the account each GroupPolicyUsers folder is named after."""
        folder = self.filesystem.resolve(_GROUP_POLICY_USERS_DIRECTORY)
        if folder is None:
            return []
        return [entry.name for entry in self.filesystem.directories(folder)]

    def _policy_findings(
        self, directory: str, halves: tuple[_PolicyHalf, ...], scope_suffix: str = ""
    ) -> list[Finding]:
        """Report the scripts in both INI files of each half of one policy."""
        return [
            finding
            for half in halves
            for file_name, kind_suffix in _INI_FILES
            for finding in self._ini_findings(
                f"{directory}\\{half.name}\\Scripts\\{file_name}",
                f"{half.name}{kind_suffix}{scope_suffix}",
                half,
            )
        ]

    def _ini_findings(
        self, ini_path: str, scope: str, half: _PolicyHalf
    ) -> list[Finding]:
        """Report every script one Group Policy INI file makes Windows run."""
        host_path = self.filesystem.resolve(ini_path)
        if host_path is None:
            return []
        try:
            raw_bytes = read_bounded(host_path, _MAX_INI_BYTES)
        except (OSError, ValueError) as error:
            record_artifact_failure(self.definition.id, ini_path, error)
            return []
        stored_script = functools.cache(self._stored_script)
        return [
            self.make_finding(
                path=ini_path,
                value=f"{script} {parameters}" if parameters else script,
                access=half.access,
                description=(
                    f"{self.definition.description} "
                    f"(scope: {scope}; section: [{section}])"
                ),
                resolve_target=stored_script(ini_path, section, script),
            )
            for section, script, parameters in _ini_scripts(raw_bytes, half.sections)
        ]

    def _stored_script(self, ini_path: str, section: str, script: str) -> str:
        """Return a relative script's path in its section's folder when it is there."""
        script_path = PureWindowsPath(script)
        if script_path.anchor:
            return ""
        stored = str(PureWindowsPath(ini_path).parent / section / script_path)
        return stored if self.filesystem.exists(stored) else ""
