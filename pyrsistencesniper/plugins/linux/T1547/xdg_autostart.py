"""Detection for XDG autostart entries."""

from __future__ import annotations

import re
import sys
from collections.abc import Iterable, Iterator, Mapping

from pyrsistencesniper.core.models import CheckDefinition, FileWriteTime, Finding
from pyrsistencesniper.linux.engine import FileTarget, read_targets
from pyrsistencesniper.linux.files import expand
from pyrsistencesniper.linux.systemd import is_hidden_or_backup
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin

_MAX_ENTRY_BYTES = 1 << 20
_SYSTEM_AUTOSTART_DIRECTORY = "/etc/xdg/autostart"
_UBUNTU_SESSION_AUTOSTART_PATTERN = "/etc/xdg/xdg-*/autostart"
_SUSE_AUTOSTART_DIRECTORIES = (
    "/usr/local/etc/xdg/autostart",
    "/etc/opt/gnome/xdg/autostart",
    "/etc/opt/kde4/xdg/autostart",
    "/etc/opt/kde3/xdg/autostart",
)
_GNOME_SESSION_AUTOSTART_DIRECTORIES = (
    "/usr/local/share/gnome/autostart",
    "/usr/share/gnome/autostart",
)
_USER_AUTOSTART_DIRECTORY = ".config/autostart"

_ESCAPE = re.compile(r"\\(.?)", re.DOTALL)
_GLIB_ESCAPES = {"s": " ", "n": "\n", "t": "\t", "r": "\r", "\\": "\\"}
_SYSTEMD_ESCAPES = {**_GLIB_ESCAPES, ";": ";"}

_GLIB_BLANKS = " \t\n\f\r"
_GLIB_LOCALE_PUNCTUATION = "-_.@"
_GLIB_REFUSED_GROUP_CHARACTER = re.compile(r"[\[\]\x00-\x1f\x7f]")

_SYSTEMD_STRING_KEYS = frozenset(
    {
        "Name",
        "Exec",
        "Path",
        "TryExec",
        "Type",
        "X-GNOME-Autostart-Phase",
        "X-KDE-autostart-condition",
    }
)
_ESCAPED_BYTES = "\udc80-\udcff"
_PLANE_SIZE = 0x10000
_NONCHARACTERS = "\ufdd0-\ufdef" + "".join(
    chr(code_point)
    for plane_end in range(_PLANE_SIZE, sys.maxunicode + 2, _PLANE_SIZE)
    for code_point in (plane_end - 2, plane_end - 1)
)
_SYSTEMD_UNCLEAN_CHARACTER = re.compile(f"[{_ESCAPED_BYTES}{_NONCHARACTERS}]")
_SYSTEMD_BLANKS = " \t\n\r"
# A systemd line end holds each of \n, \r and NUL at most once, a NUL last.
_SYSTEMD_LINE_END = re.compile(r"\n\r?\0?|\r\n?\0?|\0")
_BYTE_ORDER_MARK = "\ufeff"
_SYSTEMD_TRUE_VALUES = frozenset({"1", "yes", "y", "true", "t", "on"})
_SYSTEMD_FALSE_VALUES = frozenset({"0", "no", "n", "false", "f", "off"})
_SYSTEMD_BOOLEANS = _SYSTEMD_TRUE_VALUES | _SYSTEMD_FALSE_VALUES


def _settings(lines: Iterable[str], blanks: str) -> Iterator[tuple[str, str]]:
    """Yield each key of the Desktop Entry group with its value, in file order."""
    group = ""
    for raw in lines:
        line = raw.strip(blanks)
        if line.startswith("[") and line.endswith("]"):
            group = line.removeprefix("[").removesuffix("]")
            continue
        key, separator, value = line.partition("=")
        if separator and group == "Desktop Entry":
            yield key.rstrip(blanks), value.lstrip(blanks)


def _glib_uncut_lines(text: str) -> Iterator[str]:
    """Yield the lines GLib buffers, a CR before a newline erased."""
    *ended, last = text.split("\n")
    for line in ended:
        yield line.removesuffix("\r")
    yield last


def _glib_lines(text: str) -> Iterator[str]:
    """Yield the lines GLib parses, each cut at a NUL."""
    for line in _glib_uncut_lines(text):
        yield line.partition("\0")[0]


def _is_glib_group_name(name: str) -> bool:
    """Report whether a group name is non-empty and free of brackets and controls."""
    return bool(name) and _GLIB_REFUSED_GROUP_CHARACTER.search(name) is None


def _is_glib_key_name(key: str) -> bool:
    """Report whether GLib accepts a key name, with an optional [locale] at its end."""
    name, bracket, locale = key.partition("[")
    if not name or name.endswith(" ") or "]" in name:
        return False
    if not bracket:
        return True
    return locale.endswith("]") and all(
        character.isalnum() or character in _GLIB_LOCALE_PUNCTUATION
        for character in locale.removesuffix("]")
    )


def _systemd_lines(text: str) -> Iterator[str]:
    """Yield the lines systemd parses: comment lines dropped, continued lines joined."""
    continued: list[str] = []
    mark_dropped = False
    for raw in _SYSTEMD_LINE_END.split(text):
        if raw.lstrip(_SYSTEMD_BLANKS).startswith(("#", ";")):
            continue
        line = raw
        if not mark_dropped and line.startswith(_BYTE_ORDER_MARK):
            line, mark_dropped = line.removeprefix(_BYTE_ORDER_MARK), True
        trailing_backslashes = len(line) - len(line.rstrip("\\"))
        if trailing_backslashes % 2:
            continued.append(line.removesuffix("\\") + " ")
            continue
        yield "".join((*continued, line))
        continued.clear()
    if continued:
        yield "".join(continued)


def _unescaped(value: str, escapes: Mapping[str, str]) -> str | None:
    """Return value with each escape replaced, None for an escape the reader refuses."""
    parts: list[str] = []
    position = 0
    for escape in _ESCAPE.finditer(value):
        replacement = escapes.get(escape[1])
        if replacement is None:
            return None
        parts += (value[position : escape.start()], replacement)
        position = escape.end()
    parts.append(value[position:])
    return "".join(parts)


def _glib_program(text: str) -> str:
    """Return the Exec line GLib starts: the last one, empty for a hidden entry."""
    program = ""
    hidden = False
    for key, value in _settings(_glib_lines(text), _GLIB_BLANKS):
        if key == "Exec":
            program = _unescaped(value, _GLIB_ESCAPES) or ""
        elif key == "Hidden":
            hidden = value in ("true", "1")
    return "" if hidden else program


def _desktop_app_info_loads(text: str) -> bool:
    """Report whether GDesktopAppInfo loads the file as an entry of type Application."""
    first_group: str | None = None
    group: str | None = None
    entry_type = ""
    for uncut in _glib_uncut_lines(text):
        line = uncut.lstrip(_GLIB_BLANKS)
        parsed = line.partition("\0")[0]
        if not parsed or parsed.startswith("#"):
            continue
        _, closing, rest = parsed.partition("]")
        if parsed.startswith("[") and closing and not rest.strip(" \t"):
            name = line[1 : line.rindex("]")].partition("\0")[0]
            if not _is_glib_group_name(name):
                return False
            group = name
            if first_group is None:
                first_group = name
            continue
        raw_key, separator, _ = parsed.partition("=")
        key = raw_key.rstrip(_GLIB_BLANKS)
        if not separator or group is None or not _is_glib_key_name(key):
            return False
        value = line.partition("=")[2].lstrip(_GLIB_BLANKS)
        if group == first_group and key == "Encoding" and value.lower() != "utf-8":
            return False
        if group == "Desktop Entry" and key == "Type":
            entry_type = value.partition("\0")[0]
    return first_group == "Desktop Entry" and entry_type == "Application"


def _systemd_refuses(line: str) -> bool:
    """Report whether systemd fails a file at a line: unclean UTF-8, an open group."""
    open_group = line.startswith("[") and not line.endswith("]")
    return open_group or _SYSTEMD_UNCLEAN_CHARACTER.search(line) is not None


def _systemd_program(text: str) -> str:
    """Return the Exec line systemd starts: the first one, empty for a skipped entry."""
    lines = [line.strip(_SYSTEMD_BLANKS) for line in _systemd_lines(text)]
    if any(map(_systemd_refuses, lines)):
        return ""
    strings: dict[str, str] = {}
    switched_on: dict[str, bool] = {}
    for key, value in _settings(lines, _SYSTEMD_BLANKS):
        if key in _SYSTEMD_STRING_KEYS and key not in strings:
            unescaped = _unescaped(value, _SYSTEMD_ESCAPES)
            if unescaped is None:
                return ""
            strings[key] = unescaped
        elif key in ("Hidden", "X-systemd-skip"):
            boolean = value.lower()
            if boolean not in _SYSTEMD_BOOLEANS:
                return ""
            switched_on[key] = boolean in _SYSTEMD_TRUE_VALUES
    if strings.get("Type") != "Application" or any(switched_on.values()):
        return ""
    return strings.get("Exec", "")


@register_plugin
class XdgAutostart(LinuxPlugin):
    """Detects the programs a desktop session starts at login."""

    definition = CheckDefinition(
        id="xdg_autostart",
        technique="XDG Autostart Entry",
        mitre_id="T1547.013",
        description=(
            "A desktop session starts the Exec program of every desktop entry in "
            "the autostart directories when the account logs in."
        ),
        targets=(
            FileTarget(
                paths=(
                    _SYSTEM_AUTOSTART_DIRECTORY,
                    *_SUSE_AUTOSTART_DIRECTORIES,
                    *_GNOME_SESSION_AUTOSTART_DIRECTORIES,
                ),
            ),
            FileTarget(paths=(_USER_AUTOSTART_DIRECTORY,), per_user=True),
        ),
    )

    def run(self) -> list[Finding]:
        """Report each program a GLib reader or systemd's generator starts at login."""
        sessions = FileTarget(
            paths=tuple(expand(self.filesystem, _UBUNTU_SESSION_AUTOSTART_PATTERN))
        )
        return [
            self.make_finding(
                path=hit.path,
                value=program,
                access=hit.access,
                time_evidence=(FileWriteTime(path=hit.path),),
            )
            for hit in read_targets((sessions, *self.definition.targets), self.context)
            for program in self._programs(hit.path)
        ]

    def _programs(self, path: str) -> list[str]:
        """Return each distinct program a GLib or systemd reading of a file starts."""
        directory, _, name = path.rpartition("/")
        if not directory.endswith("/autostart"):
            return []
        read_by_gnome_session_alone = directory in _GNOME_SESSION_AUTOSTART_DIRECTORIES
        read_by_glib = name.endswith(".desktop")
        read_by_systemd = not read_by_gnome_session_alone and not is_hidden_or_backup(
            name
        )
        if not (read_by_glib or read_by_systemd):
            return []
        content = self._read_bytes(path, _MAX_ENTRY_BYTES)
        glib_text = content.decode(errors="backslashreplace")
        if read_by_gnome_session_alone and not _desktop_app_info_loads(glib_text):
            return []
        systemd_text = content.decode(errors="surrogateescape")
        programs = (
            _glib_program(glib_text) if read_by_glib else "",
            _systemd_program(systemd_text) if read_by_systemd else "",
        )
        return list(dict.fromkeys(filter(None, programs)))
