"""Detection for the programs D-Bus starts on request."""

from __future__ import annotations

import functools
import re
import string
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckDefinition,
    FileWriteTime,
    Finding,
)
from pyrsistencesniper.linux.engine import FileHit, FileTarget, read_targets
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin
from pyrsistencesniper.posix.paths import (
    byte_length,
    follow_links,
    join_path,
    split_path,
)

_LINE_END = re.compile(r"\r\n|\r|\n")
_TRIMMED_BLANKS = " \t\r\v\f"
_DAEMON_ESCAPE = re.compile(r"\\([stnr\\])")
_DAEMON_ESCAPED_TEXT = {"s": " ", "t": "\t", "n": "\n", "r": "\r", "\\": "\\"}
_MAX_SERVICE_BYTES = 1 << 20
_MAX_EXEC_VALUES = 16

_SUPERUSER_ID = 0

_STANDARD_SYSTEM_DIRECTORIES = (
    "/etc/dbus-1/system-services",
    "/run/dbus-1/system-services",
    "/usr/local/share/dbus-1/system-services",
    "/usr/share/dbus-1/system-services",
    "/lib/dbus-1/system-services",
)
_STANDARD_SESSION_DIRECTORIES = (
    "/usr/local/share/dbus-1/services",
    "/usr/share/dbus-1/services",
)
_HOME_SESSION_DIRECTORIES = FileTarget(
    paths=(".local/share/dbus-1/services",), per_user=True
)

_MAIN_CONFIGURATION = "/usr/share/dbus-1/{bus}.conf"
_SYSTEM_MAIN_CONFIGURATION = _MAIN_CONFIGURATION.format(bus="system")
_STOCK_CONFIGURATION = (
    ("include", _MAIN_CONFIGURATION),
    ("include", "/etc/dbus-1/{bus}.conf"),
    ("includedir", "/usr/share/dbus-1/{bus}.d"),
    ("includedir", "/etc/dbus-1/{bus}.d"),
    ("include", "/etc/dbus-1/{bus}-local.conf"),
)
_MAX_CONFIGURATION_BYTES = 1 << 20

_SELINUX_DIRECTORY = "/etc/selinux"
_SELINUX_CONFIGURATION = f"{_SELINUX_DIRECTORY}/config"
_POLICY_TYPE_KEY = "selinuxtype="
_POLICY_TYPE_TRAILERS = string.whitespace + "".join(map(chr, range(0x20))) + "\x7f"
_SELINUX_ROOT_RELATIVE = re.compile(r"\sselinux_root_relative\s*=\s*[\"']yes[\"']")

_LITERAL = r"\"[^\"]*+\"?|'[^']*+'?"
_COMMENT = r"<!--(?:[^-]++|-(?!->))*+(?:-->|\Z)"
_INSTRUCTION = r"<\?(?:[^?]++|\?(?!>))*+(?:\?>|\Z)"
_CDATA = r"<!\[CDATA\[(?:[^\]]++|\](?!\]>))*+(?:\]\]>|\Z)"
_COMMENT_OR_MARKUP = re.compile(
    rf"(?P<markup>{_INSTRUCTION}|{_CDATA}"
    rf"|<!DOCTYPE(?>[^\"'\[>]+|{_LITERAL})*+"
    rf"(?:\[(?>[^\"'\]<]+|{_LITERAL}|{_COMMENT}|{_INSTRUCTION}|<)*+\]?)?[^>]*+>?)"
    rf"|{_COMMENT}"
)
_PATH_ELEMENT = re.compile(
    r"<(servicedir|includedir|include)((?:\s[^<>]*)?)>([^<]+)</\1\s*>"
)
_PLAIN_PROLOG = re.compile(
    r"\N{BYTE ORDER MARK}?(?:<\?xml[ \t\r\n][^<>]*\?>)?\s*"
    r"(?:<!DOCTYPE[^<>\[\]\"']*(?:(?:\"[^\"]*\"|'[^']*')[^<>\[\]\"']*)*>)?"
)
_RESPELLING_MARK = re.compile(r"<[!?]|[&\0]")

_MAX_INCLUDE_DEPTH = 16
_MAX_CONFIGURATION_FILES = 1024
_MAX_SERVICE_DIRECTORIES = 1024
_MAX_PATHS_PER_BUS = 4096
_MAX_PARTS_PER_BUS = 8192
_MAX_PARTS_PER_PATH = 32
_BEYOND_LIMITS = (
    f"names more than {_MAX_INCLUDE_DEPTH} include levels, or more than "
    f"{_MAX_CONFIGURATION_FILES} configuration files, {_MAX_SERVICE_DIRECTORIES} "
    f"service directories, {_MAX_PATHS_PER_BUS} paths or {_MAX_PARTS_PER_BUS} path "
    f"parts walked for its bus, or a path of more than {_MAX_PARTS_PER_PATH} parts "
    "with its links followed, and the rest was left unread"
)
_PATH_MAX = 4096


def _decoded(value: str) -> str:
    """Return a value with the escapes dbus-daemon knows replaced by their text."""
    return _DAEMON_ESCAPE.sub(lambda escape: _DAEMON_ESCAPED_TEXT[escape[1]], value)


def _spellings(values: Iterable[str]) -> list[str]:
    """Return each value as dbus-daemon decodes it, then as dbus-broker reads it."""
    return list(
        dict.fromkeys(
            spelling for value in values for spelling in (_decoded(value), value)
        )
    )


def _settings(text: str) -> dict[str, list[str]]:
    """Return each key's values in the D-BUS Service groups, lines cut by either bus."""
    settings: dict[str, list[str]] = {}
    for lines in (_LINE_END.split(text), text.split("\n")):
        in_service_group = False
        for raw_line in lines:
            line = raw_line.strip(_TRIMMED_BLANKS)
            if line.startswith("[") and line.endswith("]"):
                in_service_group = line == "[D-BUS Service]"
                continue
            key, separator, value = line.partition("=")
            if separator and in_service_group:
                values = settings.setdefault(key.rstrip(_TRIMMED_BLANKS), [])
                values.append(value.lstrip(_TRIMMED_BLANKS))
    return settings


def _texts(text: str) -> tuple[str, str]:
    """Return a file without its comments, then its text with other markup blanked."""
    pieces = _COMMENT_OR_MARKUP.split(text)
    uncommented = "".join(piece for piece in pieces if piece is not None)
    element_text = "".join(
        piece if index % 2 == 0 else "<>"
        for index, piece in enumerate(pieces)
        if piece is not None
    )
    return uncommented, element_text


def _policy_type(text: str) -> str | None:
    """Return the type the last SELINUXTYPE line names, as libselinux cuts it."""
    policy_type = None
    for line in text.split("\n"):
        setting = line.lstrip(string.whitespace)
        if setting[: len(_POLICY_TYPE_KEY)].lower() == _POLICY_TYPE_KEY:
            value = setting[len(_POLICY_TYPE_KEY) :].lstrip(string.whitespace)
            value = value.partition("\0")[0]
            # libselinux strips trailing blanks and controls up to the first character.
            policy_type = value[:1] + value[1:].rstrip(_POLICY_TYPE_TRAILERS)
    return policy_type


def _follow(
    path: str, link_target: Callable[[str], str], walked: int, limit: int
) -> tuple[str, int]:
    """Return a path with links followed within a part limit, and the parts counted."""

    def counted(prefix: str) -> str:
        """Return where a link points while the walk stays within the limit."""
        nonlocal walked
        target = link_target(prefix) if walked <= limit else ""
        if target:
            walked += len(split_path(target))
        return target if walked <= limit else ""

    real = follow_links(path, counted)
    return real, walked


@dataclass(slots=True)
class _NamedPaths:
    """The real path each path one bus names leads to, and the parts left to walk."""

    real_paths: dict[str, str | None]
    parts_left: int


@register_plugin
class DbusService(LinuxPlugin):
    """Detects the programs D-Bus activation starts for a bus name."""

    definition = CheckDefinition(
        id="dbus_service",
        technique="D-Bus Service",
        mitre_id="T1543",
        description=(
            "D-Bus starts the Exec program of a service file the first time a "
            "client asks for its bus name: as the User of a system service, or "
            "as the account that owns the session."
        ),
        targets=(
            FileTarget(
                paths=(*_STANDARD_SYSTEM_DIRECTORIES, *_STANDARD_SESSION_DIRECTORIES)
            ),
            _HOME_SESSION_DIRECTORIES,
        ),
    )

    def run(self) -> list[Finding]:
        """Report each program of a service file in a directory some bus searches."""
        system = self._configured("system")
        session = self._configured("session")
        skipped_by_launch_helper = {
            directory
            for directory, file in system.items()
            if file != _SYSTEM_MAIN_CONFIGURATION
            and directory not in _STANDARD_SYSTEM_DIRECTORIES
        }
        buses = (
            (True, self._searched(_STANDARD_SYSTEM_DIRECTORIES, system)),
            (False, self._searched(_STANDARD_SESSION_DIRECTORIES, session)),
            (False, _HOME_SESSION_DIRECTORIES),
        )
        findings: list[Finding] = []
        for on_system_bus, directories in buses:
            for hit in read_targets((directories,), self.context):
                if not hit.path.endswith(".service"):
                    continue
                folder = hit.path.rpartition("/")[0]
                note = ""
                if on_system_bus and folder in skipped_by_launch_helper:
                    note = (
                        " An included configuration file adds this directory to "
                        "the system bus: dbus-broker searches it, and the launch "
                        "helper of dbus-daemon skips it."
                    )
                findings.extend(self._service_findings(hit, on_system_bus, note))
        return list(dict.fromkeys(findings))

    def _searched(
        self, standard: tuple[str, ...], configured: Iterable[str]
    ) -> FileTarget:
        """Return the directories one bus searches, each under the first name it has."""
        added = [path for path in configured if self.filesystem.is_dir(path)]
        directories: dict[str, str] = {}
        for directory in (*standard, *added):
            directories.setdefault(self.filesystem.real_path(directory), directory)
        return FileTarget(paths=tuple(directories.values()))

    def _service_findings(
        self, hit: FileHit, on_system_bus: bool, note: str
    ) -> list[Finding]:
        """Report each program a service file starts, as each account it runs as."""
        settings = _settings(self._read_text(hit.path, _MAX_SERVICE_BYTES))
        exec_values = list(
            dict.fromkeys(value for value in settings.get("Exec", []) if value)
        )
        if len(exec_values) > _MAX_EXEC_VALUES:
            ledger.record_artifact_failure(
                self.definition.id,
                hit.path,
                f"states more than {_MAX_EXEC_VALUES} Exec values, and the rows "
                f"list the first {_MAX_EXEC_VALUES}",
            )
        programs = _spellings(exec_values[:_MAX_EXEC_VALUES])
        users = _spellings(settings.get("User", [])) if on_system_bus else []
        levels = list(dict.fromkeys(map(self._level, users))) or [hit.access]
        description = self.definition.description + note
        if "SystemdService" in settings:
            description += (
                " The file sets SystemdService, so a bus that activates through "
                "systemd can start that unit and leave the Exec program unused."
            )
        return [
            self.make_finding(
                path=hit.path,
                value=program,
                access=level,
                description=description,
                time_evidence=(FileWriteTime(path=hit.path),),
            )
            for program in programs
            for level in levels
        ]

    def _level(self, user: str) -> AccessLevel:
        """Return ROOT for a User whose lookup by name finds user ID 0, else USER."""
        if self.context.user_ids.get(user) == _SUPERUSER_ID:
            return AccessLevel.ROOT
        return AccessLevel.USER

    def _configured(self, bus: str) -> dict[str, str]:
        """Map each directory a bus's configuration adds to the first file naming it."""
        stock = self._stock_places(bus)
        opened = set(stock)
        pending = [(element, path, 0) for element, path in stock.values()]
        searched: set[str] = set()
        directories: dict[str, str] = {}
        named_paths = _NamedPaths(real_paths={}, parts_left=_MAX_PARTS_PER_BUS)
        for element, path, depth in pending:
            beyond_limits = False
            for named_element, target in self._named(element, path):
                real = self._reach(target, named_paths)
                if real is None:
                    beyond_limits = True
                    continue
                adds_directory = named_element == "servicedir"
                if not real or real in (searched if adds_directory else opened):
                    continue
                if adds_directory and not self.filesystem.is_dir(real):
                    continue
                if adds_directory and len(searched) < _MAX_SERVICE_DIRECTORIES:
                    searched.add(real)
                    directories[target] = path
                elif (
                    not adds_directory
                    and depth < _MAX_INCLUDE_DEPTH
                    and len(opened) < _MAX_CONFIGURATION_FILES
                ):
                    opened.add(real)
                    pending.append((named_element, target, depth + 1))
                else:
                    beyond_limits = True
            if beyond_limits:
                ledger.record_artifact_failure(self.definition.id, path, _BEYOND_LIMITS)
        return directories

    def _stock_places(self, bus: str) -> dict[str, tuple[str, str]]:
        """Map the real path of each stock place of a bus to its element and path."""
        stock = [
            (element, template.format(bus=bus))
            for element, template in _STOCK_CONFIGURATION
        ]
        stock += [
            ("include", f"{root}/contexts/dbus_contexts") for root in self._policy_roots
        ]
        places: dict[str, tuple[str, str]] = {}
        for element, path in stock:
            real, _parts = self._walked(path, _MAX_PARTS_PER_PATH)
            if real is None:
                ledger.record_artifact_failure(
                    self.definition.id,
                    path,
                    f"is a path of more than {_MAX_PARTS_PER_PATH} parts with its "
                    "links followed, and was left unread",
                )
            else:
                places.setdefault(real, (element, path))
        return places

    def _reach(self, target: str, named_paths: _NamedPaths) -> str | None:
        """Return a path's real file or folder, empty for none, None past a limit."""
        real_paths = named_paths.real_paths
        if target not in real_paths:
            if len(real_paths) == _MAX_PATHS_PER_BUS:
                return None
            limit = min(_MAX_PARTS_PER_PATH, named_paths.parts_left)
            real, parts = self._walked(target, limit)
            named_paths.parts_left -= parts
            if real is not None and not (
                self.filesystem.is_dir(real) or self.filesystem.is_file(real)
            ):
                real = ""
            real_paths[target] = real
        return real_paths[target]

    def _walked(self, path: str, limit: int) -> tuple[str | None, int]:
        """Return a path's real path and the parts it costs, None past the limit."""
        parts = len(split_path(path))
        if parts > limit:
            return None, 0
        real, parts = _follow(path, self.filesystem.link_target, parts, limit)
        bodyfile = self.filesystem.bodyfile
        if bodyfile is not None:
            real, parts = _follow(real, bodyfile.link_target, parts, limit)
        if parts > limit:
            return None, limit
        return real, parts

    def _named(self, element: str, path: str) -> list[tuple[str, str]]:
        """Return a configuration file's path elements, or a folder's .conf files."""
        if element == "includedir":
            return [
                ("include", f"{path}/{name}")
                for name in self.filesystem.list_names(path)
                if name.endswith(".conf")
            ]
        text = self._read_text(path, _MAX_CONFIGURATION_BYTES)
        uncommented, element_text = _texts(_LINE_END.sub("\n", text))
        if _RESPELLING_MARK.search(_PLAIN_PROLOG.sub("", uncommented, count=1)):
            ledger.record_artifact_failure(
                self.definition.id,
                path,
                "holds a CDATA section, a processing instruction, a declaration, a "
                "reference or UTF-16 text, which the scan takes as written, so a "
                "directory the file adds may be missing",
            )
        return [
            (named_element, target)
            for named_element, attributes, named in _PATH_ELEMENT.findall(element_text)
            for target in self._targets(attributes, named, path)
        ]

    def _targets(self, attributes: str, named: str, file: str) -> list[str]:
        """Return the image paths a path element's text names, as a bus joins them."""
        if named.startswith("/"):
            paths = [named]
        elif _SELINUX_ROOT_RELATIVE.search(attributes):
            paths = [f"{root}/{named}" for root in self._policy_roots]
        else:
            paths = [f"{file.rpartition('/')[0]}/{named}"]
        return [
            join_path(split_path(path))
            for path in paths
            if byte_length(path) < _PATH_MAX
        ]

    @functools.cached_property
    def _policy_roots(self) -> list[str]:
        """Return the root of the SELinux policy type in use, or of each stock type."""
        try:
            configuration = self.filesystem.read_bytes(
                _SELINUX_CONFIGURATION, _MAX_CONFIGURATION_BYTES
            )
        except (OSError, ValueError) as error:
            ledger.record_artifact_failure(
                self.definition.id, _SELINUX_CONFIGURATION, error
            )
            configuration = None
        text = (configuration or b"").decode("utf-8", "surrogateescape")
        named = _policy_type(text)
        policy_types = ("targeted", "default") if named is None else (named,)
        roots = [f"{_SELINUX_DIRECTORY}/{policy_type}" for policy_type in policy_types]
        openable = [root for root in roots if byte_length(root) < _PATH_MAX]
        within = [
            root for root in openable if len(split_path(root)) <= _MAX_PARTS_PER_PATH
        ]
        if len(within) < len(openable):
            ledger.record_artifact_failure(
                self.definition.id, _SELINUX_CONFIGURATION, _BEYOND_LIMITS
            )
        return within
