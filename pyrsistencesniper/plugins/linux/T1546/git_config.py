"""Detection for commands a git configuration makes git run."""

from __future__ import annotations

import bisect
import functools
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from enum import StrEnum
from typing import NamedTuple

from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckDefinition,
    FileWriteTime,
    Finding,
)
from pyrsistencesniper.linux.context import LinuxContext
from pyrsistencesniper.linux.engine import access_for
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin
from pyrsistencesniper.posix.paths import byte_length, join_path, split_path

_SYSTEM_CONFIG = "/etc/gitconfig"
_USER_CONFIGS = (".gitconfig", ".config/git/config")
_MAX_CONFIG_BYTES = 1 << 20
_ROW_PATH_FORMAT = "{} [{}]"

_COMMAND_SETTINGS: frozenset[tuple[str, str | None, str]] = frozenset(
    {
        ("core", None, "pager"),
        ("core", None, "editor"),
        ("core", None, "sshcommand"),
        ("core", None, "fsmonitor"),
        ("core", None, "askpass"),
        ("core", None, "alternaterefscommand"),
        ("sequence", None, "editor"),
        ("interactive", None, "difffilter"),
        ("uploadpack", None, "packobjectshook"),
        ("diff", None, "external"),
        ("imap", None, "tunnel"),
        ("gpg", None, "program"),
        ("gpg", "openpgp", "program"),
        ("gpg", "x509", "program"),
        ("gpg", "ssh", "program"),
        ("gpg", "ssh", "defaultkeycommand"),
    }
)
_SUBSECTION_COMMAND_SETTINGS: frozenset[tuple[str, str]] = frozenset(
    {
        ("filter", "clean"),
        ("filter", "smudge"),
        ("filter", "process"),
        ("diff", "command"),
        ("diff", "textconv"),
        ("merge", "driver"),
        ("mergetool", "cmd"),
        ("mergetool", "path"),
        ("difftool", "cmd"),
        ("difftool", "path"),
        ("man", "cmd"),
        ("man", "path"),
        ("browser", "cmd"),
        ("browser", "path"),
        ("trailer", "cmd"),
        ("trailer", "command"),
    }
)
_BOOLEAN_VALUES = frozenset({"", "true", "false", "yes", "no", "on", "off", "0", "1"})

_MAX_INCLUDE_DEPTH = 10
_MAX_INCLUDE_PATHS = 1024
_MAX_PATH_PARTS = 32
_PATH_MAX = 4096

_WHITE_SPACE = re.compile(r"[ \t\r\n]+")
_VALUE_ESCAPES = {"n": "\n", "t": "\t", "b": "\b"}
# The possessive repeat keeps no state per character of a long subsection.
_SECTION_HEADER = re.compile(
    r'\[([0-9A-Za-z.-]*)(?:[ \t\r]+"((?:[^"\\\n]|\\[^\n])*+)")?\]'
)
_SUBSECTION_ESCAPE = re.compile(r"\\(.)")
_ASSIGNMENT = re.compile(r"([A-Za-z][0-9A-Za-z-]*)[ \t]*=")
_MAX_LABEL_CHARS = 255
_MAX_ESCAPED_LABEL_CHARS = 2 * _MAX_LABEL_CHARS


class _ValueToken(StrEnum):
    """The kinds of text a value is read in, each a group of _VALUE_TOKEN."""

    CONTINUATION = "continuation"
    ESCAPE = "escape"
    QUOTE = "quote"
    COMMENT = "comment"
    LINE_END = "line_end"
    BLANKS = "blanks"
    TEXT = "text"


_VALUE_TOKEN = re.compile(
    rf"(?P<{_ValueToken.CONTINUATION}>\\\n)"
    rf"|(?P<{_ValueToken.ESCAPE}>\\(?s:.))"
    rf'|(?P<{_ValueToken.QUOTE}>")'
    rf"|(?P<{_ValueToken.COMMENT}>[#;])"
    rf"|(?P<{_ValueToken.LINE_END}>\n)"
    rf"|(?P<{_ValueToken.BLANKS}>[ \t\r]+)"
    rf'|(?P<{_ValueToken.TEXT}>[^\\"#; \t\r\n]+)'
)


class _Header(NamedTuple):
    """The name a section header gives its settings, with the key a NUL fixes."""

    label: str
    section: str
    subsection: str | None
    key: str | None


_NO_HEADER = _Header(label="", section="", subsection=None, key=None)


class _HookSetting(NamedTuple):
    """A core.hooksPath line: the file it stands in, its label and the folder named."""

    file: str
    label: str
    folder: str


class _Include(NamedTuple):
    """An include line: the path it names and whether it holds under includeIf alone."""

    path: str
    conditional: bool


class _ParsedFile(NamedTuple):
    """The commands a file sets and its hook and include lines, named as first read."""

    file: str
    commands: tuple[tuple[str, str], ...]
    lines: tuple[_HookSetting | _Include, ...]
    has_relative_includes: bool


class _WalkedSetting(NamedTuple):
    """A hook line and the access of the walk that read the file it stands in."""

    line: _HookSetting
    walked_as: AccessLevel


class _InForce(NamedTuple):
    """The hook settings a file and its includes may leave in force, as a graph."""

    replaces_earlier: bool
    own_setting: _WalkedSetting | None
    included: tuple[_InForce, ...]
    home_relative: bool


class _Walked(NamedTuple):
    """What a file and its includes leave in force, and what that result rests on."""

    in_force: _InForce
    bound_to_account: bool
    cut: bool
    levels_read: int
    open_files_hit: frozenset[str]


class _Plan(NamedTuple):
    """A file's runs folded for all accounts and lines each walks, with their places."""

    parts: tuple[_InForce | _Include, ...]
    places: tuple[tuple[int, ...], ...]
    cut: bool
    levels_read: int


_NOTHING_IN_FORCE = _InForce(
    replaces_earlier=False, own_setting=None, included=(), home_relative=False
)
_NOTHING_READ = _Walked(
    _NOTHING_IN_FORCE,
    bound_to_account=False,
    cut=False,
    levels_read=0,
    open_files_hit=frozenset(),
)
_LEFT_AT_DEPTH_LIMIT = _NOTHING_READ._replace(cut=True)

_WalkKey = tuple[str, str, AccessLevel]


@dataclass(slots=True)
class _Fold:
    """The hook settings that the lines read so far leave in force."""

    replaces_earlier: bool = False
    own_setting: _WalkedSetting | None = None
    included: dict[int, _InForce] = field(default_factory=dict)

    def is_empty(self) -> bool:
        """Report whether the lines read so far leave no hook setting in force."""
        return not (self.replaces_earlier or self.own_setting or self.included)

    def add_setting(self, setting: _WalkedSetting) -> None:
        """Take a hook line, which replaces every hook setting before it."""
        self.replaces_earlier, self.own_setting, self.included = True, setting, {}

    def add_included(self, in_force: _InForce, conditional: bool) -> None:
        """Take what an included file leaves in force, read where its line stands."""
        if in_force.replaces_earlier and not conditional:
            self.replaces_earlier, self.own_setting = True, None
            self.included = {id(in_force): in_force}
        elif in_force is not _NOTHING_IN_FORCE:
            self.included.setdefault(id(in_force), in_force)

    def result(self) -> _InForce:
        """Return the graph of the settings in force, one included graph as itself."""
        included = tuple(self.included.values())
        if self.own_setting is None:
            if not included:
                return _NOTHING_IN_FORCE
            only = included[0]
            if len(included) == 1 and only.replaces_earlier == self.replaces_earlier:
                return only
        home_relative = (
            self.own_setting is not None and _from_home(self.own_setting.line.folder)
        ) or any(graph.home_relative for graph in included)
        return _InForce(
            self.replaces_earlier, self.own_setting, included, home_relative
        )


@dataclass(frozen=True, slots=True)
class _Configuration:
    """One configuration file read for an account, with the access its files carry."""

    access: AccessLevel
    home: str | None
    file_access: AccessLevel
    findings: list[Finding] = field(default_factory=list)
    open_files: set[str] = field(default_factory=set)
    include_paths: set[str] = field(default_factory=set)


def _value(text: str, position: int) -> tuple[str, int]:
    """Return the value git reads from a place in a file, and where it stops."""
    parts: list[str] = []
    quoted = False
    trailing_blanks_at = 0
    # git refuses a file at an unknown escape or at a quote open at the line end;
    # the value is read on all the same, so the commands of that file are reported.
    while token := _VALUE_TOKEN.match(text, position):
        kind, piece = token.lastgroup, token.group()
        position = token.end()
        if kind == _ValueToken.LINE_END:
            break
        if kind == _ValueToken.COMMENT and not quoted:
            position = text.find("\n", position)
            break
        if kind == _ValueToken.BLANKS and not quoted:
            if parts:
                trailing_blanks_at = len(parts)
                parts.append(piece)
            continue
        trailing_blanks_at = 0
        if kind == _ValueToken.QUOTE:
            quoted = not quoted
        elif kind == _ValueToken.ESCAPE:
            parts.append(_VALUE_ESCAPES.get(piece[1], piece[1]))
        elif kind != _ValueToken.CONTINUATION:
            parts.append(piece)
    kept = parts[:trailing_blanks_at] if trailing_blanks_at else parts
    return "".join(kept).partition("\0")[0], position


def _section(header: re.Match[str]) -> _Header:
    """Return the name a header gives its settings, which a NUL ends where it stands."""
    written, quoted = header.group(1), header.group(2)
    if quoted is None:
        section, separator, subsection = written.lower().partition(".")
        label = written[:_MAX_LABEL_CHARS]
        return _Header(label, section, subsection if separator else None, None)
    nul_at = quoted.find("\0")
    escaped = quoted[: nul_at + 1] if nul_at >= 0 else quoted[:_MAX_ESCAPED_LABEL_CHARS]
    kept, nul, _ = _SUBSECTION_ESCAPE.sub(r"\1", escaped).partition("\0")
    suffix = "." + kept
    label = (written + suffix)[:_MAX_LABEL_CHARS]
    section, _, subsection = (written.lower() + suffix).partition(".")
    if not nul:
        return _Header(label, section, subsection, None)
    subsection, separator, key = subsection.rpartition(".")
    return _Header(label, section, subsection if separator else None, key)


def _settings(text: str) -> Iterator[tuple[str, str, str | None, str, str]]:
    """Yield each setting that has a value: its label, name parts and value."""
    text = text.removeprefix("\ufeff").replace("\r\n", "\n") + "\n"
    header = _NO_HEADER
    position = 0
    while position < len(text):
        if gap := _WHITE_SPACE.match(text, position):
            position = gap.end()
        elif match := _SECTION_HEADER.match(text, position):
            header = _section(match)
            position = match.end()
        elif assignment := _ASSIGNMENT.match(text, position):
            value, position = _value(text, assignment.end())
            written = assignment.group(1)
            if header.key is None:
                label = f"{header.label}.{written}"
                key = written.lower()
            else:
                label, key = header.label, header.key
            yield label, header.section, header.subsection, key, value
        else:
            position = text.find("\n", position)


def _command(section: str, subsection: str | None, key: str, value: str) -> str:
    """Return the command a setting makes git run, or empty for any other setting."""
    setting = (section, subsection, key)
    runs_value = (
        setting in _COMMAND_SETTINGS
        or section == "pager"
        or (subsection is not None and (section, key) in _SUBSECTION_COMMAND_SETTINGS)
    )
    if value.lower() in _BOOLEAN_VALUES:
        return ""
    if runs_value:
        return value
    if setting == ("core", None, "gitproxy"):
        proxy = value.partition(" for ")[0]
        return "" if proxy == "none" else proxy
    if section == "alias" and value.startswith("!"):
        return value.removeprefix("!").strip()
    if (section, key) == ("credential", "helper") and value.startswith(("!", "/")):
        return value.removeprefix("!").strip()
    return ""


def _is_include(section: str, subsection: str | None, key: str) -> bool:
    """Report whether a setting is include.path or includeIf.<condition>.path."""
    if key != "path":
        return False
    if section == "include":
        return subsection is None
    return section == "includeif" and subsection is not None


def _from_home(path: str) -> bool:
    """Report whether a path starts at the home of the account that runs git."""
    return path.partition("/")[0] == "~"


def _is_relative(path: str) -> bool:
    """Report whether an include path lies beside the file that names it."""
    return bool(path) and not path.startswith(("/", "~"))


def _plain_spelling(path: str) -> str | None:
    """Return a path spelt plainly, or None when it looks up more parts than allowed."""
    parts = split_path(path)
    looked_up = len(parts) - parts.count("..")
    return join_path(parts) if looked_up <= _MAX_PATH_PARTS else None


def _add_line(
    lines: list[_HookSetting | _Include], line: _HookSetting | _Include
) -> None:
    """Append a line, dropping a repeat; a hook line replaces a hook line before it."""
    if lines and isinstance(line, _HookSetting) and isinstance(lines[-1], _HookSetting):
        lines[-1] = line
    elif not lines or lines[-1] != line:
        lines.append(line)


def _parse(file: str, text: str) -> _ParsedFile:
    """Return the commands a file sets, each once, and its hook and include lines."""
    commands: dict[tuple[str, str], None] = {}
    lines: list[_HookSetting | _Include] = []
    for label, section, subsection, key, value in _settings(text):
        if _is_include(section, subsection, key):
            conditional = section == "includeif"
            _add_line(lines, _Include(value, conditional))
        elif (section, subsection, key) == ("core", None, "hookspath"):
            _add_line(lines, _HookSetting(file, label, value))
        elif command := _command(section, subsection, key, value):
            commands[(label, command)] = None
    has_relative_includes = any(
        isinstance(line, _Include) and _is_relative(line.path) for line in lines
    )
    return _ParsedFile(file, tuple(commands), tuple(lines), has_relative_includes)


def _is_whole(walked: _Walked) -> bool:
    """Report whether a walk read every line, cut by neither depth nor an open file."""
    return not (walked.cut or walked.open_files_hit)


def _is_conditional(part: _InForce | _Include) -> bool:
    """Report whether a part of a plan is an include line that holds under includeIf."""
    return isinstance(part, _Include) and part.conditional


def _interned(graph: _InForce, runs: dict[tuple[object, ...], _InForce]) -> _InForce:
    """Return the run graph of the same settings made before, or this one kept."""
    included = tuple(id(member) for member in graph.included)
    shape = (graph.replaces_earlier, graph.own_setting, included)
    return runs.setdefault(shape, graph)


def _placed(
    sequence: list[_InForce | _Include],
) -> tuple[tuple[_InForce | _Include, ...], tuple[tuple[int, ...], ...]]:
    """Return the distinct parts of a sequence and the places each one stands at."""
    parts: list[_InForce | _Include] = []
    places: dict[object, list[int]] = {}
    for place, part in enumerate(sequence):
        identity = part if isinstance(part, _Include) else id(part)
        if identity not in places:
            parts.append(part)
            places[identity] = []
        places[identity].append(place)
    return tuple(parts), tuple(tuple(at) for at in places.values())


def _composed(plan: _Plan, real: str, walks: dict[_Include, _Walked]) -> _Walked:
    """Return what a file leaves in force: its runs folded, its other lines walked."""
    graphs = [
        part if isinstance(part, _InForce) else walks[part].in_force
        for part in plan.parts
    ]
    last_reset = max(
        (
            places[-1]
            for part, graph, places in zip(plan.parts, graphs, plan.places, strict=True)
            if graph.replaces_earlier and not _is_conditional(part)
        ),
        default=0,
    )
    standing = sorted(
        (places[bisect.bisect_left(places, last_reset)], index)
        for index, places in enumerate(plan.places)
        if places[-1] >= last_reset and graphs[index] is not _NOTHING_IN_FORCE
    )
    fold = _Fold()
    for _, index in standing:
        fold.add_included(graphs[index], _is_conditional(plan.parts[index]))
    lines = [part for part in plan.parts if isinstance(part, _Include)]
    open_files_hit = frozenset[str]().union(
        *(walks[line].open_files_hit for line in lines)
    )
    return _Walked(
        fold.result(),
        bound_to_account=any(
            _from_home(line.path) or walks[line].bound_to_account for line in lines
        ),
        cut=plan.cut or any(walks[line].cut for line in lines),
        levels_read=max(
            [plan.levels_read, *(1 + walks[line].levels_read for line in lines)]
        ),
        open_files_hit=open_files_hit.difference((real,)),
    )


@register_plugin
class GitConfigCommand(LinuxPlugin):
    """Detects the commands and hook folders set in git configuration files."""

    definition = CheckDefinition(
        id="git_config_command",
        technique="Git Configuration Command",
        mitre_id="T1546",
        description=(
            "git runs the commands a configuration file sets, such as the pager, "
            "the editor, shell aliases, filters and drivers, and the hooks of "
            "core.hooksPath, when the account uses the git feature they belong to."
        ),
    )

    def __init__(self, context: LinuxContext) -> None:
        """Bind the check to one tree, with no file read and no path resolved yet."""
        super().__init__(context)
        self._parsed: dict[str, _ParsedFile] = {}
        self._files_past_cap: set[str] = set()
        self._real_paths: dict[str, str] = {}
        self._plans: dict[tuple[_WalkKey, int | None], _Plan] = {}
        self._account_walks: dict[tuple[_WalkKey, str | None], tuple[int, _Walked]] = {}
        self._reported_files: set[tuple[str, AccessLevel]] = set()
        self._reported_graphs: dict[tuple[int, AccessLevel, str | None], _InForce] = {}
        self._reported_hooks: set[tuple[str, str, AccessLevel]] = set()

    def run(self) -> list[Finding]:
        """Report the system file as root, then each account's ~ paths and own files."""
        system = _Configuration(AccessLevel.ROOT, None, AccessLevel.ROOT)
        findings = self._config_findings(system, _SYSTEM_CONFIG)
        for account in self.context.user_homes:
            home = account.home.rstrip("/")
            access = access_for(account)
            from_system = _Configuration(access, home, AccessLevel.ROOT)
            findings.extend(self._config_findings(from_system, _SYSTEM_CONFIG))
            for relative in _USER_CONFIGS:
                configuration = _Configuration(access, home, access)
                config_path = f"{home}/{relative}"
                findings.extend(self._config_findings(configuration, config_path))
        return findings

    @functools.cached_property
    def _homes_by_name(self) -> dict[str, str]:
        """Map each account name to its home, the first entry of a name counting."""
        homes: dict[str, str] = {}
        for account in self.context.accounts:
            homes.setdefault(account.name, account.home.rstrip("/"))
        return homes

    def _config_findings(
        self, configuration: _Configuration, config_path: str
    ) -> list[Finding]:
        """Report the commands and hooks of one configuration file and its includes."""
        real = self._real_path(config_path)
        walked = self._walk(
            configuration, configuration.file_access, config_path, real, 0
        )
        hooks = self._hook_findings(walked.in_force, configuration)
        return [*configuration.findings, *hooks]

    def _walk(
        self,
        configuration: _Configuration,
        access: AccessLevel,
        path: str,
        real: str,
        depth: int,
    ) -> _Walked:
        """Return what a file leaves in force, from a walk no deeper or left whole."""
        parsed = self._parsed_file(path, real)
        self._report_commands(configuration, access, parsed, real)
        if not parsed.lines:
            return _NOTHING_READ
        directory = path.rpartition("/")[0]
        base = self._real_path(directory or "/") if parsed.has_relative_includes else ""
        key = (real, base, access)
        account_key = (key, configuration.home)
        known = self._account_walks.get(account_key)
        if known is not None and (known[0] <= depth or _is_whole(known[1])):
            return known[1]
        configuration.open_files.add(real)
        walked = self._walk_lines(configuration, access, parsed, directory, key, depth)
        configuration.open_files.discard(real)
        self._account_walks[account_key] = (depth, walked)
        return walked

    def _report_commands(
        self,
        configuration: _Configuration,
        access: AccessLevel,
        parsed: _ParsedFile,
        real: str,
    ) -> None:
        """Report the commands of a file once for each access that walks it."""
        if (real, access) not in self._reported_files:
            self._reported_files.add((real, access))
            configuration.findings.extend(self._command_findings(parsed, access))

    def _walk_lines(
        self,
        configuration: _Configuration,
        access: AccessLevel,
        parsed: _ParsedFile,
        directory: str,
        key: _WalkKey,
        depth: int,
    ) -> _Walked:
        """Return what the hook and include lines of a file leave in force."""
        real = key[0]
        plan = self._known_plan(key, depth)
        if plan is None:
            plan, walks = self._planned(
                configuration, access, parsed, directory, real, depth
            )
            self._plans[(key, depth if plan.cut else None)] = plan
            return _composed(plan, real, walks)
        walks = {
            line: self._walk_include(
                configuration, access, parsed.file, line, directory, depth
            )
            for line in plan.parts
            if isinstance(line, _Include)
        }
        return _composed(plan, real, walks)

    def _known_plan(self, key: _WalkKey, depth: int) -> _Plan | None:
        """Return the plan of a file left whole that fits here, or one made here."""
        whole = self._plans.get((key, None))
        if whole is not None and depth + whole.levels_read <= _MAX_INCLUDE_DEPTH:
            return whole
        return self._plans.get((key, depth))

    def _planned(
        self,
        configuration: _Configuration,
        access: AccessLevel,
        parsed: _ParsedFile,
        directory: str,
        real: str,
        depth: int,
    ) -> tuple[_Plan, dict[_Include, _Walked]]:
        """Return a file's plan and the walk of each of its include lines, once each."""
        run = _Fold()
        segments: list[_Fold | _Include] = [run]
        walks: dict[_Include, _Walked] = {}
        cut = False
        levels_read = 0
        for line in parsed.lines:
            if isinstance(line, _HookSetting):
                run.add_setting(_WalkedSetting(line, access))
                continue
            walked = walks.get(line)
            if walked is None:
                walked = self._walk_include(
                    configuration, access, parsed.file, line, directory, depth
                )
                walks[line] = walked
            outer_files_hit = walked.open_files_hit.difference((real,))
            if _from_home(line.path) or walked.bound_to_account or outer_files_hit:
                if run.is_empty():
                    segments.insert(-1, line)
                else:
                    run = _Fold()
                    segments += (line, run)
                continue
            run.add_included(walked.in_force, line.conditional)
            cut = cut or walked.cut
            levels_read = max(levels_read, 1 + walked.levels_read)
        runs: dict[tuple[object, ...], _InForce] = {}
        folded = (
            segment
            if isinstance(segment, _Include)
            else _interned(segment.result(), runs)
            for segment in segments
        )
        parts, places = _placed(
            [part for part in folded if part is not _NOTHING_IN_FORCE]
        )
        return _Plan(parts, places, cut, levels_read), walks

    def _walk_include(
        self,
        configuration: _Configuration,
        access: AccessLevel,
        file: str,
        line: _Include,
        directory: str,
        depth: int,
    ) -> _Walked:
        """Return what one include line of a file leaves in force, walking its file."""
        if depth == _MAX_INCLUDE_DEPTH:
            return _LEFT_AT_DEPTH_LIMIT
        image_path = self._include_path(line.path, directory, configuration.home)
        spelling = self._spelling(image_path, file) if image_path else None
        if spelling is None:
            return _NOTHING_READ
        if spelling not in configuration.include_paths:
            if len(configuration.include_paths) == _MAX_INCLUDE_PATHS:
                self._record_cap(file)
                return _NOTHING_READ
            configuration.include_paths.add(spelling)
        real = self._real_path(spelling)
        if real in configuration.open_files:
            return _NOTHING_READ._replace(open_files_hit=frozenset((real,)))
        if _from_home(line.path):
            access = configuration.access
        return self._walk(configuration, access, image_path, real, depth + 1)

    def _include_path(self, path: str, directory: str, home: str | None) -> str:
        """Return the image path git reads for an include path, or empty for none."""
        if path.startswith("~"):
            path = self._expanded(path, home)
        elif _is_relative(path):
            path = f"{directory}/{path}"
        if path.endswith(("/", "/.")) or byte_length(path) >= _PATH_MAX:
            return ""
        return path

    def _expanded(self, path: str, home: str | None) -> str:
        """Return a ~ or ~user path with that account's home in front, or empty."""
        prefix, _, rest = path.partition("/")
        account_name = prefix.removeprefix("~")
        owner_home = self._homes_by_name.get(account_name) if account_name else home
        return "" if owner_home is None else f"{owner_home}/{rest}"

    def _record_cap(self, file: str) -> None:
        """Record once for a file that the include paths it names went past the cap."""
        if file not in self._files_past_cap:
            self._files_past_cap.add(file)
            ledger.record_artifact_failure(
                self.definition.id,
                file,
                f"more than {_MAX_INCLUDE_PATHS} include paths were found, "
                "and the rest was left unread",
            )

    def _spelling(self, path: str, file: str) -> str | None:
        """Return a path spelt plainly, recording a failure past the part limit."""
        spelling = _plain_spelling(path)
        if spelling is None:
            ledger.record_artifact_failure(
                self.definition.id,
                file,
                f"an include path or hook folder of more than {_MAX_PATH_PARTS} "
                "parts was found and left unread",
            )
        return spelling

    def _parsed_file(self, path: str, real: str) -> _ParsedFile:
        """Return what a file sets, read once under the first path that names it."""
        if real not in self._parsed:
            text = self._read_text(path, _MAX_CONFIG_BYTES)
            self._parsed[real] = _parse(path, text)
        return self._parsed[real]

    def _real_path(self, spelling: str) -> str:
        """Return the one image path a spelling names, links followed, resolved once."""
        if spelling not in self._real_paths:
            self._real_paths[spelling] = self.filesystem.real_path(spelling)
        return self._real_paths[spelling]

    def _command_findings(
        self, parsed: _ParsedFile, access: AccessLevel
    ) -> list[Finding]:
        """Report the command of each setting of one file that runs one."""
        return [
            self.make_finding(
                path=_ROW_PATH_FORMAT.format(parsed.file, label),
                value=command,
                access=access,
                time_evidence=(FileWriteTime(path=parsed.file),),
            )
            for label, command in parsed.commands
        ]

    def _hook_findings(
        self, in_force: _InForce, configuration: _Configuration
    ) -> list[Finding]:
        """Report the hooks of each folder a setting in force names, each graph once."""
        access, home = configuration.access, configuration.home
        findings: list[Finding] = []
        pending = [in_force]
        while pending:
            graph = pending.pop()
            reported = (id(graph), access, home if graph.home_relative else None)
            file_reported = (id(graph), configuration.file_access, None)
            if reported in self._reported_graphs or (
                not graph.home_relative and file_reported in self._reported_graphs
            ):
                continue
            # Holding the graph keeps its id from passing to a graph made later.
            self._reported_graphs[reported] = graph
            if graph.own_setting is not None:
                findings.extend(
                    self._setting_findings(graph.own_setting, configuration)
                )
            pending.extend(reversed(graph.included))
        return findings

    def _setting_findings(
        self, walked: _WalkedSetting, configuration: _Configuration
    ) -> list[Finding]:
        """Report each file in the folder a setting names, a ~ folder for each home."""
        access, home = configuration.access, configuration.home
        setting = walked.line
        folder = setting.folder
        if folder.startswith("~"):
            if home is None and _from_home(folder):
                return []
            folder = self._expanded(folder, home) or folder
        hooks = self._hooks(folder, setting.file)
        path = _ROW_PATH_FORMAT.format(setting.file, setting.label)
        reported_as = (access, walked.walked_as)
        findings: list[Finding] = []
        for hook in hooks or [folder]:
            if any(
                (path, hook, level) in self._reported_hooks for level in reported_as
            ):
                continue
            self._reported_hooks.add((path, hook, access))
            findings.append(
                self.make_finding(
                    path=path,
                    value=hook,
                    access=access,
                    command=None if hooks else "",
                    resolve_target=hook if hooks else "",
                    time_evidence=(FileWriteTime(path=setting.file),),
                )
            )
        return findings

    def _hooks(self, folder: str, file: str) -> list[str]:
        """Return the files directly inside an absolute hook folder of the image."""
        # git looks a relative hook folder up in each repository it works in.
        if not folder.startswith("/") or byte_length(folder) >= _PATH_MAX:
            return []
        if self._spelling(folder, file) is None:
            return []
        parent = folder.rstrip("/")
        paths = (f"{parent}/{name}" for name in self.filesystem.list_names(folder))
        return [path for path in paths if self.filesystem.is_file(path)]
