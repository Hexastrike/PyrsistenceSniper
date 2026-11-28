"""The sudoers policy as the sudo checks read it, includes followed."""

from __future__ import annotations

import enum
import itertools
import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from typing import NamedTuple

from pyrsistencesniper.core import ledger
from pyrsistencesniper.linux.context import LinuxContext
from pyrsistencesniper.posix.paths import NAME_MAX, PATH_MAX, byte_length, split_path

_MAIN_FILE = "/etc/sudoers"
_MAIN_FILES = (_MAIN_FILE, "/usr/etc/sudoers")
_SUDO_RS_FILE = "/etc/sudoers-rs"
_DROP_IN_DIRECTORY = "/etc/sudoers.d"
_SUDO_CONF = "/etc/sudo.conf"

_QUOTED_IN_COMMANDS = frozenset("*?[]!^:\\,= \t#")

_MAX_FILE_BYTES = 1 << 20
_SUDO_DEPTH_LIMIT = 128
_SUDO_STACK_INCREMENT = 16
# sudo tests its depth limit only when its stack of open files is full and grows.
_MAX_INCLUDE_DEPTH = _SUDO_DEPTH_LIMIT + _SUDO_STACK_INCREMENT
_MAX_LOOKUPS_PER_POLICY = 1024
# Looking a path up in the tree takes time quadratic in its components.
_MAX_PATH_PARTS = 32

_PLUGIN = re.compile(r"(?i:plugin)[ \t]+(sudoers_(?:audit|policy))[ \t]+[^ \t]+")
_POLICY_FILE = re.compile(r"[ \t]sudoers_file=([^ \t]+)")
_SKIPPED_NAME = re.compile(r"~$|\.")
_STATEMENT_BLANKS = re.compile(r"[ \t\n]+")

# The lexer patterns follow those of sudo's toke.l, the newline left out.
_WORD_CHARACTER = r'[^#>!=:,() \t\r\\"]|\\[^\t]'
_WORD = re.compile(rf"(?:{_WORD_CHARACTER})+")
_NUMERIC_ID = re.compile(r"#-?[0-9]+")
_INCLUDE = re.compile(
    r"#(?P<hashed>include|includedir)[ \t]+"
    rf"|[ \t]*@(?P<at>include|includedir)(?!{_WORD_CHARACTER})[ \t]*"
)
# A mark and its blanks bind a Defaults line only before what it is bound to.
# "Defaults@" is a plain word elsewhere, and another mark a stray character.
_DEFAULTS = re.compile(rf"[ \t]*Defaults(?=@|(?!{_WORD_CHARACTER}))")
_BINDING_MARK = re.compile(rf'[:@>!][ \t]*+!*+(?={_WORD_CHARACTER}|"|#-?[0-9])')
# "#" opens no comment before a digit, a return within the line, or a "-" that
# a digit, a return or the line end follows.
_COMMENT = re.compile(r"#(?:-[^\r0-9]|[^\r0-9-]|\r?\Z)")
_CONTINUATION = re.compile(r"\\[ \t]*\r?$")
_BLANK_RUN = re.compile(r"[ \t]+")
_PATH = re.compile(r"/(?:\\[,:= \t#]|[^,:=\\ \t\r#])+")
# The body of "^...$": a "#" or "$" belongs to it right behind any backslash.
_REGEX_BODY = re.compile(r"(?:[^#$\r]|(?<=\\)[#$])*+")
_NO_REGEX_SCAN = (0, -1)
_COMMAND_ARGUMENT = re.compile(r"[^#\\:, \t\r]+")
_BOUND_LIST_COMMA = re.compile(r"[ \t]*,[ \t]*")
_SETTING_NAME = re.compile(r"[a-z_]+")
_SETTING_WORD = re.compile(r'(?:[^#!=, \t\r\\"]|\\[^\r])(?:[^#=, \t\r\\"]|\\[^\r])*')
_STRING_END = re.compile(r'(?<!\\)"')
# An include word holds a blank behind a backslash from its second character on.
_INCLUDE_WORD = re.compile(r'[^" \t\n\v\f\r](?:\\[ \t]|[^ \t\n\v\f\r])*+')
_WORD_ESCAPE = re.compile(rb"\\(?:x([0-9A-Fa-f]{2})|(.))", re.DOTALL)

_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[0-9]{1,2})"
_IPV4_ADDRESS = rf"{_OCTET}(?:\.{_OCTET}){{3}}"
_IPV6_GROUP = r"(?:[0-9A-Fa-f]{1,4})?:"
_IPV6_ADDRESS = (
    rf"(?:{_IPV6_GROUP}){{2,6}}:{_IPV4_ADDRESS}"
    rf"|(?:{_IPV6_GROUP}){{2,7}}(?:[0-9A-Fa-f]{{1,4}})?"
)
# Netgroups, groups, aliases (ALL among them) and addresses keep the lexer state.
# sudo prefers them to a word as long, except to the CWD and CHROOT keywords.
_STATE_KEEPING_TOKENS = (
    re.compile(rf"\+(?:{_WORD_CHARACTER})+"),
    re.compile(rf"%:?(?:(?:{_WORD_CHARACTER})+|{_NUMERIC_ID.pattern})"),
    re.compile(r"[A-Z][A-Z0-9_]*"),
    re.compile(
        rf"{_IPV4_ADDRESS}(?:/{_IPV4_ADDRESS}|/(?:3[0-2]|[12][0-9]|[0-9]))?"
        rf"|(?:{_IPV6_ADDRESS})"
        rf"(?:/(?:{_IPV6_ADDRESS})|/(?:12[0-8]|1[01][0-9]|[1-9]?[0-9]))?"
    ),
)


class _State(enum.Enum):
    """The states of sudo's lexer that decide what a quote, "#" and a backslash mean."""

    RULE = enum.auto()
    COMMAND = enum.auto()
    OPTION_PATH = enum.auto()
    BINDING = enum.auto()
    SETTING_NAME = enum.auto()
    SETTING_VALUE = enum.auto()


class _Lookup(enum.Enum):
    """What sudo meets when it opens one entry of a search list."""

    HELD = enum.auto()
    ABSENT = enum.auto()
    NOT_A_DIRECTORY = enum.auto()
    NAME_TOO_LONG = enum.auto()


class _Line(NamedTuple):
    """A statement of a sudoers file, or an include line with the path it names."""

    directive: str
    text: str


def _short_host(hostname: str) -> str:
    """Return the host name as sudo puts it for %h: up to its first dot, "/" as "_"."""
    return hostname.partition(".")[0].replace("/", "_")


def _is_comment(line: str) -> bool:
    """Report whether a line is a comment, a "#" that opens one behind its blanks."""
    return _COMMENT.match(line, len(line) - len(line.lstrip(" \t"))) is not None


def _first_token(line: str) -> tuple[int, _State]:
    """Return where a statement's first token starts and the lexer state it is in."""
    defaults = _DEFAULTS.match(line)
    if defaults is None:
        return 0, _State.RULE
    keyword_end = defaults.end()
    binding = _BINDING_MARK.match(line, keyword_end)
    if binding is not None:
        return binding.end(), _State.BINDING
    if line.startswith("@", keyword_end):
        return keyword_end + 1, _State.RULE
    return keyword_end, _State.BINDING


def _c_string(text: str) -> str:
    """Return a text up to its first NUL, where a C string ends."""
    return text.partition("\0")[0]


def _is_hash_include(line: str) -> bool:
    """Report whether a line opens with "#include" or "#includedir" and a blank."""
    include = _INCLUDE.match(line)
    return include is not None and include["hashed"] is not None


def _include_path(word: str) -> str:
    """Return the path a bare include word names, escapes resolved, cut at a NUL."""
    raw = _WORD_ESCAPE.sub(
        lambda escape: bytes.fromhex(escape[1].decode()) if escape[1] else escape[2],
        word.encode("utf-8", "surrogateescape"),
    )
    return _c_string(raw.decode("utf-8", "surrogateescape"))


def _without_outer_quotes(value: str) -> str:
    """Strip the quotes sudo strips off an include path, a relative path's last kept."""
    if len(value) <= 1 or value[0] != '"' or value[-1] != '"':
        return value
    inner = value[1:-1]
    if not inner or inner.startswith("/"):
        return inner
    return value[1:]


def _folder_ends(path: str) -> Iterator[int]:
    """Yield the end of each folder a path steps into, "." and empty steps left out."""
    start = 1
    while (end := path.find("/", start)) != -1:
        if path[start:end] not in {"", "."}:
            yield end
        start = end + 1


def _with_escaped_bytes(text: str) -> str:
    """Return text with each byte that UTF-8 fails to decode as a backslash escape."""
    raw = text.encode("utf-8", "surrogateescape")
    return raw.decode("utf-8", "backslashreplace")


class _Statement:
    """One statement of a sudoers file, read across the lines sudo joins."""

    def __init__(self, line: str, lines: Iterator[str]) -> None:
        self._lines = lines
        self._joined_lines = [line.removesuffix("\r")]
        self._line = line
        self.position = 0
        self._last_regex_scan = _NO_REGEX_SCAN
        self.runs_into_include = False

    def read_statement(self) -> str:
        """Return the text of the statement the line starts, with the lines it joins."""
        if _CONTINUATION.search(self._line) is not None:
            self.position, state = _first_token(self._line)
            self._read_tokens(state)
        return self._text()

    def read_include_line(self, include: re.Match[str]) -> str:
        """Return the path of the include line the line starts."""
        self.position = include.end()
        path = self._read_include_path()
        # sudo 1.8 ends an "#include" line at its newline, so the lexer goes on
        # behind the path of an "@include" line only.
        if include["at"] is not None:
            self._read_tokens(_State.RULE)
        return path

    def _text(self) -> str:
        """Return the statement's lines as read, joints and a CRLF line end left out."""
        return "\n".join(self._joined_lines)

    def _join(self, cut: int, line: str) -> None:
        """Go on to a joined line, cutting the one read so far at its backslash."""
        self._joined_lines[-1] = self._line[:cut]
        self._line = line
        self.position = 0
        self._last_regex_scan = _NO_REGEX_SCAN
        self._joined_lines.append(line.removesuffix("\r"))

    def _join_unindented(self, cut: int) -> None:
        """Join the next line, its leading blanks dropped, as strings and paths do."""
        self._join(cut, next(self._lines, "").lstrip(" \t"))

    def _width(self, pattern: re.Pattern[str]) -> int:
        """Return how many characters a pattern matches at the position."""
        match = pattern.match(self._line, self.position)
        return 0 if match is None else match.end() - self.position

    def _opens_comment(self) -> bool:
        """Report whether a "#" at the position opens a comment by sudo's rule."""
        return _COMMENT.match(self._line, self.position) is not None

    def _regex_width(self) -> int:
        """Return the length of the regular expression a "^" opens here, 0 for none."""
        caret = self.position
        if not self._line.startswith("^", caret):
            return 0
        stop, dollar = self._last_regex_scan
        if caret >= stop:
            body = _REGEX_BODY.match(self._line, caret + 1)
            stop = caret + 1 if body is None else body.end()
            if self._line.startswith("$", stop):
                dollar = stop
            else:
                dollar = self._line.rfind("$", caret + 1, stop)
            self._last_regex_scan = (stop, dollar)
        return dollar + 1 - caret if dollar > caret else 0

    def _kept_width(self) -> int:
        """Return the length of the longest state-keeping token at the position."""
        return max(map(self._width, _STATE_KEEPING_TOKENS))

    def _read_string(self) -> str | None:
        """Read the string that opens at the position, None where it stays open."""
        self.position += 1
        body: list[str] = []
        while (close := _STRING_END.search(self._line, self.position)) is None:
            joint = _CONTINUATION.search(self._line, self.position)
            if joint is None:
                return None
            body.append(self._line[self.position : joint.start()])
            self._join_unindented(joint.start())
        body.append(self._line[self.position : close.start()])
        self.position = close.end()
        return "".join(body)

    def _read_include_path(self) -> str:
        """Read the path of an include line, empty where it names no file."""
        while (joint := _CONTINUATION.match(self._line, self.position)) is not None:
            self._join_unindented(joint.start())
        if self._line.startswith('"', self.position):
            value = (self._read_string() or "").replace('\\"', '"')
        else:
            word = _INCLUDE_WORD.match(self._line, self.position)
            if word is None:
                return ""
            self.position = word.end()
            value = _include_path(word[0])
        return _without_outer_quotes(value)

    def _read_tokens(self, state: _State) -> None:
        """Read tokens to the statement's end or to a joint into an #include line."""
        current: _State | None = state
        while current is not None and self.position < len(self._line):
            if _CONTINUATION.match(self._line, self.position) is None:
                current = _TOKEN_READERS[current](self)
                continue
            line = next(self._lines, "")
            self.runs_into_include = current is _State.RULE and _is_hash_include(line)
            self._join(self.position, "" if self.runs_into_include else line)

    def _rule_token(self) -> _State | None:
        """Read one token of a rule or an alias and return the state it leads to."""
        character = self._line[self.position]
        if character in " \t":
            self.position += self._width(_BLANK_RUN)
            return _State.RULE
        if character == '"':
            return None if self._read_string() is None else _State.RULE
        if character == "#":
            if self._opens_comment():
                return None
            self.position += self._width(_NUMERIC_ID) or 1
            return _State.RULE
        return self._rule_word(character)

    def _rule_word(self, character: str) -> _State:
        """Read the command, option, word or other token a rule holds here."""
        word_width = self._width(_WORD)
        if (kept_width := self._kept_width()) > word_width:
            self.position += kept_width
            return _State.RULE
        if character == "/" and (path_width := self._width(_PATH)) >= word_width:
            self.position += path_width
            ends_in_folder = self._line.endswith("/", 0, self.position)
            return _State.RULE if ends_in_folder else _State.COMMAND
        if character == "^" and (regex_width := self._regex_width()) >= word_width:
            self.position += regex_width
            return _State.COMMAND
        word = self._line[self.position : self.position + word_width]
        self.position += word_width or 1
        if word == "sudoedit":
            return _State.COMMAND
        return _State.OPTION_PATH if word in {"CWD", "CHROOT"} else _State.RULE

    def _command_token(self) -> _State:
        """Read one token of a command's arguments, up to the mark that ends them."""
        character = self._line[self.position]
        if character in "#:,\r":
            return _State.RULE
        if character in " \t":
            self.position += self._width(_BLANK_RUN)
        elif character == "\\":
            escaped = self._line[self.position + 1 : self.position + 2]
            self.position += 2 if escaped in _QUOTED_IN_COMMANDS else 1
        else:
            argument_width = self._width(_COMMAND_ARGUMENT)
            if character == "=" and argument_width == 1:
                return _State.RULE
            self.position += argument_width
        return _State.COMMAND

    def _option_path_token(self) -> _State | None:
        """Read one token where a CWD or CHROOT option expects its path."""
        if self._line.startswith('"', self.position):
            return None if self._read_string() is None else _State.RULE
        path_width = max(self._width(_WORD), self._width(_PATH))
        kept_width = self._kept_width()
        if path_width > kept_width:
            self.position += path_width
            return _State.RULE
        self.position += kept_width or 1
        return _State.OPTION_PATH

    def _binding_token(self) -> _State | None:
        """Read one token of what a Defaults line is bound to."""
        comma_width = self._width(_BOUND_LIST_COMMA)
        if comma_width:
            self.position += comma_width
            return _State.BINDING
        blank_width = self._width(_BLANK_RUN)
        if blank_width:
            self.position += blank_width
            return _State.SETTING_NAME
        if self._line.startswith('"', self.position):
            return None if self._read_string() is None else _State.BINDING
        token_width = max(
            self._width(_NUMERIC_ID),
            self._width(_WORD),
            self._width(_PATH),
            self._regex_width(),
            self._kept_width(),
        )
        self.position += token_width or 1
        return _State.BINDING

    def _setting_name_token(self) -> _State | None:
        """Read one token where a Defaults line names its next setting."""
        if self._opens_comment():
            return None
        name_width = self._width(_SETTING_NAME)
        self.position += name_width or 1
        return _State.SETTING_VALUE if name_width else _State.SETTING_NAME

    def _setting_value_token(self) -> _State | None:
        """Read one token of a setting and its value."""
        if self._opens_comment():
            return None
        character = self._line[self.position]
        if character == '"':
            return None if self._read_string() is None else _State.SETTING_VALUE
        if character == ",":
            self.position += 1
            return _State.SETTING_NAME
        self.position += self._width(_SETTING_WORD) or 1
        return _State.SETTING_VALUE


_TOKEN_READERS: dict[_State, Callable[[_Statement], _State | None]] = {
    _State.RULE: _Statement._rule_token,
    _State.COMMAND: _Statement._command_token,
    _State.OPTION_PATH: _Statement._option_path_token,
    _State.BINDING: _Statement._binding_token,
    _State.SETTING_NAME: _Statement._setting_name_token,
    _State.SETTING_VALUE: _Statement._setting_value_token,
}


def _lexed_lines(text: str) -> Iterator[_Line]:
    """Yield the statements and include lines of a sudoers text that sudo keeps."""
    lines = (_c_string(line) for line in text.split("\n"))
    loses_next_line = False
    for line in lines:
        # Behind a joint into an "#include" line sudo loses each such line, then
        # one more line, which can be a comment or empty.
        if loses_next_line and _is_hash_include(line):
            continue
        include = _INCLUDE.match(line)
        if include is None and _is_comment(line):
            loses_next_line = False
            continue
        statement = _Statement(line, lines)
        if include is None:
            lexed = _Line("", statement.read_statement())
        else:
            keyword = include["hashed"] or include["at"]
            lexed = _Line(keyword, statement.read_include_line(include))
        if not loses_next_line:
            yield lexed
        loses_next_line = statement.runs_into_include


def _file_lines(text: str) -> list[_Line]:
    """Return a file's distinct statements and include lines in file order."""
    lines: dict[_Line, None] = {}
    for line in _lexed_lines(text):
        if line.directive:
            lines.setdefault(line)
            continue
        statement = _STATEMENT_BLANKS.sub(" ", line.text).strip(" ")
        if statement:
            lines.setdefault(_Line("", _with_escaped_bytes(statement)))
    return list(lines)


def _file_text(context: LinuxContext, path: str, check_id: str) -> str:
    """Return a file's text with undecodable bytes kept, recording a failed read."""
    content = context.read_bytes(path, _MAX_FILE_BYTES, check_id)
    return content.decode("utf-8", "surrogateescape")


def _sudo_conf_lines(text: str) -> Iterator[str]:
    """Yield the lines of sudo.conf as C strings, comments cut and lines joined."""
    parts: list[str] = []
    for raw in text.split("\n"):
        line = raw.rstrip("\r").lstrip(" \t")
        # sudo looks for "#" up to a NUL, and for a joint at the line's last byte.
        comment = _c_string(line).find("#")
        if comment != -1:
            line = line[:comment]
        elif line.endswith("\\") and not line.endswith("\\\\"):
            parts.append(line[:-1])
            continue
        yield _c_string("".join((*parts, line)))
        parts = []
    if parts:
        yield _c_string("".join(parts))


def _plugin_search_lists(context: LinuxContext, check_id: str) -> list[list[str]]:
    """Return the files the first line of each sudoers plugin in sudo.conf lists."""
    sudoers_files: dict[str, str] = {}
    for line in _sudo_conf_lines(_file_text(context, _SUDO_CONF, check_id)):
        plugin = _PLUGIN.match(line)
        if plugin is not None:
            arguments = _POLICY_FILE.findall(line, plugin.end())
            sudoers_files.setdefault(plugin[1], arguments[-1] if arguments else "")
    search_lists: list[list[str]] = []
    for sudoers_file in sudoers_files.values():
        search_list: list[str] = []
        for file in sudoers_file.split(":"):
            if byte_length(file) >= PATH_MAX:
                break
            if file.startswith("/"):
                search_list.append(file)
        search_lists.append(search_list)
    return search_lists


def _policy_files(tree: _SudoersTree) -> list[str]:
    """Return the policy files of sudo, of sudo-rs and of the sudo.conf plugin lines."""
    plugin_lists = _plugin_search_lists(tree.context, tree.check_id)
    opened = [
        tree.opened_entry(_MAIN_FILES, _MAIN_FILE),
        tree.opened_entry((_SUDO_RS_FILE,), _SUDO_RS_FILE),
        *(tree.opened_entry(files, _SUDO_CONF) for files in plugin_lists),
    ]
    is_file = tree.context.filesystem.is_file
    return [path for path in opened if path is not None and is_file(path)]


class _SudoersTree:
    """The sudoers files of a tree, each read and lexed once, and their statements."""

    def __init__(self, context: LinuxContext, check_id: str) -> None:
        self.context = context
        self.check_id = check_id
        self.host = _short_host(context.hostname)
        self.statements: dict[tuple[str, str], None] = {}
        self._names: dict[str, dict[str, None]] = {}
        self._folders: dict[str, _Lookup] = {}
        self._read_files: dict[str, tuple[_Line, ...]] = {}

    def names(self, folder: str) -> dict[str, None]:
        """Return the names in a folder, given as the path it resolves to."""
        if folder not in self._names:
            self._names[folder] = dict.fromkeys(
                self.context.filesystem.list_names(folder)
            )
        return self._names[folder]

    def opened_entry(self, paths: Iterable[str], holder: str) -> str | None:
        """Return the list entry sudo opens, None where it opens none or one is lost."""
        for path in paths:
            resolved = self._resolved(path, holder)
            if resolved is None:
                return None
            found = self._look_up(path, resolved)
            if found is not _Lookup.ABSENT:
                return path if found is _Lookup.HELD else None
        return None

    def _resolved(self, path: str, holder: str) -> str | None:
        """Return a path with its links followed, None for one too deep to read."""
        if len(split_path(path)) > _MAX_PATH_PARTS:
            ledger.record_artifact_failure(
                self.check_id,
                holder,
                f"the policy names a path of more than {_MAX_PATH_PARTS} components, "
                "and it was left unread",
            )
            return None
        resolved = self.context.filesystem.resolve(path)
        if len(split_path(resolved)) > _MAX_PATH_PARTS:
            ledger.record_artifact_failure(
                self.check_id,
                holder,
                "the links of a path the policy names lead to more than "
                f"{_MAX_PATH_PARTS} components, and it was left unread",
            )
            return None
        return resolved

    def _look_up(self, path: str, resolved: str) -> _Lookup:
        """Tell what opening a path meets, its named folders checked in turn."""
        resolve = self.context.filesystem.resolve
        for end in _folder_ends(path):
            found = self._folder(resolve(path[:end]))
            if found is not _Lookup.HELD:
                return found
        return self._walk_to(resolved)

    def _folder(self, resolved: str) -> _Lookup:
        """Tell what a folder on the way to a file is, worked out once per folder."""
        found = self._folders.get(resolved)
        if found is None:
            found = self._walk_to(resolved)
            filesystem = self.context.filesystem
            if found is _Lookup.HELD and filesystem.is_dir(resolved) is False:
                found = _Lookup.NOT_A_DIRECTORY
            self._folders[resolved] = found
        return found

    def _walk_to(self, resolved: str) -> _Lookup:
        """Tell what a walk name by name down a resolved path meets."""
        folder = ""
        for part in split_path(resolved):
            if byte_length(part) > NAME_MAX:
                return _Lookup.NAME_TOO_LONG
            if part not in self.names(folder or "/"):
                return _Lookup.ABSENT
            folder = f"{folder}/{part}"
        return _Lookup.HELD

    def directory_files(self, directory: str, resolved: str) -> list[str]:
        """Return the files sudo reads from a directory: no "~" at the end, no dot."""
        return [
            f"{directory}/{name}"
            for name in self.names(resolved)
            if not _SKIPPED_NAME.search(name)
        ]

    def lines_to_walk(self, path: str, real: str) -> Sequence[_Line]:
        """Return a file's lines on its first read, its include lines after that."""
        include_lines = self._read_files.get(real)
        if include_lines is not None:
            return include_lines
        lines = _file_lines(_file_text(self.context, path, self.check_id))
        self._read_files[real] = tuple(line for line in lines if line.directive)
        return lines


class _PolicyWalk:
    """One policy file and the files it includes, walked by sudo's include rules."""

    def __init__(self, tree: _SudoersTree) -> None:
        self._tree = tree
        self._depths: dict[tuple[str, ...], int] = {}
        self._lookups = 0

    def read(self, path: str, depth: int, holder: str) -> None:
        """Add the statements of a file and of the files it includes as sudo does."""
        if self._opened_entry([path], holder) is not None:
            self._walk(path, depth)

    def read_drop_in_directory(self) -> None:
        """Read /etc/sudoers.d, which the main file of every distribution includes."""
        resolved = self._tree.context.filesystem.resolve(_DROP_IN_DIRECTORY)
        for file in self._tree.directory_files(_DROP_IN_DIRECTORY, resolved):
            self.read(file, 1, _DROP_IN_DIRECTORY)

    def _spend_lookup(self, holder: str) -> bool:
        """Spend one lookup of the policy, recording the loss once they are spent."""
        self._lookups += 1
        if self._lookups <= _MAX_LOOKUPS_PER_POLICY:
            return True
        ledger.record_artifact_failure(
            self._tree.check_id,
            holder,
            "the policy names files and directories more than "
            f"{_MAX_LOOKUPS_PER_POLICY} times, and the rest was left unread",
        )
        return False

    def _enter(self, key: tuple[str, ...], depth: int) -> bool:
        """Record an entry depth, False where an earlier entry was as near the top."""
        walked_depth = self._depths.get(key)
        if walked_depth is not None and walked_depth <= depth:
            return False
        self._depths[key] = depth
        return True

    def _opened_entry(self, paths: Sequence[str], holder: str) -> str | None:
        """Return the list entry sudo opens, each entry tried spending one lookup."""
        tried = itertools.takewhile(lambda _path: self._spend_lookup(holder), paths)
        return self._tree.opened_entry(tried, holder)

    def _walk(self, path: str, depth: int) -> None:
        """Walk a held file's lines, again only when it is reached nearer the top."""
        filesystem = self._tree.context.filesystem
        real = filesystem.real_path(path)
        relative_base = filesystem.real_path(path.rpartition("/")[0] or "/")
        if not self._enter((real, relative_base), depth):
            return
        for line in self._tree.lines_to_walk(path, real):
            if not line.directive:
                self._tree.statements[(path, line.text)] = None
            elif depth < _MAX_INCLUDE_DEPTH:
                self._follow(line, path, depth + 1)

    def _search_list(self, word: str, holder: str) -> list[str]:
        """Return the paths an include word lists, in the order sudo tries them."""
        if not word:
            return []
        host = self._tree.host
        growth = byte_length(host) - len("%h")
        prefix = "" if word.startswith("/") else f"{holder.rpartition('/')[0]}/"
        paths: list[str] = []
        for entry in word.split(":"):
            filled = byte_length(prefix + entry) + entry.count("%h") * growth
            if filled >= PATH_MAX:
                break
            expanded = prefix + entry.replace("%h", host)
            paths.extend(expanded.split(":"))
            prefix = ""
        # sudo puts the folder of the file before the first entry alone.
        return paths[:1] + [path for path in paths[1:] if path.startswith("/")]

    def _follow(self, include: _Line, holder: str, depth: int) -> None:
        """Read the file or directory sudo opens from an include line's search list."""
        paths = self._search_list(include.text, holder)
        if not paths:
            # A line naming no file spends one too, which bounds walking a file again.
            self._spend_lookup(holder)
            return
        path = self._opened_entry(paths, holder)
        if path is None:
            return
        if include.directive == "include":
            self._walk(path, depth)
            return
        for file in self._directory_files(path, depth):
            self.read(file, depth, holder)

    def _directory_files(self, path: str, depth: int) -> list[str]:
        """Return an included directory's files, again only nearer the top."""
        filesystem = self._tree.context.filesystem
        if not self._enter((filesystem.real_path(path),), depth):
            return []
        return self._tree.directory_files(path, filesystem.resolve(path))


def read_sudoers(context: LinuxContext, check_id: str) -> list[tuple[str, str]]:
    """Return each distinct statement of the sudoers policy with the file stating it."""
    tree = _SudoersTree(context, check_id)
    policies = _policy_files(tree)
    for policy in policies:
        _PolicyWalk(tree).read(policy, 0, policy)
    if not policies:
        _PolicyWalk(tree).read_drop_in_directory()
    return list(tree.statements)
