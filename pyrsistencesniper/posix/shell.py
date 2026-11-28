"""POSIX command lines: which program a persistence value really runs."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from pyrsistencesniper.core.models import Command

_BLANKS = " \t"
_ESCAPED_IN_DOUBLE_QUOTES: frozenset[str] = frozenset({"$", "`", '"', "\\", "\n"})
_CONTROL_OPERATORS: frozenset[str] = frozenset(
    {"\n", "&", "&&", ";", ";&", ";;", ";;&", "||"}
)
_PIPE_OPERATORS: frozenset[str] = frozenset({"|", "|&"})
_REDIRECTION_OPERATORS: frozenset[str] = frozenset(
    {"&>", "&>>", "<", "<&", "<<", "<<-", "<<<", "<>", ">", ">&", ">>", ">|"}
)
_SUBSHELL_OPERATORS: frozenset[str] = frozenset({"(", ")"})
_OPERATORS: tuple[str, ...] = tuple(
    sorted(
        _CONTROL_OPERATORS
        | _PIPE_OPERATORS
        | _REDIRECTION_OPERATORS
        | _SUBSHELL_OPERATORS,
        key=len,
        reverse=True,
    )
)
_OPERATOR_STARTS: frozenset[str] = frozenset(operator[0] for operator in _OPERATORS)

_SHELL_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
_REST_OF_WORD = re.compile(r".+", re.DOTALL)
_HELP_AND_VERSION: frozenset[str] = frozenset({"--help", "--version"})
_MAX_NESTING = 4


@dataclass(frozen=True, slots=True)
class _Token:
    """A word of a command line with its quoting taken out, or a shell operator."""

    text: str
    is_operator: bool = False


@dataclass(frozen=True, slots=True)
class _Syntax:
    """How a program reads its options: their values and the code or file they name."""

    value_letters: str = ""
    optional_value_letters: str = ""
    letter_arguments: dict[str, re.Pattern[str]] = field(default_factory=dict)
    long_value_options: frozenset[str] = frozenset()
    long_flag_options: frozenset[str] = frozenset()
    abbreviations: bool = False
    option_prefixes: tuple[str, ...] = ("-",)
    option_ends: tuple[str, ...] = ("--",)
    code_options: frozenset[str] = frozenset()
    file_options: frozenset[str] = frozenset()
    operand_is_code: bool = False


@dataclass(frozen=True, slots=True)
class _Wrapper:
    """A program that runs the command following its own options and operands."""

    syntax: _Syntax = _Syntax()
    leading_operands: int = 0
    setting: re.Pattern[str] | None = None
    split_options: frozenset[str] = frozenset()
    shell_command_options: frozenset[str] = frozenset()


_WRAPPERS: dict[str, _Wrapper] = {
    "busybox": _Wrapper(),
    "chroot": _Wrapper(
        _Syntax(
            long_value_options=frozenset({"--groups", "--userspec"}),
            long_flag_options=_HELP_AND_VERSION | {"--skip-chdir"},
            abbreviations=True,
        ),
        leading_operands=1,
    ),
    "command": _Wrapper(),
    "doas": _Wrapper(_Syntax(value_letters="Cu")),
    "env": _Wrapper(
        _Syntax(
            value_letters="CSau",
            long_value_options=frozenset(
                {"--argv0", "--chdir", "--split-string", "--unset"}
            ),
            long_flag_options=_HELP_AND_VERSION
            | {
                "--block-signal",
                "--debug",
                "--default-signal",
                "--ignore-environment",
                "--ignore-signal",
                "--list-signal-handling",
                "--null",
            },
            abbreviations=True,
        ),
        setting=re.compile(r"-\Z|[^=]*="),
        split_options=frozenset({"-S", "--split-string"}),
    ),
    "exec": _Wrapper(_Syntax(value_letters="a")),
    "flock": _Wrapper(
        _Syntax(
            value_letters="Ew",
            long_value_options=frozenset(
                {"--conflict-exit-code", "--timeout", "--wait"}
            ),
            long_flag_options=_HELP_AND_VERSION
            | {
                "--close",
                "--exclusive",
                "--fcntl",
                "--nb",
                "--no-fork",
                "--nonblocking",
                "--shared",
                "--unlock",
                "--verbose",
            },
            abbreviations=True,
        ),
        leading_operands=1,
        shell_command_options=frozenset({"-c", "--command"}),
    ),
    "ionice": _Wrapper(
        _Syntax(
            value_letters="Pcnpu",
            long_value_options=frozenset(
                {"--class", "--classdata", "--pgid", "--pid", "--uid"}
            ),
            long_flag_options=_HELP_AND_VERSION | {"--ignore"},
            abbreviations=True,
        )
    ),
    "nice": _Wrapper(
        _Syntax(
            value_letters="n",
            long_value_options=frozenset({"--adjustment"}),
            long_flag_options=_HELP_AND_VERSION,
            abbreviations=True,
        )
    ),
    "nohup": _Wrapper(),
    "setsid": _Wrapper(),
    "stdbuf": _Wrapper(
        _Syntax(
            value_letters="eio",
            long_value_options=frozenset({"--error", "--input", "--output"}),
            long_flag_options=_HELP_AND_VERSION,
            abbreviations=True,
        )
    ),
    "sudo": _Wrapper(
        _Syntax(
            value_letters="CDRTUgprtu",
            optional_value_letters="h",
            long_value_options=frozenset(
                {
                    "--auth-type",
                    "--chdir",
                    "--chroot",
                    "--close-from",
                    "--command-timeout",
                    "--group",
                    "--host",
                    "--login-class",
                    "--other-user",
                    "--prompt",
                    "--role",
                    "--type",
                    "--user",
                }
            ),
            long_flag_options=_HELP_AND_VERSION
            | {
                "--askpass",
                "--background",
                "--bell",
                "--edit",
                "--list",
                "--login",
                "--no-update",
                "--non-interactive",
                "--preserve-env",
                "--preserve-groups",
                "--remove-timestamp",
                "--reset-timestamp",
                "--set-home",
                "--shell",
                "--stdin",
                "--validate",
            },
            abbreviations=True,
        ),
        setting=_SHELL_ASSIGNMENT,
    ),
    "time": _Wrapper(
        _Syntax(
            value_letters="fo",
            long_value_options=frozenset({"--format", "--output-file"}),
            long_flag_options=_HELP_AND_VERSION
            | {"--append", "--portability", "--quiet", "--verbose"},
            abbreviations=True,
        )
    ),
    "timeout": _Wrapper(
        _Syntax(
            value_letters="ks",
            long_value_options=frozenset({"--kill-after", "--signal"}),
            long_flag_options=_HELP_AND_VERSION
            | {"--foreground", "--preserve-status", "--verbose"},
            abbreviations=True,
        ),
        leading_operands=1,
    ),
}

_POSIX_SHELL_SYNTAX = _Syntax(
    value_letters="oO",
    long_value_options=frozenset({"--init-file", "--rcfile"}),
    option_prefixes=("-", "+"),
    option_ends=("--", "-"),
)
_SHELLS: dict[str, _Syntax] = dict.fromkeys(
    ("ash", "bash", "dash", "ksh", "sh", "zsh"), _POSIX_SHELL_SYNTAX
) | {
    "fish": _Syntax(
        value_letters="CDcdfop",
        long_value_options=frozenset(
            {
                "--command",
                "--debug",
                "--debug-output",
                "--debug-stack-frames",
                "--features",
                "--init-command",
                "--profile",
                "--profile-startup",
            }
        ),
        long_flag_options=_HELP_AND_VERSION
        | {
            "--interactive",
            "--login",
            "--no-config",
            "--no-execute",
            "--print-debug-categories",
            "--print-rusage-self",
            "--private",
        },
        abbreviations=True,
        code_options=frozenset({"-C", "-c", "--command", "--init-command"}),
    )
}

_LANGUAGES: dict[str, _Syntax] = {
    "awk": _Syntax(
        value_letters="Ffv",
        long_value_options=frozenset({"--assign", "--field-separator", "--file"}),
        file_options=frozenset({"-f", "--file"}),
        operand_is_code=True,
    ),
    "lua": _Syntax(value_letters="el", code_options=frozenset({"-e"})),
    "node": _Syntax(
        value_letters="Cepr",
        long_value_options=frozenset(
            {"--conditions", "--eval", "--import", "--print", "--require"}
        ),
        code_options=frozenset({"-e", "-p", "--eval", "--print"}),
    ),
    "perl": _Syntax(
        value_letters="EIMem",
        letter_arguments={
            "0": re.compile(r"x[0-9A-Fa-f]+\Z|[0-7]{1,3}"),
            "C": re.compile(r"[0-9]+|[ADEILOSaio]+"),
            "D": re.compile(r"[0-9A-Za-z_]+"),
            "F": _REST_OF_WORD,
            "V": re.compile(r":.*", re.DOTALL),
            "d": re.compile(r"t?[:=].*|t(?![0-9A-Za-z_])", re.DOTALL),
            "i": _REST_OF_WORD,
            "l": re.compile(r"0[0-7]{0,3}|[0-7]{1,3}"),
            "x": _REST_OF_WORD,
        },
        code_options=frozenset({"-E", "-e"}),
    ),
    "php": _Syntax(
        value_letters="Scdfrtz",
        code_options=frozenset({"-r"}),
        file_options=frozenset({"-f"}),
    ),
    "python": _Syntax(
        value_letters="WXcm",
        long_value_options=frozenset({"--check-hash-based-pycs"}),
        code_options=frozenset({"-c", "-m"}),
    ),
    "ruby": _Syntax(
        value_letters="CEIXer",
        letter_arguments={
            "0": re.compile(r"[0-7]{1,3}"),
            "F": _REST_OF_WORD,
            "K": re.compile(r".", re.DOTALL),
            "W": re.compile(r":.*|[0-7]", re.DOTALL),
            "i": _REST_OF_WORD,
            "x": _REST_OF_WORD,
        },
        long_value_options=frozenset(
            {
                "--backtrace-limit",
                "--crash-report",
                "--disable",
                "--dump",
                "--enable",
                "--encoding",
                "--external-encoding",
                "--internal-encoding",
                "--parser",
            }
        ),
        code_options=frozenset({"-e"}),
    ),
}
_INTERPRETERS: frozenset[str] = frozenset(_SHELLS) | frozenset(_LANGUAGES)

_SWITCH_USER_SYNTAX = _Syntax(
    value_letters="Ggcsuw",
    long_value_options=frozenset(
        {
            "--command",
            "--group",
            "--session-command",
            "--shell",
            "--supp-group",
            "--user",
            "--whitelist-environment",
        }
    ),
    long_flag_options=_HELP_AND_VERSION
    | {"--fast", "--login", "--no-pty", "--preserve-environment", "--pty"},
    abbreviations=True,
    code_options=frozenset({"-c", "--command", "--session-command"}),
)


def _operator_at(command_line: str, position: int) -> str:
    """Return the longest shell operator that starts at a position, or empty."""
    if command_line[position] not in _OPERATOR_STARTS:
        return ""
    return next(
        (
            operator
            for operator in _OPERATORS
            if command_line.startswith(operator, position)
        ),
        "",
    )


def _read_double_quoted(command_line: str, position: int) -> tuple[str, int]:
    """Read the text from past an opening double quote to past its closing quote."""
    pieces: list[str] = []
    while position < len(command_line) and command_line[position] != '"':
        escaped = command_line[position + 1 : position + 2]
        if command_line[position] == "\\" and escaped in _ESCAPED_IN_DOUBLE_QUOTES:
            if escaped != "\n":
                pieces.append(escaped)
            position += 2
        else:
            pieces.append(command_line[position])
            position += 1
    return "".join(pieces), position + 1


def _read_word(command_line: str, position: int) -> tuple[str, bool, int]:
    """Return the word at a position unquoted, whether it held quoting, and its end."""
    pieces: list[str] = []
    quoted = False
    while position < len(command_line):
        character = command_line[position]
        if character in _BLANKS or _operator_at(command_line, position):
            break
        if character == "'":
            closing = command_line.find("'", position + 1)
            end = len(command_line) if closing < 0 else closing
            pieces.append(command_line[position + 1 : end])
            position, quoted = end + 1, True
        elif character == '"':
            text, position = _read_double_quoted(command_line, position + 1)
            pieces.append(text)
            quoted = True
        elif command_line.startswith("\\\n", position):
            position += 2
        elif character == "\\":
            pieces.append(command_line[position + 1 : position + 2] or "\\")
            position, quoted = position + 2, True
        else:
            pieces.append(character)
            position += 1
    return "".join(pieces), quoted, position


def _tokens(command_line: str) -> list[_Token]:
    """Cut a line into words and operators as sh does, leaving its IO numbers out."""
    tokens: list[_Token] = []
    position = 0
    while position < len(command_line):
        operator = _operator_at(command_line, position)
        if operator:
            tokens.append(_Token(operator, is_operator=True))
            position += len(operator)
        elif command_line[position] in _BLANKS:
            position += 1
        elif command_line[position] == "#":
            newline = command_line.find("\n", position)
            position = len(command_line) if newline < 0 else newline
        else:
            text, quoted, position = _read_word(command_line, position)
            is_io_number = (
                not quoted
                and text.isascii()
                and text.isdigit()
                and command_line.startswith(("<", ">"), position)
            )
            if (text or quoted) and not is_io_number:
                tokens.append(_Token(text))
    return tokens


def _program_name(program: str) -> str:
    """Return a program's name without its directory or version suffix."""
    name = program.rpartition("/")[2]
    return name.rstrip("0123456789.") or name


def _first_pipeline(tokens: list[_Token]) -> list[list[str]]:
    """Return the first pipeline's simple commands, redirections and ( ) left out."""
    stages: list[list[str]] = [[]]
    remaining = iter(tokens)
    for token in remaining:
        if not token.is_operator:
            stages[-1].append(token.text)
        elif token.text in _CONTROL_OPERATORS:
            break
        elif token.text in _PIPE_OPERATORS:
            stages.append([])
        elif token.text in _REDIRECTION_OPERATORS:
            next(remaining, None)
    return stages


def _is_option(word: str, syntax: _Syntax) -> bool:
    """Report whether a word holds options for a program of this syntax."""
    return len(word) > 1 and word.startswith(syntax.option_prefixes)


def _long_option(name: str, syntax: _Syntax) -> str:
    """Return the long option a name spells, or abbreviates as getopt_long allows."""
    known = syntax.long_value_options | syntax.long_flag_options
    if name in known or not syntax.abbreviations:
        return name
    matches = [option for option in known if option.startswith(name)]
    return matches[0] if len(matches) == 1 else name


def _read_long_option(
    words: list[str], index: int, syntax: _Syntax
) -> tuple[list[tuple[str, str | None]], int]:
    """Read the long option at index, its value attached or taken from the next word."""
    typed, separator, value = words[index].partition("=")
    name = _long_option(typed, syntax)
    index += 1
    if separator:
        return [(name, value)], index
    if name in syntax.long_value_options and index < len(words):
        return [(name, words[index])], index + 1
    return [(name, None)], index


def _read_letters(
    words: list[str], index: int, syntax: _Syntax
) -> tuple[list[tuple[str, str | None]], int]:
    """Read the option letters of the word at index and the values they take."""
    word = words[index]
    index += 1
    options: list[tuple[str, str | None]] = []
    position = 1
    while position < len(word):
        letter = word[position]
        option = word[0] + letter
        if letter in syntax.value_letters or letter in syntax.optional_value_letters:
            value = word[position + 1 :]
            if (
                not value
                and index < len(words)
                and (
                    letter in syntax.value_letters
                    or not words[index].startswith(syntax.option_prefixes)
                )
            ):
                value, index = words[index], index + 1
            options.append((option, value))
            break
        pattern = syntax.letter_arguments.get(letter)
        argument = None if pattern is None else pattern.match(word, position + 1)
        if argument is None:
            options.append((option, None))
            position += 1
        else:
            options.append((option, argument.group()))
            position = argument.end()
    return options, index


def _read_option(
    words: list[str], index: int, syntax: _Syntax
) -> tuple[list[tuple[str, str | None]], int]:
    """Read the options of the word at index, a value taken from the next if due."""
    if words[index].startswith("--"):
        return _read_long_option(words, index, syntax)
    return _read_letters(words, index, syntax)


def _leading_options(
    words: list[str], index: int, syntax: _Syntax
) -> tuple[list[tuple[str, str | None]], int]:
    """Read the options before a program's first operand, and where that operand is."""
    options: list[tuple[str, str | None]] = []
    while index < len(words):
        word = words[index]
        if word in syntax.option_ends:
            return options, index + 1
        if not _is_option(word, syntax):
            break
        read, index = _read_option(words, index, syntax)
        options.extend(read)
    return options, index


def _permuted_options(
    words: list[str], syntax: _Syntax
) -> tuple[list[tuple[str, str | None]], list[str]]:
    """Read options wherever they stand before --, as getopt does by default."""
    options: list[tuple[str, str | None]] = []
    operands: list[str] = []
    index = 0
    while index < len(words):
        word = words[index]
        if word in syntax.option_ends:
            operands.extend(words[index + 1 :])
            break
        if _is_option(word, syntax):
            read, index = _read_option(words, index, syntax)
            options.extend(read)
        else:
            operands.append(word)
            index += 1
    return options, operands


def _past_settings(words: list[str], index: int, setting: re.Pattern[str]) -> int:
    """Return the index of the first word from index on that the pattern refuses."""
    while index < len(words) and setting.match(words[index]):
        index += 1
    return index


def _shell_code(launcher: str, code: str, depth: int) -> Command:
    """Describe the command line a shell runs; past the nesting bound, the launcher."""
    inner = _parse_line(code, depth + 1) if depth < _MAX_NESTING else Command()
    return Command(target=inner.target or launcher, launcher=launcher)


def _first_operand(arguments: list[str], start: int) -> str | None:
    """Return the operand at index start, None when the arguments end before it."""
    return arguments[start] if start < len(arguments) else None


def _shell(launcher: str, arguments: list[str], syntax: _Syntax, depth: int) -> Command:
    """Describe what a shell runs: a command it is given, a script, or its input."""
    options, start = _leading_options(arguments, 0, syntax)
    for option, value in options:
        if option in syntax.code_options:
            return _shell_code(launcher, value or "", depth)
    given = {option for option, _value in options}
    operand = _first_operand(arguments, start)
    if "-c" in given:
        return _shell_code(launcher, operand or "", depth)
    if operand is None or "-s" in given:
        return Command(target=launcher)
    return Command(target=operand, launcher=launcher)


def _language(launcher: str, arguments: list[str], syntax: _Syntax) -> Command:
    """Describe what an interpreter runs: code on its line, a file, or its input."""
    options, start = _leading_options(arguments, 0, syntax)
    for option, value in options:
        if option in syntax.code_options:
            return Command(target=launcher, launcher=launcher)
        if option in syntax.file_options and value:
            return Command(target=value, launcher=launcher)
    operand = _first_operand(arguments, start)
    if operand is None or operand == "-":
        return Command(target=launcher)
    if syntax.operand_is_code:
        return Command(target=launcher, launcher=launcher)
    return Command(target=operand, launcher=launcher)


def _switch_user(program: str, arguments: list[str], depth: int) -> Command:
    """Describe what su or runuser runs: a command, or a shell for the user named."""
    options, operands = _permuted_options(arguments, _SWITCH_USER_SYNTAX)
    for option, value in options:
        if option in _SWITCH_USER_SYNTAX.code_options:
            return _shell_code(program, value or "", depth)
    if any(option in ("-u", "--user") for option, _value in options):
        if operands and depth < _MAX_NESTING:
            return _parse_words(operands, depth + 1)
        return Command(target=program)
    user_index = 1 if operands and operands[0] == "-" else 0
    return _shell(program, operands[user_index + 1 :], _POSIX_SHELL_SYNTAX, depth)


def _program_command(
    program: str, name: str, arguments: list[str], depth: int
) -> Command:
    """Describe a program that wraps no other: a shell, interpreter, su, or itself."""
    if name in _SHELLS:
        return _shell(program, arguments, _SHELLS[name], depth)
    if name in _LANGUAGES:
        return _language(program, arguments, _LANGUAGES[name])
    if name in ("su", "runuser"):
        return _switch_user(program, arguments, depth)
    return Command(target=program)


def _parse_words(words: list[str], depth: int) -> Command:
    """Describe the simple command these words form, seen through its wrappers."""
    index = _past_settings(words, 0, _SHELL_ASSIGNMENT)
    while index < len(words):
        program = words[index]
        name = _program_name(program)
        wrapper = _WRAPPERS.get(name)
        if wrapper is None:
            return _program_command(program, name, words[index + 1 :], depth)
        options, index = _leading_options(words, index + 1, wrapper.syntax)
        split_strings = [
            value
            for option, value in options
            if option in wrapper.split_options and value is not None
        ]
        if split_strings and depth < _MAX_NESTING:
            split = [token.text for token in _tokens(" ".join(split_strings))]
            words = [program, *split, *words[index:]]
            index, depth = 0, depth + 1
            continue
        if wrapper.setting is not None:
            index = _past_settings(words, index, wrapper.setting)
        index += wrapper.leading_operands
        if index < len(words) and words[index] in wrapper.shell_command_options:
            code = words[index + 1] if index + 1 < len(words) else ""
            return _shell_code(program, code, depth)
        if index >= len(words):
            return Command(target=program)
    return Command()


def _parse_line(command_line: str, depth: int) -> Command:
    """Describe a line's first pipeline; a bare interpreter it feeds is the launcher."""
    stages = _first_pipeline(_tokens(command_line))
    command = _parse_words(stages[0], depth)
    if len(stages) == 1 or command.launcher:
        return command
    reader = _parse_words(stages[-1], depth)
    if not reader.launcher and _program_name(reader.target) in _INTERPRETERS:
        return Command(target=command.target, launcher=reader.target)
    return command


def parse_command(command_line: str) -> Command:
    """Name the program a command line runs and the program it runs through."""
    return _parse_line(command_line, 0)
