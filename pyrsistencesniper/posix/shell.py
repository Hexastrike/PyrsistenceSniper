"""POSIX command lines: which program a persistence value really runs."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass

# Programs that run another program named on their own command line, with the
# options of theirs that take a value and the operands they consume first.
_WRAPPERS: dict[str, tuple[frozenset[str], int]] = {
    "env": (frozenset({"-u", "-C", "--unset", "--chdir"}), 0),
    "nohup": (frozenset(), 0),
    "nice": (frozenset({"-n", "--adjustment"}), 0),
    "ionice": (frozenset({"-c", "-n", "-p", "--class", "--classdata"}), 0),
    "setsid": (frozenset(), 0),
    "time": (frozenset(), 0),
    "exec": (frozenset({"-a"}), 0),
    "command": (frozenset(), 0),
    "busybox": (frozenset(), 0),
    "stdbuf": (frozenset({"-i", "-o", "-e"}), 0),
    "timeout": (frozenset({"-s", "-k", "--signal", "--kill-after"}), 1),
    "chroot": (frozenset({"--userspec", "--groups"}), 1),
    "flock": (frozenset({"-w", "-E", "--timeout"}), 1),
    "sudo": (frozenset({"-u", "-g", "-h", "-p", "-C", "-r", "-t", "-T", "-U"}), 0),
    "doas": (frozenset({"-u", "-C"}), 0),
    "runuser": (frozenset({"-u", "-g", "-G", "-s"}), 0),
}

# Shells: the text after -c is itself a shell command line.
_SHELLS: frozenset[str] = frozenset({"sh", "bash", "dash", "ash", "zsh", "ksh", "fish"})
# Other interpreters: the text after their inline option is code they run.
_LANGUAGES: dict[str, frozenset[str]] = {
    "python": frozenset({"-c"}),
    "perl": frozenset({"-e", "-E"}),
    "ruby": frozenset({"-e"}),
    "php": frozenset({"-r"}),
    "node": frozenset({"-e", "--eval", "-p"}),
    "lua": frozenset({"-e"}),
    "awk": frozenset(),
}
_INTERPRETERS: frozenset[str] = _SHELLS | frozenset(_LANGUAGES)

# su and runuser hand the text after -c to the account's shell.
_COMMAND_RUNNERS: frozenset[str] = frozenset({"su", "runuser"})
_COMMAND_OPTIONS: frozenset[str] = frozenset({"-c", "--command"})

_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_VERSION_SUFFIX = re.compile(r"[0-9.]+$")
# Where one pipeline ends inside a shell command line, and what joins its stages.
_CONTROL: frozenset[str] = frozenset({"||", "&", "&&", ";"})
_PIPES: frozenset[str] = frozenset({"|", "|&"})
_MAX_NESTING = 4


@dataclass(frozen=True, slots=True)
class Command:
    """The program a command line runs and what it runs it through."""

    # The script or binary that ends up executing, empty when none is named
    target: str = ""
    # The interpreter the target is handed to, empty when it runs directly
    launcher: str = ""


def _split_command(command_line: str) -> list[str]:
    """Split a command line into words, keeping shell operators as words."""
    lexer = shlex.shlex(command_line, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    try:
        return list(lexer)
    except ValueError:
        # An unbalanced quote is still a command line worth describing.
        return command_line.split()


def _program_name(program: str) -> str:
    """Return a program's name without its directory or version suffix."""
    name = program.rpartition("/")[2]
    return _VERSION_SUFFIX.sub("", name) or name


def _first_pipeline(words: list[str]) -> list[list[str]]:
    """Return the simple commands of the first pipeline in a shell command line."""
    stages: list[list[str]] = [[]]
    for word in words:
        if word in _CONTROL:
            break
        if word in _PIPES:
            stages.append([])
        else:
            stages[-1].append(word)
    return stages


def _after_wrapper(
    arguments: list[str], value_options: frozenset[str], operands: int
) -> list[str]:
    """Return what a wrapper runs: its arguments past its own options and operands."""
    remaining = list(arguments)
    while remaining and (
        remaining[0].startswith("-") or _ASSIGNMENT.match(remaining[0])
    ):
        option = remaining.pop(0)
        if option == "--":
            break
        if option in value_options and remaining:
            remaining.pop(0)
    return remaining[operands:]


def _inline_text(arguments: list[str], options: frozenset[str]) -> str | None:
    """Return the text following an inline-code option, or None without one."""
    for index, argument in enumerate(arguments[:-1]):
        if argument in options:
            return arguments[index + 1]
    return None


def _script(arguments: list[str]) -> str:
    """Return the script an interpreter is given: its first non-option argument."""
    return next((item for item in arguments if not item.startswith("-")), "")


def _parse_words(words: list[str], depth: int) -> Command:
    """Describe the simple command these words form."""
    while words and _ASSIGNMENT.match(words[0]):
        words = words[1:]
    if not words:
        return Command()
    program, arguments = words[0], words[1:]
    name = _program_name(program)

    if name in _WRAPPERS:
        wrapped = _after_wrapper(arguments, *_WRAPPERS[name])
        return _parse_words(wrapped, depth) if wrapped else Command(target=program)

    if name in _SHELLS or name in _COMMAND_RUNNERS:
        inline = _inline_text(arguments, _COMMAND_OPTIONS)
        if inline is not None:
            # Past the nesting bound the inner command is left unread, and the
            # shell itself is what gets inspected.
            inner = _parse_line(inline, depth + 1) if depth < _MAX_NESTING else None
            target = inner.target if inner and inner.target else program
            return Command(target=target, launcher=program)

    if name in _LANGUAGES and _inline_text(arguments, _LANGUAGES[name]) is not None:
        # Inline code names no file, so the interpreter is all there is to inspect.
        return Command(target=program, launcher=program)

    script = _script(arguments) if name in _INTERPRETERS else ""
    if script:
        return Command(target=script, launcher=program)
    return Command(target=program)


def _parse_line(command_line: str, depth: int) -> Command:
    """Describe the first pipeline of a shell command line."""
    stages = _first_pipeline(_split_command(command_line))
    command = _parse_words(stages[0], depth)
    if len(stages) == 1 or command.launcher:
        return command
    # A pipeline that ends in a bare interpreter hands it whatever the first
    # command prints. That is how a download is run without touching the disk,
    # so the interpreter is named as what the output goes through.
    reader = _parse_words(stages[-1], depth)
    if not reader.launcher and _program_name(reader.target) in _INTERPRETERS:
        return Command(target=command.target, launcher=reader.target)
    return command


def parse_command(command_line: str) -> Command:
    """Name the program a command line runs and the interpreter it goes through."""
    return _parse_line(command_line, 0)
