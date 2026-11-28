"""Windows path, command line and executable classification helpers."""

from __future__ import annotations

import re
import string
from pathlib import PureWindowsPath

from pyrsistencesniper.core.models import Command
from pyrsistencesniper.windows.lolbins import load_lolbin_names

_TO_ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)
_TO_ASCII_UPPER = str.maketrans(string.ascii_lowercase, string.ascii_uppercase)

_SYSTEM_DRIVE = "C:"
_MACHINE_VARIABLES: dict[str, str] = {
    "systemroot": r"C:\Windows",
    "windir": r"C:\Windows",
    "comspec": r"C:\Windows\System32\cmd.exe",
    "programfiles": r"C:\Program Files",
    "programw6432": r"C:\Program Files",
    "programfiles(x86)": r"C:\Program Files (x86)",
    "programdata": r"C:\ProgramData",
    "commonprogramfiles": r"C:\Program Files\Common Files",
    "commonprogramw6432": r"C:\Program Files\Common Files",
    "commonprogramfiles(x86)": r"C:\Program Files (x86)\Common Files",
    "systemdrive": _SYSTEM_DRIVE,
    "homedrive": _SYSTEM_DRIVE,
    "allusersprofile": r"C:\ProgramData",
    "public": r"C:\Users\Public",
}
_USER_VARIABLES: dict[str, str] = {
    "temp": r"C:\Users\{username}\AppData\Local\Temp",
    "tmp": r"C:\Users\{username}\AppData\Local\Temp",
    "appdata": r"C:\Users\{username}\AppData\Roaming",
    "localappdata": r"C:\Users\{username}\AppData\Local",
    "userprofile": r"C:\Users\{username}",
    "homepath": r"\Users\{username}",
}
_VARIABLE_RE = re.compile("%[^%]+%")

_DEVICE_PREFIX_RE = re.compile(r"(?:\\\\[?.]|\\\?\?)\\(?P<share>UNC\\)?", re.IGNORECASE)
_VERBATIM_PREFIXES: tuple[str, ...] = ("\\\\?\\", "\\??\\")
_UNC_PREFIX = "\\\\"
_NT_SYSTEM_ROOT = "\\systemroot\\"
_SYSTEM_DIRECTORIES: tuple[str, ...] = ("System32", "SysWOW64")
_SYSTEM_DIRECTORY_PREFIXES: tuple[str, ...] = tuple(
    f"{name}\\".lower() for name in _SYSTEM_DIRECTORIES
)
_OS_DIRECTORY_PREFIXES: tuple[str, ...] = tuple(
    f"Windows\\{name}\\".lower() for name in _SYSTEM_DIRECTORIES
)

_NTFS_NAME_LIMIT = 255
_WIN32_PATH_LIMIT = 32_767
_UTF16_UNIT_BYTES = 2
_FOLDER_INDEX_STREAMS: tuple[str, ...] = (
    "::$index_allocation",
    ":$i30:$index_allocation",
)
_LAST_NAME_STREAMS: tuple[str, ...] = (*_FOLDER_INDEX_STREAMS, "::$data")

_BLANKS = " \t\r\n"
_NON_BLANKS_RE = re.compile(f"[^{_BLANKS}]+")
_BLANKS_RE = re.compile(f"[{_BLANKS}]+")
_QUOTED_OR_BLANKS_RE = re.compile(f'"[^"]*"?|(?P<blanks>[{_BLANKS}]+)')

_EXECUTABLE_EXTENSIONS: tuple[str, ...] = (
    ".exe",
    ".dll",
    ".com",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".js",
    ".scr",
    ".msi",
)
_ARGUMENT_PLACEHOLDER_RE = re.compile(r"%[0-9*lvwd]", re.IGNORECASE)

_CMD_RUN_SWITCH_RE = re.compile(r"/[ckr]", re.IGNORECASE)
_CMD_STRIP_SWITCH_RE = re.compile(r"/s", re.IGNORECASE)
_CMD_KEPT_QUOTE_COUNT = 2
_CMD_SPECIAL_CHARACTERS: frozenset[str] = frozenset("&<>()@^|")
_CMD_DELIMITERS: frozenset[str] = frozenset(f"{_BLANKS},;=")
_CMD_OPERATORS: frozenset[str] = frozenset("&|<>")
_CMD_HANDLES: frozenset[str] = frozenset(string.digits)
_CMD_TOKEN_STARTS: frozenset[str] = _CMD_DELIMITERS | {"("}
_BARE_DLL_END_RE = re.compile(f"[,{_BLANKS}]")
_SCRIPT_HOSTS: frozenset[str] = frozenset({"wscript", "cscript"})
_SCRIPT_HOST_OPTION_RE = re.compile(
    r"(?://|[/-])"
    r"(?:b|d|e:.+|h:cscript|h:wscript|i|job:.+|logo|nologo|s|t:\+?[0-9]+|u|x)",
    re.IGNORECASE | re.DOTALL,
)
_POWERSHELL_HOSTS: frozenset[str] = frozenset({"powershell", "pwsh"})
_POWERSHELL_DASHES: frozenset[str] = frozenset(
    "-\N{EN DASH}\N{EM DASH}\N{HORIZONTAL BAR}"
)
_POWERSHELL_SWITCH_MARKS: frozenset[str] = _POWERSHELL_DASHES | {"/"}
_DOTNET_WHITE_SPACE = (
    "\t\n\v\f\r \N{NEXT LINE}\N{NO-BREAK SPACE}\N{OGHAM SPACE MARK}"
    "\N{EN QUAD}\N{EM QUAD}\N{EN SPACE}\N{EM SPACE}\N{THREE-PER-EM SPACE}"
    "\N{FOUR-PER-EM SPACE}\N{SIX-PER-EM SPACE}\N{FIGURE SPACE}\N{PUNCTUATION SPACE}"
    "\N{THIN SPACE}\N{HAIR SPACE}\N{LINE SEPARATOR}\N{PARAGRAPH SEPARATOR}"
    "\N{NARROW NO-BREAK SPACE}\N{MEDIUM MATHEMATICAL SPACE}\N{IDEOGRAPHIC SPACE}"
)
_POWERSHELL_TARGET_SWITCHES: tuple[str, ...] = ("command", "file", "encodedcommand")
_POWERSHELL_TARGET_ALIASES: frozenset[str] = frozenset({"ec"})
_POWERSHELL_VALUE_SWITCHES: tuple[str, ...] = (
    "executionpolicy",
    "windowstyle",
    "workingdirectory",
    "inputformat",
    "outputformat",
    "version",
    "configurationname",
    "psconsolefile",
)
_POWERSHELL_VALUE_ALIASES: frozenset[str] = frozenset({"ep", "of", "wd"})
_LAUNCHERS: frozenset[str] = frozenset(
    {"cmd", "rundll32", "mshta", *_SCRIPT_HOSTS, *_POWERSHELL_HOSTS}
)

_BUILTIN_PROCESSES: frozenset[str] = frozenset(
    {
        "explorer.exe",
        "svchost.exe",
        "lsass.exe",
        "csrss.exe",
        "smss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "spoolsv.exe",
        "taskhostw.exe",
        "sihost.exe",
        "ctfmon.exe",
        "conhost.exe",
        "dwm.exe",
        "fontdrvhost.exe",
        "dllhost.exe",
        "searchindexer.exe",
        "searchprotocolhost.exe",
        "searchfilterhost.exe",
        "runtimebroker.exe",
        "securityhealthservice.exe",
        "securityhealthsystray.exe",
        "sgrmbroker.exe",
        "smartscreen.exe",
    }
)


def ascii_lower(text: str) -> str:
    """Lower the letters A to Z alone, as Windows equates names that differ in them."""
    return text.translate(_TO_ASCII_LOWER)


def ascii_upper(text: str) -> str:
    """Raise the letters a to z alone, as NTFS folds names that differ in them."""
    return text.translate(_TO_ASCII_UPPER)


def _expansion(name: str, username: str) -> str | None:
    """Return a variable's expansion or None, a per-user one staying without a user."""
    key = name.lower()
    if key in _MACHINE_VARIABLES:
        return _MACHINE_VARIABLES[key]
    if key not in _USER_VARIABLES:
        return None
    if not username:
        return f"%{name}%"
    return _USER_VARIABLES[key].format(username=username)


def _expanded(value: str, username: str, on_system_drive: bool) -> str:
    """Expand known variables, their folders on the system drive or drive-less."""
    expanded: list[str] = []
    position = 0
    while (start := value.find("%", position)) != -1:
        end = value.find("%", start + 1)
        if end == -1:
            break
        expansion = _expansion(value[start + 1 : end], username)
        if expansion is None:
            expanded.append(value[position:end])
            position = end
            continue
        if not on_system_drive:
            expansion = expansion.removeprefix(f"{_SYSTEM_DRIVE}\\").removeprefix("\\")
        expanded.extend((value[position:start], expansion))
        position = end + 1
    expanded.append(value[position:])
    return "".join(expanded)


def expand_env_vars(value: str, username: str = "") -> str:
    """Expand variables to drive-less image paths, per-user ones for a named user."""
    return _expanded(value, username, on_system_drive=False)


def expand_command_line(line: str, username: str = "") -> str:
    """Expand variables as Windows does before it starts a command line."""
    return _expanded(line, username, on_system_drive=True)


def names_environment_variable(path: str) -> bool:
    """Report whether a path holds a %VARIABLE% reference left unexpanded."""
    return bool(_VARIABLE_RE.search(path))


def _is_apostrophe_pair(text: str) -> bool:
    """Report whether a text of two or more characters opens and closes with '."""
    return len(text) > 1 and text[0] == text[-1] == "'"


def _unquoted_path(path: str) -> str:
    """Strip blanks and double quotes around a path, and apostrophes as a pair."""
    unquoted = path.strip(_BLANKS).strip('"')
    return unquoted[1:-1] if _is_apostrophe_pair(unquoted) else unquoted


def _needs_leading_folder(relative: str) -> bool:
    """Report whether a reduced path needs a leading folder to name the same file."""
    if relative.lower().startswith(_SYSTEM_DIRECTORY_PREFIXES):
        return True
    if relative.startswith((*_BLANKS, '"')) or _drive(relative):
        return True
    return _is_apostrophe_pair(relative.rstrip(_BLANKS).rstrip('"'))


def _drive(path: str) -> str:
    """Return the drive letter and colon an unrooted path starts with, else empty."""
    if path[:1] in ("\\", "/"):
        return ""
    return path[:2] if path[1:2] == ":" else ""


def path_drive(path: str) -> str:
    """Return the drive letter and colon a path names past any device prefix."""
    relative = _unquoted_path(path).replace("/", "\\")
    device = _DEVICE_PREFIX_RE.match(relative)
    return _drive(relative if device is None else relative[device.end() :])


def image_relative_path(path: str) -> str:
    """Reduce a path to its drive-less image form, verbatim ones whole, shares empty."""
    unquoted = _unquoted_path(path)
    relative = unquoted.replace("/", "\\")
    # The kernel reads a driver's relative System32\ path inside SystemRoot.
    if relative.lower().startswith(_SYSTEM_DIRECTORY_PREFIXES):
        return _with_names_kept(f"Windows\\{relative}")
    device = _DEVICE_PREFIX_RE.match(relative)
    if device is not None:
        if device["share"]:
            return ""
        if unquoted.startswith(_VERBATIM_PREFIXES):
            return _with_end_kept(_verbatim_as_written(path, unquoted))
        relative = relative[device.end() :]
    if relative.startswith(_UNC_PREFIX):
        return ""
    drive = _drive(relative)
    relative = relative.removeprefix(drive)
    rooted = device is not None or relative.startswith("\\")
    if not drive and device is None and relative.lower().startswith(_NT_SYSTEM_ROOT):
        relative = f"Windows\\{relative[len(_NT_SYSTEM_ROOT) :]}"
    relative = relative.lstrip("\\")
    if rooted:
        relative = _with_parent_steps_taken(relative)
    if _needs_leading_folder(relative):
        relative = f"{'' if rooted else '.'}\\{relative}"
    return _with_names_kept(relative)


def _with_names_kept(relative: str) -> str:
    """Add a closing . step where a second reduction would change the path's names."""
    trimmed = relative.rstrip(" ")
    if trimmed != relative and trimmed.rpartition("\\")[2] == "..":
        return f"{relative}\\."
    return _with_end_kept(relative)


def _with_end_kept(relative: str) -> str:
    """Add a closing . step where a second reduction would strip the path's end."""
    if relative.rstrip(" ").endswith(("\t", "\r", "\n", '"')):
        return f"{relative}\\."
    return relative


def _verbatim_as_written(path: str, unquoted: str) -> str:
    """Return a verbatim path with the trailing blanks of an unquoted value kept."""
    written = path.lstrip(_BLANKS)
    return written if written.rstrip(_BLANKS) == unquoted else unquoted


def _taken_steps(names: list[str]) -> tuple[list[str], bool]:
    """Apply . and .. steps to names, empty ones dropped, telling if one climbs out."""
    taken: list[str] = []
    climbed_out = False
    for name in names:
        if name == "..":
            climbed_out = climbed_out or not taken
            del taken[-1:]
        elif name and name != ".":
            taken.append(name)
    return taken, climbed_out


def _with_parent_steps_taken(relative: str) -> str:
    """Settle a rooted path's ., .. and empty names when it climbs, up to the root."""
    if ".." not in relative.split("\\"):
        return relative
    names, _ = _taken_steps(relative.split("\\"))
    closing = "\\" if names and relative.endswith("\\") else ""
    return "\\".join(names) + closing


def _past_verbatim_prefix(path: str) -> str | None:
    """Return the text after a long path or NT prefix, None for a path without one."""
    prefix = next((held for held in _VERBATIM_PREFIXES if path.startswith(held)), "")
    return path[len(prefix) :] if prefix else None


def _without_stream(name: str, streams: tuple[str, ...]) -> str:
    """Drop a stream suffix that opens the entry itself, keeping the name before it."""
    for stream in streams:
        if len(name) > len(stream) and name[-len(stream) :].casefold() == stream:
            held = name[: -len(stream)]
            return name if held in (".", "..") else held
    return name


def _folder_name(name: str) -> str:
    """Return the folder name Win32 opens: one trailing period and index stream off."""
    if name.endswith(".") and name[-2:-1] != ".":
        name = name[:-1]
    return _without_stream(name, _FOLDER_INDEX_STREAMS)


def _last_name(name: str) -> str:
    """Return the last name Win32 opens: trailing periods, spaces and own stream off."""
    trimmed = name.rstrip(". ")
    return _without_stream(trimmed, _LAST_NAME_STREAMS)


def _verbatim_names(path: str) -> list[str]:
    """Split the text after a verbatim prefix into its names as written, streams off."""
    names_drive_root = bool(_drive(path)) and path[2:3] in ("", "\\")
    rest = path[3:].removeprefix("\\") if names_drive_root else path
    if not rest:
        return []
    names = rest.removesuffix("\\").split("\\")
    if rest.endswith("\\"):
        return [_without_stream(name, _FOLDER_INDEX_STREAMS) for name in names]
    folders = [_without_stream(name, _FOLDER_INDEX_STREAMS) for name in names[:-1]]
    return [*folders, _without_stream(names[-1], _LAST_NAME_STREAMS)]


def win32_names(relative: str) -> list[str] | None:
    """Split a reduced path into the names Windows opens, None above the root."""
    verbatim = _past_verbatim_prefix(relative)
    if verbatim is not None:
        return _verbatim_names(verbatim)
    names, climbed_out = _taken_steps(relative.split("\\"))
    if climbed_out:
        return None
    if not names or relative.endswith("\\"):
        return [_folder_name(name) for name in names]
    folders = [_folder_name(name) for name in names[:-1]]
    last = _last_name(names[-1])
    return [*folders, last] if last else folders


def _closing_name(relative: str) -> str | None:
    """Return a path's last name as Windows trims it, None for a parent step or none."""
    verbatim = _past_verbatim_prefix(relative)
    if verbatim is not None:
        return verbatim.rpartition("\\")[2]
    names = [name for name in relative.split("\\") if name not in ("", ".")]
    if not names or names[-1] == "..":
        return None
    return names[-1].rstrip(". ")


def opens_only_a_folder(relative: str) -> bool:
    """Report whether a path ends in a separator, folder index or name trimmed off."""
    if relative.endswith("\\"):
        return True
    last = _closing_name(relative)
    if last is None:
        return False
    return not last or _without_stream(last, _FOLDER_INDEX_STREAMS) != last


def library_path(name: str) -> str:
    """Return a library name in backslashes, .dll added as LoadLibrary adds it."""
    path = name.replace("/", "\\")
    if "." not in path.rpartition("\\")[2]:
        return f"{path}.dll"
    return path


def system32_library_file(library: str) -> str:
    """Return the file a System32 process on drive C: opens for a library path."""
    if library.startswith(_UNC_PREFIX) or library[1:3] == ":\\":
        return library
    if library.startswith("\\"):
        return f"{_SYSTEM_DRIVE}{library}"
    return rf"Windows\System32\{library}"


def _utf16_length(text: str) -> int:
    """Count the UTF-16 code units Windows stores a text in."""
    return len(text.encode("utf-16-le", "surrogatepass")) // _UTF16_UNIT_BYTES


def is_representable_windows_path(path: str) -> bool:
    """Report whether a Windows volume could hold this path, counted in UTF-16 units."""
    if "\x00" in path or _utf16_length(path) > _WIN32_PATH_LIMIT:
        return False
    return all(
        _utf16_length(name) <= _NTFS_NAME_LIMIT
        for name in path.replace("/", "\\").split("\\")
    )


def _words(text: str) -> list[str]:
    """Split text at the blanks outside quotes into words that keep their quotes."""
    words: list[str] = []
    start = 0
    for match in _QUOTED_OR_BLANKS_RE.finditer(text):
        if match["blanks"]:
            words.append(text[start : match.start()])
            start = match.end()
    words.append(text[start:])
    return [word for word in words if word]


def _file_name(path: str) -> str:
    """Return a path's lower case file name, its trailing dots and spaces dropped."""
    return PureWindowsPath(path).name.rstrip(". ").lower()


def _launcher(program: str) -> str:
    """Return the launcher a program is, named without .exe, or empty for any other."""
    name = PureWindowsPath(program).name.lower()
    bare_name = name.rstrip(" ")
    if bare_name in _LAUNCHERS:
        return bare_name
    trimmed = name.rstrip(". ")
    stem = trimmed.removesuffix(".exe")
    return stem if stem != trimmed and stem in _LAUNCHERS else ""


def _ends_in_executable_extension(word: str) -> bool:
    """Report whether a word ends in an executable extension, trailing dots dropped."""
    name = word.strip('"').rstrip(". ")
    return name.lower().endswith(_EXECUTABLE_EXTENSIONS)


def _bare_program_end(line: str) -> int:
    """Return where an unquoted program ends, a path running to its extension."""
    words = _NON_BLANKS_RE.finditer(line)
    first = next(words, None)
    if first is None:
        return 0
    name = first[0].strip('"')
    if "\\" not in name or _launcher(name) or _ends_in_executable_extension(name):
        return first.end()
    return next(
        (word.end() for word in words if _ends_in_executable_extension(word[0])),
        first.end(),
    )


def _split_program(line: str) -> tuple[str, str]:
    """Split a line into the program CreateProcess starts and the text after it."""
    if line.startswith('"'):
        program, _, rest = line[1:].partition('"')
        return program, rest
    end = _bare_program_end(line)
    return line[:end].rstrip('"'), line[end:]


def _is_argument_placeholder(word: str) -> bool:
    """Report whether a word is a shell argument placeholder such as %1 or %*."""
    return bool(_ARGUMENT_PLACEHOLDER_RE.fullmatch(word))


def _cmd_strips_quotes(switches: str, command: str) -> bool:
    """Report whether cmd drops a command's outer quotes whatever the files hold."""
    if not command.startswith('"'):
        return False
    if (
        _CMD_STRIP_SWITCH_RE.search(switches)
        or command.count('"') != _CMD_KEPT_QUOTE_COUNT
    ):
        return True
    quoted = command[1 : command.index('"', 1)]
    holds_special = not _CMD_SPECIAL_CHARACTERS.isdisjoint(quoted)
    holds_blank = any(blank in quoted for blank in _BLANKS)
    return holds_special or not holds_blank


def _cmd_target(line: str) -> str:
    """Return the first word of the command cmd runs after its first /c, /k or /r."""
    switch = _CMD_RUN_SWITCH_RE.search(line)
    if switch is None:
        return ""
    command = line[switch.end() :].lstrip(_BLANKS)
    if _cmd_strips_quotes(line[: switch.start()], command):
        last = command.rindex('"')
        command = command[1:last] + command[last + 1 :]
    return _cmd_first_word(command)


def _cmd_word_end(command: str, start: int) -> int:
    """Return where a cmd word ends, at an unquoted delimiter or operator."""
    index = start
    quoted = False
    while index < len(command):
        character = command[index]
        if character == '"':
            quoted = not quoted
        elif not quoted and character == "^":
            index += 1
        elif not quoted and (
            character in _CMD_DELIMITERS or character in _CMD_OPERATORS
        ):
            break
        index += 1
    return min(index, len(command))


def _cmd_redirection_end(command: str, start: int) -> int | None:
    """Return where a redirection starting at an index ends, None for no redirection."""
    index = start
    at_token_start = start == 0 or command[start - 1] in _CMD_TOKEN_STARTS
    if at_token_start and command[index] in _CMD_HANDLES:
        index += 1
    if command[index : index + 1] not in ("<", ">"):
        return None
    index += 2 if command.startswith(">>", index) else 1
    while index < len(command) and command[index] in _CMD_DELIMITERS:
        index += 1
    if (
        command[index : index + 1] == "&"
        and command[index + 1 : index + 2] in _CMD_HANDLES
    ):
        return index + 2
    return _cmd_word_end(command, index)


def _cmd_first_word(command: str) -> str:
    """Return the program a cmd command names past redirections, quotes and carets."""
    word: list[str] = []
    quoted = escaped = grouped = redirected = False
    index = 0
    while index < len(command):
        character = command[index]
        index += 1
        if escaped:
            word.append(character)
            escaped = False
        elif character == '"':
            quoted = not quoted
        elif quoted:
            word.append(character)
        elif character == "^":
            escaped = True
        elif not word and (
            character in _CMD_DELIMITERS or (character == "@" and not redirected)
        ):
            continue
        elif not word and character == "(":
            grouped = True
            redirected = False
        elif not word and (end := _cmd_redirection_end(command, index - 1)) is not None:
            index = end
            redirected = True
        elif (
            character in _CMD_DELIMITERS
            or character in _CMD_OPERATORS
            or character == "("
            or (grouped and character == ")")
        ):
            break
        else:
            word.append(character)
    return "".join(word)


def _argument_words(rest: str) -> list[str]:
    """Split the arguments after a program, a word glued to it belonging to argv[0]."""
    words = _words(rest)
    return words[1:] if rest[:1] not in _BLANKS else words


def _rundll32_dll(words: list[str]) -> str:
    """Return the DLL rundll32 loads, quoted whole or bare up to a comma or blank."""
    operand = next((word for word in words if not word.startswith(("/", "-"))), "")
    if operand.startswith('"'):
        return operand[1:].partition('"')[0]
    return _BARE_DLL_END_RE.split(operand, maxsplit=1)[0]


def _mshta_target(rest: str) -> str:
    """Return the first word mshta reads, a quoted one ending at its closing quote."""
    text = rest.lstrip(_BLANKS)
    if text.startswith('"'):
        return text[1:].partition('"')[0]
    return _BLANKS_RE.split(text, maxsplit=1)[0]


def _script_host_target(arguments: list[str]) -> str:
    """Return WSH's script past its host options or --, empty after an unknown one."""
    words = iter(arguments)
    for word in words:
        if word == "--":
            return next(words, "")
        if word == "-" or not word.startswith(("/", "-")):
            return word
        if not _SCRIPT_HOST_OPTION_RE.fullmatch(word):
            return ""
    return ""


def _switch_name(host: str, word: str) -> str:
    """Return the switch a PowerShell word names, pwsh also reading --name as -name."""
    if word[0] not in _POWERSHELL_SWITCH_MARKS:
        return ""
    name = word[1:]
    if host == "pwsh" and name[:1] in _POWERSHELL_DASHES:
        name = name[1:]
    return "" if name[:1] in _POWERSHELL_SWITCH_MARKS else name.lower()


def _names_switch(
    name: str, switches: tuple[str, ...], aliases: frozenset[str]
) -> bool:
    """Report whether a switch name is an alias or a prefix of one of the switches."""
    return name in aliases or any(switch.startswith(name) for switch in switches)


def _powershell_target(host: str, arguments: list[str]) -> str:
    """Return what PowerShell runs past its switches, empty for standard input."""
    index = 0
    while index < len(arguments):
        word = arguments[index].strip(_DOTNET_WHITE_SPACE)
        index += 1
        if not word:
            continue
        name = _switch_name(host, word)
        if not name:
            return "" if word == "-" else word
        if _names_switch(name, _POWERSHELL_TARGET_SWITCHES, _POWERSHELL_TARGET_ALIASES):
            value = arguments[index] if index < len(arguments) else ""
            return "" if value == "-" else value
        if _names_switch(name, _POWERSHELL_VALUE_SWITCHES, _POWERSHELL_VALUE_ALIASES):
            index += 1
    return ""


def _launched_target(launcher: str, line: str, rest: str) -> str:
    """Return what a launcher runs, empty when its arguments name nothing."""
    if launcher == "cmd":
        return _cmd_target(line)
    if launcher == "mshta":
        return _mshta_target(rest)
    words = _argument_words(rest)
    if launcher == "rundll32":
        return _rundll32_dll(words)
    arguments = [word.replace('"', "") for word in words]
    if launcher in _POWERSHELL_HOSTS:
        return _powershell_target(launcher, arguments)
    return _script_host_target(arguments)


def parse_command(cmdline: str) -> Command:
    """Return what a command line runs and the launcher it runs through."""
    line = cmdline.lstrip(_BLANKS)
    program, rest = _split_program(line)
    launcher = _launcher(program)
    if not launcher or not rest.strip(_BLANKS):
        return Command(program)
    target = _launched_target(launcher, line, rest)
    if _is_argument_placeholder(target):
        target = ""
    return Command(target or program, f"{launcher}.exe")


def lolbin_names() -> frozenset[str] | None:
    """Return the downloaded LOLBin names plus the launchers, None without a list."""
    names = load_lolbin_names()
    if names is None:
        return None
    return names | {f"{launcher}.exe" for launcher in _LAUNCHERS}


def is_lolbin(path: str, names: frozenset[str] | None) -> bool | None:
    """Report whether the file name is on the LOLBin list, None without a list."""
    return None if names is None else _file_name(path) in names


def is_builtin(path: str) -> bool:
    """Report whether the file name is that of a known Windows built-in process."""
    return _file_name(path) in _BUILTIN_PROCESSES


def is_in_os_directory(path: str) -> bool:
    """Report whether the entry Windows opens lies below its System32 or SysWOW64."""
    names = win32_names(image_relative_path(path))
    if names is None:
        return False
    return "\\".join(names).lower().startswith(_OS_DIRECTORY_PREFIXES)
