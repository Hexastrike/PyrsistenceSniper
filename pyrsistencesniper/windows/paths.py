"""Windows path, command line, and executable classification helpers."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from pathlib import PureWindowsPath

from pyrsistencesniper.windows.lolbins import load_lolbin_names

_ENV_VAR_TABLE: dict[str, str] = {
    "%systemroot%": "Windows",
    "%windir%": "Windows",
    "%programfiles%": "Program Files",
    "%programfiles(x86)%": "Program Files (x86)",
    "%programdata%": "ProgramData",
    "%commonprogramfiles%": "Program Files\\Common Files",
    "%commonprogramfiles(x86)%": "Program Files (x86)\\Common Files",
    "%systemdrive%": "C:",
    "%homedrive%": "C:",
    "%allusersprofile%": "ProgramData",
    "%public%": "Users\\Public",
    "%temp%": "Users\\{username}\\AppData\\Local\\Temp",
    "%tmp%": "Users\\{username}\\AppData\\Local\\Temp",
    "%appdata%": "Users\\{username}\\AppData\\Roaming",
    "%localappdata%": "Users\\{username}\\AppData\\Local",
    "%userprofile%": "Users\\{username}",
    "%homepath%": "Users\\{username}",
}

_SCRIPT_LAUNCHERS: frozenset[str] = frozenset(
    {
        "cmd",
        "powershell",
        "pwsh",
        "mshta",
        "wscript",
        "cscript",
        "rundll32",
    }
)

_EXECUTABLE_EXTS: tuple[str, ...] = (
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

_BUILTIN_NAMES: frozenset[str] = frozenset(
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

_OS_SYSTEM_PATHS: frozenset[str] = frozenset(
    {
        "windows\\system32",
        "windows\\syswow64",
    }
)

_POWERSHELL_TARGET_FLAGS: frozenset[str] = frozenset(
    {"-file", "-f", "-command", "-c", "-encodedcommand", "-enc", "-e", "-ec"}
)

_POWERSHELL_VALUE_FLAG_NAMES: frozenset[str] = frozenset(
    {
        "executionpolicy",
        "windowstyle",
        "inputformat",
        "outputformat",
        "version",
        "configurationname",
        "psconsolefile",
    }
)

_POWERSHELL_VALUE_FLAG_ALIASES: frozenset[str] = frozenset({"ep", "of"})

_ENV_PATTERN = re.compile(r"%[^%]+%", re.IGNORECASE)
_DEVICE_PREFIX_RE = re.compile(r"^(?:\\\\[?.]\\|\\[?][?]\\)")
_DEVICE_UNC_RE = re.compile(r"^(?:\\\\[?.]\\|\\[?][?]\\)UNC\\", re.IGNORECASE)
_ARG_PLACEHOLDER_RE = re.compile(r"^%[0-9*lvwd]$", re.IGNORECASE)
_DRIVE_PREFIX_LEN = 2

# NTFS caps a name component at 255 characters and Win32 caps a whole path at
# 32767 even behind the \\?\ prefix. Those are limits of the image, so they are
# checked as a string. A syscall would apply the host's limits and make one
# image read differently on each host: POSIX refuses at its own much smaller
# PATH_MAX and Win32 does not refuse until far past it.
_WINDOWS_PATH_LIMIT = 32767
_WINDOWS_COMPONENT_LIMIT = 255


# A per-user variable with no user to expand it for stays as written. Guessing
# a profile would have the scan inspect, hash and vouch for a file the value
# does not refer to.
def expand_env_vars(value: str, username: str = "") -> str:
    """Expand Windows environment variables using a static lookup table."""

    def _replace(match: re.Match[str]) -> str:
        """Return what one variable stands for, or the variable when unknown."""
        replacement = _ENV_VAR_TABLE.get(match.group(0).lower())
        if replacement is None:
            return match.group(0)
        if "{username}" not in replacement:
            return replacement
        if not username:
            return match.group(0)
        return replacement.replace("{username}", username)

    return _ENV_PATTERN.sub(_replace, value)


def names_environment_variable(path: str) -> bool:
    """Report whether a path still holds a variable that was not expanded."""
    return bool(_ENV_PATTERN.search(path))


def image_relative_path(path: str) -> str:
    """Reduce a Windows path to the drive-less form it has below the image root."""
    # A double quote cannot be part of a Windows name, so any at the ends is
    # quoting. An apostrophe can, so it is only quoting as a matching pair.
    path_string = path.strip().strip('"')
    if len(path_string) > 1 and path_string[0] == path_string[-1] == "'":
        path_string = path_string[1:-1]
    if not path_string:
        return ""

    path_string = path_string.replace("/", "\\")
    # A share is not on the image, in its plain or its long-path spelling.
    if _DEVICE_UNC_RE.match(path_string):
        return ""
    path_string = _DEVICE_PREFIX_RE.sub("", path_string)

    if path_string.startswith("\\\\"):
        return ""

    if len(path_string) >= _DRIVE_PREFIX_LEN and path_string[1] == ":":
        path_string = path_string[2:]

    stripped = path_string.lstrip("\\")
    if stripped.lower().startswith("systemroot\\"):
        path_string = "Windows\\" + stripped.split("\\", 1)[1]

    stripped = path_string.lstrip("\\")
    lower = stripped.lower()
    if lower.startswith(("system32\\", "syswow64\\")):
        path_string = "Windows\\" + stripped

    return path_string.lstrip("\\")


def is_representable_windows_path(path: str) -> bool:
    """Report whether a Windows volume could hold this path at all."""
    # No filename may contain NUL. This is checked here because Python 3.14 on
    # Windows stopped raising for an embedded NUL in Path.resolve(), so the
    # caller can no longer learn it from an exception, and the same poisoned
    # value would read differently per host.
    if "\x00" in path:
        return False
    # len() counts code points where NTFS counts UTF-16 units, so this is
    # permissive for astral characters, which is the safe direction: it only
    # ever accepts a name Windows itself would reject.
    if len(path) > _WINDOWS_PATH_LIMIT:
        return False
    return all(
        len(component) <= _WINDOWS_COMPONENT_LIMIT
        for component in path.replace("/", "\\").split("\\")
    )


def _extract_cmd_target(parts: list[str]) -> str:
    """Extract the target executable from a cmd invocation."""
    # Every leading switch is skipped so ``cmd /q /c prog`` resolves to the
    # program, and empty tokens are skipped because cmd's doubled-quote form
    # leaves one behind.
    for token in parts[1:]:
        if token.startswith("/"):
            continue
        candidate = token.strip('"')
        if candidate:
            return candidate
    return parts[0].strip('"')


def _extract_rundll_target(parts: list[str]) -> str:
    """Extract the DLL path from a rundll32 invocation."""
    dll_part = parts[1].strip('"')
    comma_idx = dll_part.find(",")
    return dll_part[:comma_idx] if comma_idx != -1 else dll_part


def _is_argument_placeholder(token: str) -> bool:
    """Report whether a token is a shell argument placeholder such as %1 or %*."""
    # Registered handlers read ``wscript.exe "%1"``, the target arriving at
    # invocation time. Treating the placeholder as the target would report an
    # unresolvable value and lose the interpreter.
    return bool(_ARG_PLACEHOLDER_RE.match(token))


def _consumes_next_token(flag: str) -> bool:
    """Report whether a PowerShell flag takes the following token as its value."""
    # PowerShell binds any unambiguous prefix, so ``-exec``, ``-ex`` and
    # ``-win`` are all valid. Matching only full names would let a flag's value
    # be mistaken for the payload.
    name = flag.lstrip("-")
    if not name:
        return False
    if name in _POWERSHELL_VALUE_FLAG_ALIASES:
        return True
    return any(full.startswith(name) for full in _POWERSHELL_VALUE_FLAG_NAMES)


def _extract_powershell_target(parts: list[str]) -> str:
    """Extract the script or command a PowerShell invocation ultimately runs."""
    # A flag that consumes a value (``-ExecutionPolicy Bypass``) is skipped in
    # pairs so the value is not mistaken for the target.
    index = 1
    while index < len(parts):
        token = parts[index]
        lowered = token.lower()
        if not lowered.startswith("-"):
            candidate = token.strip('"')
            if not _is_argument_placeholder(candidate):
                return candidate
            index += 1
            continue
        if lowered in _POWERSHELL_TARGET_FLAGS:
            if index + 1 < len(parts):
                candidate = parts[index + 1].strip('"')
                if not _is_argument_placeholder(candidate):
                    return candidate
            break
        index += 2 if _consumes_next_token(lowered) else 1
    return parts[0].strip('"')


def _extract_script_host_target(parts: list[str]) -> str:
    """Extract the script argument of a wscript, cscript, or mshta invocation."""
    for token in parts[1:]:
        if token.startswith("//"):
            continue
        candidate = token.strip('"')
        if _is_argument_placeholder(candidate):
            continue
        return candidate
    return parts[0].strip('"')


def _extract_launcher_target(first_name: str, parts: list[str]) -> str | None:
    """Resolve the real executable behind a launcher prefix, or None."""
    bare = first_name.removesuffix(".exe")
    if bare == "cmd" and len(parts) > 1:
        return _extract_cmd_target(parts)
    if bare == "rundll32" and len(parts) > 1:
        return _extract_rundll_target(parts)
    if bare in ("powershell", "pwsh"):
        return _extract_powershell_target(parts)
    if len(parts) > 1:
        return _extract_script_host_target(parts)
    return None


def _cmdline_parts(cmdline: str) -> list[str]:
    """Split a registry command line into tokens, tolerating unbalanced quotes."""
    stripped = cmdline.strip()
    if not stripped:
        return []
    try:
        return shlex.split(stripped, posix=False)
    except ValueError:
        # Unbalanced quoting is normal in registry command lines, and splitting
        # on whitespace is the documented fallback.
        return stripped.split()


def _leading_executable_name(parts: list[str]) -> str:
    """Return the lowercase filename of the command line's first token."""
    first = parts[0].strip('"').lower().replace("/", "\\")
    return PureWindowsPath(first).name.lower()


@dataclass(frozen=True, slots=True)
class Command:
    """What a command line runs, and what it runs it through."""

    # The program or script the line ends up executing
    target: str = ""
    # The interpreter or proxy binary that executes it, empty when there is none
    launcher: str = ""


def _unquoted_executable(parts: list[str]) -> str:
    """Return an unquoted path with spaces up to its executable extension."""
    # CreateProcess semantics: an unquoted path with spaces runs to the first
    # token ending in an executable extension.
    joined = parts[0]
    for part in parts[1:]:
        if joined.lower().endswith(_EXECUTABLE_EXTS):
            break
        joined = f"{joined} {part}"
    return joined if joined.lower().endswith(_EXECUTABLE_EXTS) else ""


def parse_command(cmdline: str) -> Command:
    """Return the executable a command line runs and the launcher it runs through."""
    parts = _cmdline_parts(cmdline)
    if not parts:
        return Command()
    first_name = _leading_executable_name(parts)
    launcher = first_name.removesuffix(".exe")
    if launcher in _SCRIPT_LAUNCHERS:
        payload = _extract_launcher_target(first_name, parts)
        if payload is not None:
            # A bare launcher with no arguments is itself what the entry runs,
            # so it is classified directly and the launcher field stays empty.
            # A launcher is named as the binary Windows runs: "powershell -File"
            # and "powershell.exe -File" are one launcher and classify alike.
            return Command(payload, f"{launcher}.exe" if len(parts) > 1 else "")
    if not cmdline.lstrip().startswith('"') and "\\" in parts[0]:
        executable = _unquoted_executable(parts)
        if executable:
            return Command(executable)
    return Command(parts[0].strip('"'))


def _executable_name(path: str) -> str:
    """Extract the lowercase filename component from a Windows path."""
    return PureWindowsPath(path).name.lower()


def lolbin_names() -> frozenset[str] | None:
    """Return the downloaded LOLBin names plus the shells, or None without a list."""
    # LOLBAS leaves out powershell.exe and pwsh.exe because a shell does what it
    # was built for. For persistence triage an entry running its payload through
    # PowerShell is as notable as one running it through mshta, so the launchers
    # are folded back in.
    names = load_lolbin_names()
    if names is None:
        return None
    return names | {f"{name}.exe" for name in _SCRIPT_LAUNCHERS}


def is_lolbin(path: str, names: frozenset[str] | None) -> bool | None:
    """Report whether the filename is on the LOLBin list, None without a list."""
    return None if names is None else _executable_name(path) in names


def is_builtin(path: str) -> bool:
    """Report whether the filename is a known Windows built-in process."""
    return _executable_name(path) in _BUILTIN_NAMES


def is_in_os_directory(path: str) -> bool:
    """Report whether the path resides under a known OS system directory."""
    canonical = image_relative_path(path).lower()
    return any(canonical.startswith(prefix + "\\") for prefix in _OS_SYSTEM_PATHS)
