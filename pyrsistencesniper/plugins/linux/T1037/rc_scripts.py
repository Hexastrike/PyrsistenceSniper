"""Detection for boot scripts: rc.local, System V and OpenRC init scripts, inittab."""

from __future__ import annotations

import io
import re
from collections.abc import Callable, Iterator
from operator import itemgetter

from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckDefinition,
    FileWriteTime,
    Finding,
)
from pyrsistencesniper.linux.engine import FileTarget, read_targets
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin
from pyrsistencesniper.posix.bodyfile import BodyEntry

_MODE_WITHOUT_EXECUTE = re.compile(r"[-r](?:[-r][-w][-S]){2}[-r][-w][-T]")

_RC_LOCAL_FILES = ("/etc/rc.local", "/etc/rc.d/rc.local")
_LOCAL_DIRECTORY = "/etc/local.d"

_INIT_DIRECTORY = "/etc/init.d"
_SYSV_SCRIPT_DIRECTORIES = (_INIT_DIRECTORY, "/etc/rc.d/init.d")
_OPENRC_SCRIPT_DIRECTORIES = (
    "/usr/local/etc/init.d",
    _INIT_DIRECTORY,
    "/usr/etc/init.d",
)
_SCRIPT_DIRECTORIES = tuple(
    dict.fromkeys(_SYSV_SCRIPT_DIRECTORIES + _OPENRC_SCRIPT_DIRECTORIES)
)
_RUNLEVEL_DIRECTORY_PARENTS = ("/etc", "/etc/rc.d", _INIT_DIRECTORY)
_BOOT_DIRECTORIES = (
    f"{_INIT_DIRECTORY}/boot.d",
    *(
        f"{parent}/rc{level}.d"
        for parent in _RUNLEVEL_DIRECTORY_PARENTS
        for level in "S12345"
    ),
)
_HALT_DIRECTORIES = tuple(
    f"{parent}/rc{level}.d" for parent in _RUNLEVEL_DIRECTORY_PARENTS for level in "06"
)
# rc runs every entry that S* or K* matches, so the order and the name may be absent.
_START_ENTRY = re.compile(r"S(?:[0-9]{2})?(.*)", re.DOTALL)
_HALT_ENTRY = re.compile(r"[KS](?:[0-9]{2})?(.*)", re.DOTALL)
_OPENRC_RUNLEVELS_DIRECTORY = "/etc/runlevels"

_INITTAB = "/etc/inittab"
_INITTAB_DIRECTORY = "/etc/inittab.d"
_MAX_INITTAB_BYTES = 1 << 20
_INITTAB_FIELDS = 4
_SYSVINIT_MAX_LINE_BYTES = 255
_SYSVINIT_MAX_ID_BYTES = 4
_SYSVINIT_MAX_RUNLEVELS_BYTES = 11
_SYSVINIT_MAX_PROCESS_BYTES = 127
_SYSVINIT_STARTING_ACTIONS = frozenset(
    {
        b"boot",
        b"bootwait",
        b"ctrlaltdel",
        b"kbrequest",
        b"once",
        b"ondemand",
        b"powerfail",
        b"powerfailnow",
        b"powerokwait",
        b"powerwait",
        b"respawn",
        b"sysinit",
        b"wait",
    }
)
_BUSYBOX_ACTIONS = frozenset(
    {
        b"askfirst",
        b"ctrlaltdel",
        b"once",
        b"respawn",
        b"restart",
        b"shutdown",
        b"sysinit",
        b"wait",
    }
)


def _is_local_script(path: str) -> bool:
    """Report whether a path is rc.local or a visible local.d .start or .stop file."""
    if path in _RC_LOCAL_FILES:
        return True
    directory, _, name = path.rpartition("/")
    return (
        directory == _LOCAL_DIRECTORY
        and name.endswith((".start", ".stop"))
        and not name.startswith(".")
    )


def _may_run(recorded: BodyEntry | None) -> bool:
    """Report whether a script may run, false where its record shows no execute bit."""
    return (
        recorded is None
        or _MODE_WITHOUT_EXECUTE.fullmatch(recorded.permissions) is None
    )


def _scripts_by_name(
    script_at: dict[str, str], directories: tuple[str, ...]
) -> dict[str, str]:
    """Map each script name to the script in the first folder that holds one."""
    by_name: dict[str, str] = {}
    for directory in directories:
        for path, script in script_at.items():
            parent, _, name = path.rpartition("/")
            if parent == directory:
                by_name.setdefault(name, script)
    return by_name


def _c_string(line: bytes) -> bytes:
    """Return a line as the C string init parses, from its first non-blank on."""
    return line.partition(b"\0")[0].lstrip(b" \t")


def _entry_fields(line: bytes) -> list[bytes]:
    """Return the four colon separated fields of an entry line, none for fewer."""
    fields = line.split(b":", _INITTAB_FIELDS - 1)
    return fields if len(fields) == _INITTAB_FIELDS else []


def _sysvinit_lines(content: bytes) -> Iterator[tuple[int, bytes]]:
    """Yield each entry line sysvinit reads with its offset, 255 bytes at most each."""
    stream = io.BytesIO(content)
    while piece := stream.readline(_SYSVINIT_MAX_LINE_BYTES):
        entry = _c_string(piece)
        if entry[:1] not in (b"#", b"\n"):
            yield stream.tell() - len(piece), entry.removesuffix(b"\n")


def _sysvinit_takes(line: bytes) -> bool:
    """Report whether sysvinit accepts an entry line and starts its process."""
    fields = _entry_fields(line)
    if not fields:
        return False
    identifier, runlevels, action, process = fields
    return (
        0 < len(identifier) <= _SYSVINIT_MAX_ID_BYTES
        and len(runlevels) <= _SYSVINIT_MAX_RUNLEVELS_BYTES
        and len(process) <= _SYSVINIT_MAX_PROCESS_BYTES
        and action.lower() in _SYSVINIT_STARTING_ACTIONS
    )


def _busybox_line(pieces: list[bytes]) -> bytes:
    """Return joined pieces as the line BusyBox parses, cut at a NUL and at a #."""
    return _c_string(b"".join(pieces)).partition(b"#")[0]


def _busybox_lines(content: bytes) -> Iterator[tuple[int, bytes]]:
    """Yield each line BusyBox init reads with its offset, continued lines joined."""
    joined: list[bytes] = []
    start = end = 0
    for line in content.split(b"\n"):
        if not joined:
            start = end
        end += len(line) + 1
        if line.endswith(b"\\"):
            joined.append(line.removesuffix(b"\\"))
            continue
        joined.append(line)
        yield start, _busybox_line(joined)
        joined.clear()
    if joined:
        yield start, _busybox_line(joined)


def _busybox_takes(line: bytes) -> bool:
    """Report whether BusyBox init accepts an entry line, its action spelled exactly."""
    fields = _entry_fields(line)
    if not fields:
        return False
    _terminal, _runlevels, action, _process = fields
    return action in _BUSYBOX_ACTIONS


def _taken_lines(
    lines: Iterator[tuple[int, bytes]], takes: Callable[[bytes], bool]
) -> list[tuple[int, bytes]]:
    """Return the offset and text of each line that an init takes."""
    return [(offset, line) for offset, line in lines if takes(line)]


def _text(raw: bytes) -> str:
    """Return bytes of a table as text, an undecodable byte kept as an escape."""
    return raw.decode("utf-8", "backslashreplace")


@register_plugin
class RcLocalScript(LinuxPlugin):
    """Detects rc.local and the .start and .stop scripts of /etc/local.d."""

    definition = CheckDefinition(
        id="rc_local_script",
        technique="RC Local Script",
        mitre_id="T1037.004",
        description=(
            "/etc/rc.local runs as root at the end of every boot. OpenRC runs the "
            ".start scripts of /etc/local.d at boot and the .stop scripts at "
            "shutdown."
        ),
        targets=(FileTarget(paths=(*_RC_LOCAL_FILES, _LOCAL_DIRECTORY)),),
    )

    def run(self) -> list[Finding]:
        """Report each script that runs, once, under the first path that reaches it."""
        scripts: dict[str, Finding] = {}
        for finding in super().run():
            path = finding.path
            if _is_local_script(path) and _may_run(self.filesystem.metadata(path)):
                scripts.setdefault(self.filesystem.real_path(path), finding)
        return list(scripts.values())


@register_plugin
class SysvInitScript(LinuxPlugin):
    """Detects System V and OpenRC init scripts and whether a runlevel starts them."""

    definition = CheckDefinition(
        id="sysv_init_script",
        technique="Init Script",
        mitre_id="T1037.004",
        description=(
            "A script in /etc/init.d runs as root when a runlevel starts it, and "
            "on a systemd host a generated unit wraps it. OpenRC looks a service "
            "up in /usr/local/etc/init.d first, then in /etc/init.d and "
            "/usr/etc/init.d."
        ),
        targets=(FileTarget(paths=_SCRIPT_DIRECTORIES),),
    )

    def run(self) -> list[Finding]:
        """Report every init script once, under its first path, with what starts it."""
        script_at: dict[str, str] = {}
        first_path: dict[str, str] = {}
        for hit in read_targets(self.definition.targets, self.context):
            directory, _, name = hit.path.rpartition("/")
            if directory not in _SCRIPT_DIRECTORIES or name.startswith("."):
                continue
            script = self.filesystem.real_path(hit.path)
            script_at[hit.path] = script
            first_path.setdefault(script, hit.path)
        by_name = _scripts_by_name(script_at, _SYSV_SCRIPT_DIRECTORIES)
        starts = self._entry_scripts(_BOOT_DIRECTORIES, _START_ENTRY, by_name)
        for script, link in self._openrc_starts(script_at).items():
            starts.setdefault(script, link)
        halts = self._entry_scripts(_HALT_DIRECTORIES, _HALT_ENTRY, by_name)
        for script, link in (*starts.items(), *halts.items()):
            first_path.setdefault(script, link)
        return [
            self.make_finding(
                path=path,
                value=script,
                access=AccessLevel.ROOT,
                description=self._description(script, path, starts, halts),
                resolve_target=script,
                time_evidence=(FileWriteTime(path=path),),
            )
            for script, path in first_path.items()
            if _may_run(self.filesystem.metadata(script))
        ]

    def _entry_scripts(
        self,
        directories: tuple[str, ...],
        pattern: re.Pattern[str],
        by_name: dict[str, str],
    ) -> dict[str, str]:
        """Map each script that entries run to its first entry, lost links by name."""
        scripts: dict[str, str] = {}
        for directory in directories:
            real_directory = self.filesystem.real_path(directory).rstrip("/")
            for name in self.filesystem.list_names(directory):
                entry = pattern.fullmatch(name)
                if entry is None:
                    continue
                link = f"{directory}/{name}"
                script = self.filesystem.real_path(link)
                lost_link = (
                    script == f"{real_directory}/{name}"
                    and self.filesystem.metadata(script) is None
                )
                if lost_link:
                    script = by_name.get(entry.group(1), script)
                scripts.setdefault(script, link)
        return scripts

    def _openrc_starts(self, script_at: dict[str, str]) -> dict[str, str]:
        """Map each script an OpenRC runlevel starts at boot to its first entry."""
        services = _scripts_by_name(script_at, _OPENRC_SCRIPT_DIRECTORIES)
        starts: dict[str, str] = {}
        for level in self.filesystem.list_names(_OPENRC_RUNLEVELS_DIRECTORY):
            if level == "shutdown":
                continue
            directory = f"{_OPENRC_RUNLEVELS_DIRECTORY}/{level}"
            for name in self.filesystem.list_names(directory):
                if name in services:
                    starts.setdefault(services[name], f"{directory}/{name}")
        return starts

    def _description(
        self, script: str, path: str, starts: dict[str, str], halts: dict[str, str]
    ) -> str:
        """Return the description followed by what the runlevels do with the script."""
        description = self.definition.description
        if script in starts:
            return f"{description} {starts[script]} starts it at boot."
        if halts.get(script) == path:
            return f"{description} {path} runs it at shutdown."
        if starts:
            return f"{description} No start link runs it at boot."
        return description


@register_plugin
class InittabEntry(LinuxPlugin):
    """Detects the processes init starts from /etc/inittab and /etc/inittab.d."""

    definition = CheckDefinition(
        id="inittab_entry",
        technique="Inittab Entry",
        mitre_id="T1037",
        description=(
            "Each entry of /etc/inittab names a process that init starts as root "
            "at boot, in a runlevel, on an event such as Ctrl-Alt-Del or again "
            "whenever it exits. sysvinit also takes the first entry of each .tab "
            "file in /etc/inittab.d."
        ),
        targets=(FileTarget(paths=(_INITTAB, _INITTAB_DIRECTORY)),),
    )

    def run(self) -> list[Finding]:
        """Report each process an entry starts, labelled with its other three fields."""
        findings: list[Finding] = []
        for hit in read_targets(self.definition.targets, self.context):
            for line in self._entry_lines(hit.path):
                *label, process = _entry_fields(line)
                command = _text(process).strip().lstrip("+-")
                if not command:
                    continue
                findings.append(
                    self.make_finding(
                        path=f"{hit.path} [{_text(b':'.join(label))}]",
                        value=command,
                        access=AccessLevel.ROOT,
                        time_evidence=(FileWriteTime(path=hit.path),),
                    )
                )
        return findings

    def _entry_lines(self, table: str) -> list[bytes]:
        """Return the lines whose process either init starts, in table order, once."""
        if table == _INITTAB:
            content = self._read_bytes(table, _MAX_INITTAB_BYTES)
            taken = sorted(
                (
                    *_taken_lines(_busybox_lines(content), _busybox_takes),
                    *_taken_lines(_sysvinit_lines(content), _sysvinit_takes),
                ),
                key=itemgetter(0),
            )
            return list(dict.fromkeys(line for _offset, line in taken))
        directory, _, name = table.rpartition("/")
        if directory == _INITTAB_DIRECTORY and name.endswith(".tab"):
            content = self._read_bytes(table, _MAX_INITTAB_BYTES)
            _offset, entry = next(_sysvinit_lines(content), (0, b""))
            return [entry] if _sysvinit_takes(entry) else []
        return []
