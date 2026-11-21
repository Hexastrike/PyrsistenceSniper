"""systemd unit files: search order, drop-ins, directives and enablement."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from pyrsistencesniper.posix.filesystem import PosixImage

# Highest priority first: a unit name found in an earlier directory hides the
# same name in every later one. /lib is listed for hosts without merged /usr.
SYSTEM_UNIT_DIRECTORIES: tuple[str, ...] = (
    "/etc/systemd/system.control",
    "/run/systemd/system.control",
    "/run/systemd/transient",
    "/run/systemd/generator.early",
    "/etc/systemd/system",
    "/etc/systemd/system.attached",
    "/run/systemd/system",
    "/run/systemd/system.attached",
    "/run/systemd/generator",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
    "/run/systemd/generator.late",
)

# The [Service] settings whose value is a command line systemd runs.
EXEC_KEYS: frozenset[str] = frozenset(
    {
        "ExecStart",
        "ExecStartPre",
        "ExecStartPost",
        "ExecCondition",
        "ExecReload",
        "ExecReloadPost",
        "ExecStop",
        "ExecStopPost",
    }
)

_MASK_TARGET = "/dev/null"
_DROP_IN_SUFFIX = ".d"
_DEPENDENCY_SUFFIXES = (".wants", ".requires", ".upholds")
# Characters systemd accepts before the program path to change how it is run.
_EXEC_PREFIXES = "@-:+!|"
_MAX_UNIT_BYTES = 1 << 20


@dataclass(frozen=True, slots=True)
class Directive:
    """One setting of a unit, with the file that states it."""

    path: str
    section: str
    key: str
    value: str


def parse_unit(text: str, path: str) -> list[Directive]:
    """Return the settings of one unit file, in file order."""
    directives: list[Directive] = []
    section = ""
    pending = ""
    for raw in text.splitlines():
        line = pending + raw.strip()
        pending = ""
        if line.endswith("\\"):
            # A trailing backslash continues the value on the next line.
            pending = line[:-1].rstrip() + " "
            continue
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            continue
        key, separator, value = line.partition("=")
        if separator:
            directives.append(Directive(path, section, key.strip(), value.strip()))
    return directives


def command_of(exec_value: str) -> str:
    """Return the command line an Exec setting runs, without systemd's prefixes."""
    stripped = exec_value.lstrip(_EXEC_PREFIXES + " ")
    prefixes = exec_value[: len(exec_value) - len(stripped)]
    if "@" not in prefixes:
        return stripped
    # With "@" the word after the program is passed as its argv[0], so it is
    # left out of what runs.
    program, _, rest = stripped.partition(" ")
    _argv0, _, arguments = rest.strip().partition(" ")
    return f"{program} {arguments}".strip()


class UnitSearch:
    """The unit files one systemd manager finds along its search path."""

    def __init__(
        self,
        filesystem: PosixImage,
        directories: tuple[str, ...],
        read_text: Callable[[str, int], str],
    ) -> None:
        self._filesystem = filesystem
        self._directories = directories
        self._read_text = read_text
        # Each directory is listed once, however many units ask what it holds.
        self._names = {
            directory: filesystem.list_names(directory) for directory in directories
        }

    def unit_files(self, suffix: str) -> dict[str, str]:
        """Map each unit name to the file in force for it, empty when it is masked."""
        winners: dict[str, str] = {}
        for directory, names in self._names.items():
            for name in names:
                if name.endswith(suffix) and name not in winners:
                    path = self._file_in_force(directory, name)
                    if path is not None:
                        winners[name] = path
        # A unit that has drop-in files but no unit file in the tree is listed
        # too, under the path it would have: a triage collection often keeps
        # /etc and leaves the vendor directory behind, and the drop-in still runs.
        for directory, names in self._names.items():
            for entry in names:
                name = entry.removesuffix(_DROP_IN_SUFFIX)
                if entry.endswith(suffix + _DROP_IN_SUFFIX) and name not in winners:
                    winners[name] = f"{directory}/{name}"
        return dict(sorted(winners.items()))

    def _file_in_force(self, directory: str, name: str) -> str | None:
        """Return the file defining a unit, empty when masked, None for an alias."""
        path = f"{directory}/{name}"
        target = self._filesystem.link_target(path)
        if not target:
            return path
        if target == _MASK_TARGET:
            return ""
        real_directory, _, real_name = self._filesystem.resolve(path).rpartition("/")
        # A link to another unit is an alias; the unit reports itself.
        if real_directory in self._directories and real_name != name:
            return None
        return path

    def directives(self, unit_path: str) -> list[Directive]:
        """Return every setting of a unit, its drop-in files included."""
        drop_in_name = unit_path.rpartition("/")[2] + _DROP_IN_SUFFIX
        sources = [unit_path]
        for directory, names in self._names.items():
            if drop_in_name in names:
                drop_in_directory = f"{directory}/{drop_in_name}"
                sources.extend(
                    f"{drop_in_directory}/{entry}"
                    for entry in self._filesystem.list_names(drop_in_directory)
                    if entry.endswith(".conf")
                )
        directives: list[Directive] = []
        for source in sources:
            directives.extend(
                parse_unit(self._read_text(source, _MAX_UNIT_BYTES), source)
            )
        return directives

    def dependency_links(self) -> dict[str, str] | None:
        """Map each unit pulled in by a .wants link to the directory linking it."""
        # None means the tree kept no links at all, as a zip-based collection does,
        # so whether a unit is enabled is unknown.
        linked: dict[str, str] = {}
        any_link = False
        for directory, names in self._names.items():
            for entry in names:
                if not entry.endswith(_DEPENDENCY_SUFFIXES):
                    continue
                for name in self._filesystem.list_names(f"{directory}/{entry}"):
                    if self._filesystem.link_target(f"{directory}/{entry}/{name}"):
                        any_link = True
                    linked.setdefault(name, entry)
        return linked if any_link else None
