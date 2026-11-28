"""Detection for kernel modules loaded at boot and commands modprobe runs."""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import ClassVar

from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckDefinition,
    FileWriteTime,
    Finding,
)
from pyrsistencesniper.linux.engine import FileTarget, read_targets
from pyrsistencesniper.linux.files import expand
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin

_MAX_CONFIG_BYTES = 1 << 20
_ALIAS_SUFFIX_UP_TO_KMOD_31 = ".alias"
_KERNEL_DEPENDENCY_FILE_PATTERNS = tuple(
    f"{folder}/*/{name}"
    for folder in ("/lib/modules", "/usr/lib/modules")
    for name in ("modules.softdep", "modules.weakdep")
)

_BLANKS = " \t"
_BLANK_RUN = re.compile(f"[{_BLANKS}]+")
_MODULE_LIST_LINE_END = re.compile(r"[\n\r\x00]")
_KMOD_ESCAPE = re.compile(rb"\\(?:\n|(.?))")
_END_OF_FILE_UP_TO_KMOD_31 = b"\xff"


def _collapsed(text: str) -> str:
    """Return text with blanks and tabs trimmed and each run of them made one blank."""
    return _BLANK_RUN.sub(" ", text.strip(_BLANKS))


def _module_lines(content: bytes) -> Iterator[str]:
    """Yield each line of a module list that names a module, its blanks collapsed."""
    text = content.decode(errors="backslashreplace")
    for raw in _MODULE_LIST_LINE_END.split(text):
        line = _collapsed(raw)
        if line and not line.startswith(("#", ";")):
            yield line


def _kmod_lines(content: bytes) -> Iterator[str]:
    """Yield kmod's lines, and the last as kmod 31 reads it after a final backslash."""
    lines = _KMOD_ESCAPE.sub(rb"\1", content).split(b"\n")
    trailing_backslashes = len(content) - len(content.rstrip(b"\\"))
    if trailing_backslashes % 2 and b"\0" not in lines[-1]:
        lines.append(lines[-1] + _END_OF_FILE_UP_TO_KMOD_31)
    for line in lines:
        yield line.partition(b"\0")[0].decode(errors="backslashreplace")


def _split_word(text: str) -> tuple[str, str]:
    """Split off the first word of text, words parted by blanks and tabs."""
    word, *rest = _BLANK_RUN.split(text.lstrip(_BLANKS), maxsplit=1)
    return word, "".join(rest)


def _brackets_pair_up(module: str) -> bool:
    """Report whether each [ of a module name has a later ] and no ] stands alone."""
    position = 0
    while (opening := module.find("[", position)) >= 0:
        closing = module.find("]", position)
        if closing < opening:
            return False
        position = closing + 1
    return module.find("]", position) < 0


def _module_commands(content: bytes) -> Iterator[tuple[str, str, str]]:
    """Yield action, module and command of each install or remove line kmod accepts."""
    for line in _kmod_lines(content):
        action, rest = _split_word(line)
        module, command = _split_word(rest)
        if action in ("install", "remove") and command and _brackets_pair_up(module):
            yield action, module, _collapsed(command)


class _ModuleConfigCheck(LinuxPlugin):
    """Shared reading of the kernel module configuration files in force."""

    _drop_in_suffixes: ClassVar[tuple[str, ...]] = (".conf",)
    _reads_a_file_at_a_drop_in_directory_path: ClassVar[bool]

    def _targets(self) -> tuple[FileTarget, ...]:
        """Return the targets that name the files of this check."""
        return self.definition.targets

    def _config_files(self) -> Iterator[tuple[str, bytes]]:
        """Yield the path and bytes of each file in force, each real file once."""
        read: set[str] = set()
        for path in self._files_in_force():
            real_path = self.filesystem.real_path(path)
            if real_path not in read:
                read.add(real_path)
                yield path, self._read_bytes(path, _MAX_CONFIG_BYTES)

    def _files_in_force(self) -> Iterator[str]:
        """Yield each file in force, a drop-in name from the first folder with it."""
        drop_in_directories = frozenset(
            path
            for target in self.definition.targets
            for path in target.paths
            if path.endswith(".d")
        )
        names_in_force: set[str] = set()
        for hit in read_targets(self._targets(), self.context):
            if (
                hit.path in drop_in_directories
                and not self._reads_a_file_at_a_drop_in_directory_path
            ):
                continue
            directory, _, name = hit.path.rpartition("/")
            if directory not in drop_in_directories:
                yield hit.path
            elif (
                name.endswith(self._drop_in_suffixes)
                and not name.startswith(".")
                and name not in names_in_force
            ):
                names_in_force.add(name)
                yield hit.path


@register_plugin
class KernelModuleLoad(_ModuleConfigCheck):
    """Detects the kernel modules the system loads at every boot."""

    definition = CheckDefinition(
        id="kernel_module_load",
        technique="Kernel Module Load",
        mitre_id="T1547.006",
        description=(
            "Each line of /etc/modules and of a modules-load.d file names a "
            "kernel module that is loaded at every boot and runs in the kernel."
        ),
        targets=(
            FileTarget(
                paths=(
                    "/etc/modules",
                    "/etc/modules-load.d",
                    "/run/modules-load.d",
                    "/usr/local/lib/modules-load.d",
                    "/usr/lib/modules-load.d",
                    "/lib/modules-load.d",
                ),
            ),
        ),
    )
    _reads_a_file_at_a_drop_in_directory_path = False

    def run(self) -> list[Finding]:
        """Report each line that names a module for loading at boot, once per file."""
        return [
            self.make_finding(
                path=file,
                value=line,
                access=AccessLevel.ROOT,
                command="",
                time_evidence=(FileWriteTime(path=file),),
            )
            for file, content in self._config_files()
            for line in dict.fromkeys(_module_lines(content))
        ]


@register_plugin
class ModprobeCommand(_ModuleConfigCheck):
    """Detects the commands modprobe runs in place of loading or unloading a module."""

    definition = CheckDefinition(
        id="modprobe_command",
        technique="Modprobe Command",
        mitre_id="T1547.006",
        description=(
            "An install or remove line of a modprobe.d file or of a kernel's "
            "modules.softdep or modules.weakdep file makes modprobe run its "
            "command as root whenever the named module is loaded or unloaded."
        ),
        targets=(
            FileTarget(
                paths=(
                    "/etc/modprobe.d",
                    "/run/modprobe.d",
                    "/usr/local/lib/modprobe.d",
                    "/usr/lib/modprobe.d",
                    "/lib/modprobe.d",
                ),
            ),
        ),
    )
    _drop_in_suffixes = (".conf", _ALIAS_SUFFIX_UP_TO_KMOD_31)
    _reads_a_file_at_a_drop_in_directory_path = True

    def _targets(self) -> tuple[FileTarget, ...]:
        """Return the modprobe.d folders and the dependency files of each kernel."""
        dependency_files = FileTarget(
            paths=tuple(
                path
                for pattern in _KERNEL_DEPENDENCY_FILE_PATTERNS
                for path in expand(self.filesystem, pattern)
            )
        )
        return (*self.definition.targets, dependency_files)

    def run(self) -> list[Finding]:
        """Report every install and remove command with the module it stands for."""
        return [
            self.make_finding(
                path=f"{file} [{action} {module}]",
                value=command,
                access=AccessLevel.ROOT,
                time_evidence=(FileWriteTime(path=file),),
            )
            for file, content in self._config_files()
            for action, module, command in _module_commands(content)
        ]
