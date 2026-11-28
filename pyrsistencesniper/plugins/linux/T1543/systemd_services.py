"""Detection for systemd system services."""

from __future__ import annotations

import string
from collections.abc import Callable, Iterable, Sequence
from typing import NamedTuple, TypeVar

from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckDefinition,
    FileWriteTime,
    Finding,
)
from pyrsistencesniper.linux.systemd import (
    EXEC_KEYS,
    MAX_UNIT_BYTES,
    SYSTEM_UNIT_DIRECTORIES,
    Directive,
    command_of,
    runs_privileged,
)
from pyrsistencesniper.linux.units import UnitLoader, enabled_state, manager_links
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin
from pyrsistencesniper.posix.filesystem import PosixImage

_Stated = TypeVar("_Stated")

_MAX_BUS_NAME_LENGTH = 255
_BUS_NAME_CHARACTERS = frozenset(string.ascii_letters + string.digits + "_-")
_TRUE_WORDS = frozenset({"1", "yes", "y", "true", "t", "on"})
_FALSE_WORDS = frozenset({"0", "no", "n", "false", "f", "off"})
_USER_ACTIONS = frozenset({"none", "exit", "exit-force"})
_SYSTEM_ACTIONS = _USER_ACTIONS | frozenset(
    {
        "reboot",
        "reboot-force",
        "reboot-immediate",
        "poweroff",
        "poweroff-force",
        "poweroff-immediate",
        "halt",
        "halt-force",
        "halt-immediate",
        "kexec",
        "kexec-force",
        "soft-reboot",
        "soft-reboot-force",
    }
)
_ACCEPTED_VALUES = {
    "Type": frozenset(
        {
            "simple",
            "exec",
            "forking",
            "oneshot",
            "dbus",
            "notify",
            "notify-reload",
            "idle",
        }
    ),
    "Restart": frozenset(
        {
            "no",
            "on-success",
            "on-failure",
            "on-abnormal",
            "on-watchdog",
            "on-abort",
            "always",
        }
    ),
    "ExitType": frozenset({"main", "cgroup"}),
    # An empty KillMode resets it to control-group.
    "KillMode": frozenset({"control-group", "process", "mixed", "none", ""}),
}


class ExecCommand(NamedTuple):
    """An Exec setting of [Service]: its key, its command, whether it skips User=."""

    key: str
    command: str
    privileged: bool


class ServiceFile(NamedTuple):
    """What the service settings of one file add to the files read before it."""

    commands: tuple[ExecCommand, ...]
    resets: frozenset[str]
    start_count: int
    stop_count: int
    user: str | None
    service_type: str | None
    remain_after_exit: bool | None
    success_action: str | None
    user_success_action: str | None
    restart: str | None
    exit_type: str | None
    kill_mode: str | None
    pam_name: str | None
    bus_name: str | None


def _is_bus_name(name: str) -> bool:
    """Report whether systemd takes a BusName as a D-Bus name; a specifier counts."""
    if "%" in name:
        return True
    if len(name) > _MAX_BUS_NAME_LENGTH or "." not in name:
        return False
    unique = name.startswith(":")
    return all(
        element
        and _BUS_NAME_CHARACTERS.issuperset(element)
        and (unique or not element[0].isdigit())
        for element in name.removeprefix(":").split(".")
    )


def _is_kept(key: str, value: str) -> bool:
    """Report whether systemd keeps the value of a [Service] key the check weighs."""
    if key in ("User", "PAMName"):
        return True
    if key == "BusName":
        return _is_bus_name(value)
    return value in _ACCEPTED_VALUES.get(key, ())


def _kept_commands(
    exec_settings: list[Directive],
) -> tuple[list[ExecCommand], frozenset[str]]:
    """Return the Exec commands left after a file's own resets, and the keys reset."""
    resets: set[str] = set()
    commands: list[ExecCommand] = []
    for setting in reversed(exec_settings):
        if setting.key in resets:
            continue
        if not setting.value:
            resets.add(setting.key)
        elif command := command_of(setting.value):
            privileged = runs_privileged(setting.value)
            commands.append(ExecCommand(setting.key, command, privileged))
    commands.reverse()
    return commands, frozenset(resets)


def service_file(settings: list[Directive]) -> ServiceFile:
    """Return a file's Exec commands left after its own resets and its settings."""
    exec_settings: list[Directive] = []
    stated: dict[str, str] = {}
    success_action = user_success_action = None
    remain_after_exit: bool | None = None
    for setting in settings:
        key, value = setting.key, setting.value
        if setting.section == "Unit" and key == "SuccessAction":
            if value in _SYSTEM_ACTIONS:
                success_action = value
            if value in _USER_ACTIONS:
                user_success_action = value
        elif setting.section != "Service":
            continue
        elif key in EXEC_KEYS:
            exec_settings.append(setting)
        elif key == "RemainAfterExit" and value.lower() in _TRUE_WORDS | _FALSE_WORDS:
            remain_after_exit = value.lower() in _TRUE_WORDS
        elif _is_kept(key, value):
            stated[key] = value
    commands, resets = _kept_commands(exec_settings)
    return ServiceFile(
        commands=tuple(commands),
        resets=resets,
        start_count=sum(command.key == "ExecStart" for command in commands),
        stop_count=sum(command.key == "ExecStop" for command in commands),
        user=stated.get("User"),
        service_type=stated.get("Type"),
        remain_after_exit=remain_after_exit,
        success_action=success_action,
        user_success_action=user_success_action,
        restart=stated.get("Restart"),
        exit_type=stated.get("ExitType"),
        kill_mode=stated.get("KillMode"),
        pam_name=stated.get("PAMName"),
        bus_name=stated.get("BusName"),
    )


def service_files(
    search: UnitLoader, sources: list[str]
) -> list[tuple[str, ServiceFile]]:
    """Return each source with what its service settings add, folded once a file."""
    return list(zip(sources, search.folded(sources, service_file), strict=True))


def service_refused(
    filesystem: PosixImage,
    files: Sequence[tuple[str, ServiceFile]],
    *,
    user_manager: bool = False,
) -> bool:
    """Report whether systemd refuses a service whose unit file was read whole."""
    size = filesystem.size(files[0][0])
    if size is None or size > MAX_UNIT_BYTES:
        return False
    return _refuses(files, user_manager=user_manager)


def _latest(stated: Iterable[_Stated | None]) -> _Stated | None:
    """Return the first value stated, of values given from the last file read."""
    return next((value for value in stated if value is not None), None)


def _refuses(files: Sequence[tuple[str, ServiceFile]], *, user_manager: bool) -> bool:
    """Report whether the ServiceFile settings in force break a service_verify rule."""
    resets: set[str] = set()
    start_count = stop_count = 0
    newest_first = [file for _, file in reversed(files)]
    for file in newest_first:
        if "ExecStart" not in resets:
            start_count += file.start_count
        if "ExecStop" not in resets:
            stop_count += file.stop_count
        resets |= file.resets
    bus_name = _latest(file.bus_name for file in newest_first)
    service_type = _latest(file.service_type for file in newest_first) or (
        "dbus" if bus_name else "simple" if start_count else "oneshot"
    )
    success_action = _latest(
        file.user_success_action if user_manager else file.success_action
        for file in newest_first
    )
    remains = _latest(file.remain_after_exit for file in newest_first)
    restart = _latest(file.restart for file in newest_first)
    exit_type = _latest(file.exit_type for file in newest_first)
    kill_mode = _latest(file.kill_mode for file in newest_first) or "control-group"
    pam_name = _latest(file.pam_name for file in newest_first)
    if not start_count and (
        service_type != "oneshot"
        or (success_action in (None, "none") and not (stop_count and remains))
    ):
        return True
    if start_count > 1 and service_type != "oneshot":
        return True
    if service_type == "oneshot" and (
        restart in ("always", "on-success") or exit_type == "cgroup"
    ):
        return True
    if service_type == "dbus" and bus_name is None:
        return True
    return bool(pam_name) and kill_mode not in ("control-group", "mixed")


def commands_in_force(
    files: Sequence[tuple[str, ServiceFile]],
    stated_in: Callable[[str], bool] | None = None,
) -> list[tuple[str, ExecCommand]]:
    """Return the commands in force, of the files a path test accepts if given."""
    resets: set[str] = set()
    kept: list[tuple[str, ExecCommand]] = []
    for path, file in reversed(files):
        if stated_in is None or stated_in(path):
            kept.extend(
                (path, command)
                for command in reversed(file.commands)
                if command.key not in resets
            )
        resets |= file.resets
    kept.reverse()
    return kept


@register_plugin
class SystemdSystemService(LinuxPlugin):
    """Detects the commands systemd system services run."""

    definition = CheckDefinition(
        id="systemd_system_service",
        technique="Systemd System Service",
        mitre_id="T1543.002",
        description=(
            "Each Exec setting in force of a system service unit, or of a drop-in "
            "file that extends one, is a command systemd runs for that service."
        ),
    )

    def run(self) -> list[Finding]:
        """Report every Exec command in force of every service unit systemd loads."""
        search = UnitLoader(self.filesystem, SYSTEM_UNIT_DIRECTORIES, self._read_text)
        links = manager_links(search)
        findings: list[Finding] = []
        for name, unit_file in search.unit_files(".service").items():
            if not unit_file or search.header_refused(unit_file):
                continue
            files = service_files(search, search.sources(unit_file, name))
            if service_refused(self.filesystem, files):
                continue
            access = self._access(files)
            description = self.definition.description + enabled_state(unit_file, links)
            findings.extend(
                self.make_finding(
                    path=f"{path} [{command.key}]",
                    value=command.command,
                    access=AccessLevel.ROOT if command.privileged else access,
                    description=description,
                    time_evidence=(FileWriteTime(path=path),),
                )
                for path, command in commands_in_force(files)
            )
        return findings

    def _access(self, files: list[tuple[str, ServiceFile]]) -> AccessLevel:
        """Return the access of the account the last User setting names, or root."""
        user = next(
            (file.user for _, file in reversed(files) if file.user is not None), ""
        )
        return self.context.access_of(user) if user else AccessLevel.ROOT
