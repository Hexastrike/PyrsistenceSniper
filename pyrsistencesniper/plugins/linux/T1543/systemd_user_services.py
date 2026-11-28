"""Detection for systemd user services."""

from __future__ import annotations

import functools
from collections.abc import Iterable

from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckDefinition,
    FileWriteTime,
    Finding,
)
from pyrsistencesniper.linux.engine import access_for
from pyrsistencesniper.linux.systemd import template_of
from pyrsistencesniper.linux.units import (
    GLOBAL_USER_UNIT_DIRECTORIES,
    AccountLinks,
    UnitHome,
    UnitLoader,
    enabled_state,
    lies_in_unit_directories,
    lingering_note,
    links_below,
    manager_links,
    shaped_below,
    unit_homes,
    user_unit_directories,
)
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin
from pyrsistencesniper.plugins.linux.T1543.systemd_services import (
    ExecCommand,
    commands_in_force,
    service_files,
    service_refused,
)

_Command = tuple[str, ExecCommand]


def _instances_by_template(names: Iterable[str]) -> dict[str, list[str]]:
    """Map each template to the names among the units that are instances of it."""
    instances: dict[str, list[str]] = {}
    for name in names:
        if (template := template_of(name)) != name:
            instances.setdefault(template, []).append(name)
    return instances


def _pulled_in_below_homes(
    managers: list[tuple[UnitHome, UnitLoader]],
) -> dict[str, list[str]]:
    """Map each shared unit to the folders below homes whose links pull it in."""
    pulled_in: dict[str, list[str]] = {}
    for home, search in managers:
        for name, wording in links_below(home, search):
            pulled_in.setdefault(name, []).append(wording)
    return pulled_in


@register_plugin
class SystemdUserService(LinuxPlugin):
    """Detects the commands systemd user services run."""

    definition = CheckDefinition(
        id="systemd_user_service",
        technique="Systemd User Service",
        mitre_id="T1543.002",
        description=(
            "Each Exec setting in force of a user service unit, or of a drop-in "
            "file that extends one, is a command the user manager of an account runs."
        ),
    )

    def run(self) -> list[Finding]:
        """Report the shared units once as root, then what each home's files add."""
        homes = unit_homes(self.filesystem, self.context.user_homes, self._read_text)
        shared = UnitLoader(
            self.filesystem, GLOBAL_USER_UNIT_DIRECTORIES, self._read_text
        )
        units = shared.unit_files(".service")
        links = manager_links(shared)
        managers = [
            (home, shared.beside(user_unit_directories(home.account.home)))
            for home in homes
        ]
        shared_files = {
            name: service_files(shared, shared.sources(unit_file, name))
            for name, unit_file in units.items()
            if unit_file and not shared.header_refused(unit_file)
        }
        loaded_by_accounts: dict[str, set[_Command]] = {
            name: set()
            for name, files in shared_files.items()
            if service_refused(self.filesystem, files, user_manager=True)
        }
        shared_instances = _instances_by_template(units)
        account_findings: list[Finding] = []
        for home, search in managers:
            account_links = AccountLinks(home, search, links)
            account_findings.extend(
                self._account_findings(
                    home,
                    search,
                    account_links,
                    units,
                    shared_instances,
                    loaded_by_accounts,
                )
            )
        below_homes = _pulled_in_below_homes(managers)
        findings: list[Finding] = []
        for name, files in shared_files.items():
            state = enabled_state(units[name], links, below_homes.get(name, ()))
            in_force = commands_in_force(files)
            if name in loaded_by_accounts:
                in_force = [row for row in in_force if row in loaded_by_accounts[name]]
            findings.extend(
                self._rows(
                    in_force, AccessLevel.ROOT, self.definition.description + state
                )
            )
        return findings + account_findings

    def _account_findings(
        self,
        home: UnitHome,
        search: UnitLoader,
        account_links: AccountLinks,
        shared_units: Iterable[str],
        shared_instances: dict[str, list[str]],
        loaded_by_accounts: dict[str, set[_Command]],
    ) -> list[Finding]:
        """Report what a home's files add to its units, noting shared rows it loads."""
        access = access_for(home.account)
        note = lingering_note(self.filesystem, home.account.name)
        own_units = {name for name in home.units if name.endswith(".service")}
        own_units |= {search.unit_named(name) for name in own_units}
        own_units |= shaped_below(home, shared_units)
        instances = {
            instance
            for name in own_units
            for instance in shared_instances.get(name, ())
        }
        own = functools.partial(lies_in_unit_directories, home)
        findings: list[Finding] = []
        for name in sorted(own_units | instances):
            unit_file = search.unit_file(name)
            if not unit_file or search.header_refused(unit_file):
                continue
            files = service_files(search, search.sources(unit_file, name))
            if service_refused(self.filesystem, files, user_manager=True):
                continue
            if name in loaded_by_accounts:
                loaded_by_accounts[name].update(
                    row for row in commands_in_force(files) if not own(row[0])
                )
            state = account_links.state(unit_file)
            description = self.definition.description + state + note
            findings.extend(
                self._rows(commands_in_force(files, own), access, description)
            )
        return findings

    def _rows(
        self, in_force: list[_Command], access: AccessLevel, description: str
    ) -> list[Finding]:
        """Report each Exec command in force at the file that states it."""
        return [
            self.make_finding(
                path=f"{path} [{command.key}]",
                value=command.command,
                access=access,
                description=description,
                time_evidence=(FileWriteTime(path=path),),
            )
            for path, command in in_force
        ]
