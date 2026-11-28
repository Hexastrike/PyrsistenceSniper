"""Detection for scripts run at login: the message of the day and SSH rc files."""

from __future__ import annotations

import re

from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import CheckDefinition, Finding
from pyrsistencesniper.linux.engine import FileTarget
from pyrsistencesniper.linux.ssh_config import (
    SYSTEM_DIRECTORY,
    TOP_BLOCK,
    USER_DIRECTORY,
    Setting,
    first_values,
    read_settings,
)
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin

_HIERARCHICAL_PART = re.compile(r"[a-z0-9_.]+")
_HIERARCHICAL_LAST_PART = re.compile(r"[a-z0-9]+")
_DPKG_CONFFILE_COPY = re.compile(r"[a-z0-9-].*\.dpkg-(?:old|dist|new|tmp)")
_TRADITIONAL_NAME = re.compile(r"[a-z0-9][a-z0-9_-]*")

_SYSTEM_RC = f"{SYSTEM_DIRECTORY}/sshrc"


def _is_hierarchical(name: str) -> bool:
    """Report whether a name is in the LSB hierarchical namespace of run-parts."""
    *parts, last = name.split("-")
    return (
        bool(parts)
        and all(_HIERARCHICAL_PART.fullmatch(part) for part in parts)
        and _HIERARCHICAL_LAST_PART.fullmatch(last) is not None
    )


def _run_parts_takes(name: str) -> bool:
    """Report whether debianutils 5.17 run-parts --lsbsysinit takes this file name."""
    if _is_hierarchical(name):
        return _DPKG_CONFFILE_COPY.fullmatch(name) is None
    return _TRADITIONAL_NAME.fullmatch(name) is not None


def _says_no(setting: Setting) -> bool:
    """Report whether sshd takes a setting's first word for no, upper or lower case."""
    letters = ""
    quote = ""
    for character in setting.argument:
        if character in " \t" and not quote:
            break
        if character == quote:
            quote = ""
        elif character in "\"'" and not quote:
            quote = character
        elif character in "nNoO" and len(letters) < len("no"):
            letters += character
        else:
            return False
    return not quote and letters.lower() == "no"


@register_plugin
class MotdScript(LinuxPlugin):
    """Detects the scripts that build the message of the day."""

    definition = CheckDefinition(
        id="motd_script",
        technique="MOTD Script",
        mitre_id="T1037",
        description=(
            "Each time a user logs in, pam_motd runs as root the executable files "
            "of /etc/update-motd.d whose names run-parts --lsbsysinit accepts."
        ),
        targets=(FileTarget(paths=("/etc/update-motd.d",)),),
    )

    def run(self) -> list[Finding]:
        """Report each file run-parts runs: an executable with a name it takes."""
        return [
            finding
            for finding in super().run()
            if _run_parts_takes(finding.path.rpartition("/")[2])
            and self._type_and_mode_let_run(finding.path)
        ]

    def _type_and_mode_let_run(self, path: str) -> bool:
        """Report whether the known type and mode of a file let run-parts run it."""
        recorded = self.filesystem.metadata(path)
        if recorded is None:
            return self.filesystem.is_file(path) is not False
        if recorded.is_symlink and not recorded.link_target:
            return True
        return recorded.may_be_executable_file


@register_plugin
class SshLoginScript(LinuxPlugin):
    """Detects the rc files sshd runs at every SSH login."""

    definition = CheckDefinition(
        id="ssh_login_script",
        technique="SSH Login Script",
        mitre_id="T1037",
        description=(
            "sshd runs the rc file in an account's .ssh directory at every SSH "
            "login of that account, and /etc/ssh/sshrc where the account has "
            "none or PermitUserRC is set to no."
        ),
        targets=(
            FileTarget(paths=(_SYSTEM_RC,)),
            FileTarget(paths=(f"{USER_DIRECTORY}/rc",), per_user=True),
        ),
    )

    def run(self) -> list[Finding]:
        """Report the rc files sshd runs, an account's own while sshd permits it."""
        findings = super().run()
        system_rc = [finding for finding in findings if finding.path == _SYSTEM_RC]
        if len(system_rc) < len(findings) and not self._user_rc_permitted():
            return system_rc
        return findings

    def _user_rc_permitted(self) -> bool:
        """Report whether sshd_config may give some login PermitUserRC yes."""
        settings = read_settings(
            self.context, f"{SYSTEM_DIRECTORY}/sshd_config", self.definition.id
        )
        if any(failure.check_id == self.definition.id for failure in ledger.failures()):
            return True
        global_setting = first_values(settings).get((TOP_BLOCK, "permituserrc"))
        if global_setting is None or not _says_no(global_setting):
            return True
        return not all(
            _says_no(setting)
            for setting in settings
            if setting.block != TOP_BLOCK and setting.keyword == "permituserrc"
        )
