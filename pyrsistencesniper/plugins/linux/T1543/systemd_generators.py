"""Detection for systemd generators."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition, Finding
from pyrsistencesniper.linux.engine import FileTarget, read_targets
from pyrsistencesniper.linux.systemd import is_hidden_or_backup
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin

_GENERATOR_KINDS = (
    "system-generators",
    "user-generators",
    "system-environment-generators",
    "user-environment-generators",
)
_PARENTS_BY_PRIORITY = (
    "/run/systemd",
    "/etc/systemd",
    "/usr/local/lib/systemd",
    "/usr/lib/systemd",
    "/lib/systemd",
)
_GENERATOR_DIRECTORIES = tuple(
    f"{parent}/{kind}" for kind in _GENERATOR_KINDS for parent in _PARENTS_BY_PRIORITY
)


@register_plugin
class SystemdGenerator(LinuxPlugin):
    """Detects the generator programs systemd runs before it loads units."""

    definition = CheckDefinition(
        id="systemd_generator",
        technique="Systemd Generator",
        mitre_id="T1543.002",
        description=(
            "systemd runs this generator early at boot and at each reload, as "
            "root for the system manager and as the account for a user manager."
        ),
        targets=(FileTarget(paths=_GENERATOR_DIRECTORIES),),
    )

    def run(self) -> list[Finding]:
        """Report each generator in force, leaving out the ones switched off."""
        findings: list[Finding] = []
        taken: set[tuple[str, str]] = set()
        for hit in read_targets(self.definition.targets, self.context):
            directory, _, name = hit.path.rpartition("/")
            if directory not in _GENERATOR_DIRECTORIES or is_hidden_or_backup(name):
                continue
            generator = (directory.rpartition("/")[2], name)
            if generator in taken:
                continue
            if self._is_mask(hit.path):
                taken.add(generator)
            elif self._is_run(hit.path):
                taken.add(generator)
                findings.append(self._hit_finding(hit))
        return findings

    def _is_mask(self, path: str) -> bool:
        """Report whether an entry is a mask: a character device or an empty file."""
        real = self.filesystem.real_path(path)
        if real == "/dev/null":
            return True
        recorded = self.filesystem.metadata(path)
        if recorded is None:
            return self.filesystem.size(real) == 0
        if recorded.permissions.startswith("c"):
            return True
        return recorded.is_regular_file and recorded.size == 0

    def _is_run(self, path: str) -> bool:
        """Report whether systemd runs an entry, as far as the image can tell."""
        recorded = self.filesystem.metadata(path)
        if recorded is not None:
            return recorded.may_be_executable_file
        return self.filesystem.is_file(path) is not False
