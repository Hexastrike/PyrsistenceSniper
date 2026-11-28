"""Detection for polkit authorization rule files."""

from __future__ import annotations

from collections.abc import Iterator

from pyrsistencesniper.core.models import CheckDefinition, Finding
from pyrsistencesniper.linux.engine import FileHit, FileTarget, read_targets
from pyrsistencesniper.linux.files import expand
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin

_RULE_DIRECTORIES = (
    "/etc/polkit-1/rules.d",
    "/run/polkit-1/rules.d",
    "/usr/local/share/polkit-1/rules.d",
    "/usr/share/polkit-1/rules.d",
)
_AUTHORIZATION_STORE_PATTERNS = (
    "/etc/polkit-1/localauthority/*",
    "/var/lib/polkit-1/localauthority/*",
)
_ADMIN_IDENTITY_DIRECTORY = "/etc/polkit-1/localauthority.conf.d"


@register_plugin
class PolkitRule(LinuxPlugin):
    """Detects the files that hold polkit authorization rules."""

    definition = CheckDefinition(
        id="polkit_rule",
        technique="Polkit Rule File",
        mitre_id="T1548",
        description=(
            "polkit reads this file to decide which accounts may perform "
            "privileged actions such as managing services, and with or without "
            "a password."
        ),
    )

    def run(self) -> list[Finding]:
        """Report each file polkit reads rules from, under its first name."""
        first_hits: dict[str, FileHit] = {}
        for hit in self._rule_files():
            first_hits.setdefault(self.filesystem.real_path(hit.path), hit)
        return [self._hit_finding(hit) for hit in first_hits.values()]

    def _rule_files(self) -> Iterator[FileHit]:
        """Yield the files of each polkit folder that end in the suffix read there."""
        rule_folders = (
            (_RULE_DIRECTORIES, ".rules"),
            (self._authorization_stores(), ".pkla"),
            ((_ADMIN_IDENTITY_DIRECTORY,), ".conf"),
        )
        for directories, suffix in rule_folders:
            for hit in read_targets((FileTarget(paths=directories),), self.context):
                if hit.path.endswith(suffix):
                    yield hit

    def _authorization_stores(self) -> tuple[str, ...]:
        """Return the folders in the local authority roots, each a .pkla store."""
        return tuple(
            folder
            for pattern in _AUTHORIZATION_STORE_PATTERNS
            for folder in expand(self.filesystem, pattern)
            if self.filesystem.is_dir(folder)
        )
