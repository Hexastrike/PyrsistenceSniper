"""Detection for the rules that let an account run commands as another user."""

from __future__ import annotations

from collections.abc import Iterator

from pyrsistencesniper.core.models import (
    AccessLevel,
    CheckDefinition,
    FileWriteTime,
    Finding,
)
from pyrsistencesniper.linux.sudoers import read_sudoers
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin

_DOAS_CONF = "/etc/doas.conf"
_DOAS_DROP_IN_DIRECTORY = "/etc/doas.d"
_MAX_DOAS_FILE_BYTES = 1 << 20


def _policy_finding(check: LinuxPlugin, path: str, statement: str) -> Finding:
    """Build the root finding of a policy statement, which starts no program."""
    return check.make_finding(
        path=path,
        value=statement,
        access=AccessLevel.ROOT,
        command="",
        time_evidence=(FileWriteTime(path=path),),
    )


def _doas_statement_words(text: str) -> Iterator[list[str]]:
    """Yield the words of each doas statement, continued lines joined."""
    words: list[str] = []
    word: list[str] = []
    escaped = quoted = commented = False
    for character in text:
        ends_line = character == "\n"
        blank = character in " \t"
        if ends_line and escaped:
            word.pop()
            escaped = False
            continue
        if ends_line or (blank and (commented or not (escaped or quoted))):
            if word:
                words.append("".join(word))
                word = []
            if ends_line:
                yield words
                words = []
                quoted = commented = False
            continue
        word.append(character)
        if commented:
            continue
        if escaped:
            escaped = False
        elif character == "\\":
            escaped = True
        elif character == '"':
            quoted = not quoted
        elif character == "#" and not quoted:
            commented = True
    if word:
        words.append("".join(word))
    yield words


def _doas_rules(text: str) -> list[str]:
    """Return the distinct rules of a doas file, its words parted by one space."""
    rules: dict[str, None] = {}
    for words in _doas_statement_words(text):
        rule = " ".join(words)
        if rule and not rule.startswith("#"):
            rules.setdefault(rule)
    return list(rules)


@register_plugin
class SudoersRule(LinuxPlugin):
    """Detects the statements of the sudoers policy."""

    definition = CheckDefinition(
        id="sudoers_rule",
        technique="Sudoers Rule",
        mitre_id="T1548.003",
        description=(
            "Each statement of a sudoers policy file and of the files it "
            "includes decides who may run which commands as another user, with "
            "which password and environment."
        ),
    )

    def run(self) -> list[Finding]:
        """Report every rule, alias and Defaults line of the policy in force."""
        return [
            _policy_finding(self, path, statement)
            for path, statement in read_sudoers(self.context, self.definition.id)
        ]


@register_plugin
class DoasRule(LinuxPlugin):
    """Detects the rules of the doas policy."""

    definition = CheckDefinition(
        id="doas_rule",
        technique="Doas Rule",
        mitre_id="T1548.003",
        description=(
            "Each rule of the doas configuration permits or denies an account "
            "running commands as another user, root by default."
        ),
    )

    def run(self) -> list[Finding]:
        """Report every rule of doas.conf and of the .conf files in doas.d."""
        return [
            _policy_finding(self, path, rule)
            for path in (_DOAS_CONF, *self._drop_in_files())
            for rule in _doas_rules(self._read_text(path, _MAX_DOAS_FILE_BYTES))
        ]

    def _drop_in_files(self) -> list[str]:
        """Return the .conf files of doas.d, none when doas.d is a link or a file."""
        if self.filesystem.link_target(_DOAS_DROP_IN_DIRECTORY):
            return []
        return [
            f"{_DOAS_DROP_IN_DIRECTORY}/{name}"
            for name in self.filesystem.list_names(_DOAS_DROP_IN_DIRECTORY)
            if name.endswith(".conf")
        ]
