"""Detection for the keys in the authorized_keys files sshd reads by default."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition, FileWriteTime, Finding
from pyrsistencesniper.linux.engine import access_for
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin
from pyrsistencesniper.posix.passwd import Account
from pyrsistencesniper.posix.ssh import parse_authorized_keys

DEFAULT_KEY_FILES = (".ssh/authorized_keys", ".ssh/authorized_keys2")
MAX_KEY_FILE_BYTES = 4 << 20


def default_key_files(account: Account) -> list[str]:
    """Return the key files sshd reads by default for an account, below its home."""
    home = account.home.rstrip("/")
    return [f"{home}/{relative}" for relative in DEFAULT_KEY_FILES]


def key_findings(
    check: LinuxPlugin, key_file: str, text: str, account: Account
) -> list[Finding]:
    """Return a finding for each key a key file's text lets log in as an account."""
    access = access_for(account)
    return [
        check.make_finding(
            path=key_file,
            value=key.summary,
            access=access,
            command=key.forced_command,
            time_evidence=(FileWriteTime(path=key_file),),
        )
        for key in parse_authorized_keys(text)
    ]


@register_plugin
class SshAuthorizedKeys(LinuxPlugin):
    """Detects the keys allowed to log in to each account."""

    definition = CheckDefinition(
        id="ssh_authorized_keys",
        technique="SSH Authorized Keys",
        mitre_id="T1098.004",
        description=(
            "A key in an account's authorized_keys file logs in as that account "
            "without its password, and a command= option runs on every such login."
        ),
    )

    def run(self) -> list[Finding]:
        """Report each key of every home's default key files and its forced command."""
        findings: list[Finding] = []
        for account in self.context.user_homes:
            for key_file in default_key_files(account):
                text = self._read_text(key_file, MAX_KEY_FILE_BYTES)
                findings.extend(key_findings(self, key_file, text, account))
        return findings
