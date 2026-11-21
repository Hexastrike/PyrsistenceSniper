"""Detection for SSH authorized keys."""

from __future__ import annotations

from pyrsistencesniper.core.models import CheckDefinition, FileWriteTime, Finding
from pyrsistencesniper.linux.engine import access_for
from pyrsistencesniper.plugins import register_plugin
from pyrsistencesniper.plugins.linux.base import LinuxPlugin
from pyrsistencesniper.posix.ssh import parse_authorized_keys

# OpenSSH reads both files by default; the second is a legacy name few
# administrators remember to check.
_KEY_FILES = (".ssh/authorized_keys", ".ssh/authorized_keys2")
_MAX_KEY_FILE_BYTES = 4 << 20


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
        """Report every key of every account, with the command it forces if any."""
        # The value shown is the key. The forced command is what a login runs,
        # and without one nothing is executed.
        findings: list[Finding] = []
        for account in self.context.user_homes:
            for relative in _KEY_FILES:
                key_file = f"{account.home.rstrip('/')}/{relative}"
                text = self._read_text(key_file, _MAX_KEY_FILE_BYTES)
                findings.extend(
                    self.make_finding(
                        path=key_file,
                        value=key.summary,
                        access=access_for(account),
                        command=key.forced_command,
                        time_evidence=(FileWriteTime(path=key_file),),
                    )
                    for key in parse_authorized_keys(text)
                )
        return findings
