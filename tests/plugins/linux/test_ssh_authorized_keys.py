"""Tests for the SSH authorized keys check (T1098.004)."""

from __future__ import annotations

import base64
from pathlib import Path

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.linux.T1098.ssh_authorized_keys import SshAuthorizedKeys

from .conftest import linux_context

_BLOB = base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519" + bytes(36)).decode("ascii")


def test_each_key_of_each_account_is_a_row(tmp_path: Path) -> None:
    """Keys are reported per account, root's as root access and a user's as user."""
    context = linux_context(
        tmp_path,
        {
            "root/.ssh/authorized_keys": f"ssh-ed25519 {_BLOB} admin@jump\n",
            "home/alice/.ssh/authorized_keys": f"ssh-ed25519 {_BLOB} alice@laptop\n",
            "home/alice/.ssh/authorized_keys2": f"ssh-ed25519 {_BLOB} legacy\n",
        },
    )

    findings = SshAuthorizedKeys(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        ("/root/.ssh/authorized_keys", AccessLevel.ROOT),
        ("/home/alice/.ssh/authorized_keys", AccessLevel.USER),
        ("/home/alice/.ssh/authorized_keys2", AccessLevel.USER),
    ]
    assert findings[0].value.startswith("ssh-ed25519 SHA256:")
    assert findings[0].value.endswith("admin@jump")


def test_forced_command_is_what_resolution_inspects(tmp_path: Path) -> None:
    """A command= option is a command line: its program is resolved, its shell named."""
    line = f'command="/bin/sh /usr/local/bin/hook -x",no-pty ssh-ed25519 {_BLOB} p\n'
    context = linux_context(
        tmp_path,
        {
            "home/alice/.ssh/authorized_keys": line,
            "bin/sh": "elf",
            "usr/local/bin/hook": "#!/bin/sh\n",
        },
    )

    (finding,) = SshAuthorizedKeys(context).run()
    resolved = context.resolve(finding)

    assert finding.command == "/bin/sh /usr/local/bin/hook -x"
    assert 'command="/bin/sh /usr/local/bin/hook -x"' in finding.value
    assert (resolved.exists, resolved.launcher) == (True, "/bin/sh")


def test_key_without_a_command_is_not_resolved_as_a_program(tmp_path: Path) -> None:
    """A plain key executes nothing, so no file columns are filled for it."""
    line = f"ssh-ed25519 {_BLOB} alice@laptop\n"
    context = linux_context(
        tmp_path,
        {"home/alice/.ssh/authorized_keys": line, "bin/sh": "elf"},
    )

    (finding,) = SshAuthorizedKeys(context).run()
    resolved = context.resolve(finding)

    assert finding.command == ""
    assert (resolved.exists, resolved.is_in_os_directory) == (None, None)
    assert resolved.triage_notes == ""


def test_account_without_keys_yields_nothing(tmp_path: Path) -> None:
    """No key file, or one holding only comments, yields no finding."""
    context = linux_context(
        tmp_path, {"home/alice/.ssh/authorized_keys": "# no keys yet\n"}
    )

    assert SshAuthorizedKeys(context).run() == []
