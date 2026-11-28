"""Tests for the SSH authorized keys check (T1098.004)."""

from __future__ import annotations

import base64
from pathlib import Path

import pytest
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.linux.T1098.ssh_authorized_keys import SshAuthorizedKeys

from .conftest import ACCOUNTS, linux_context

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


def test_key_without_a_command_leaves_the_file_columns_empty(tmp_path: Path) -> None:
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


def test_home_at_the_root_directory_keeps_its_key_file_below_the_root(
    tmp_path: Path,
) -> None:
    """systemd-coredump has / for its home, so its key file is /.ssh/authorized_keys."""
    accounts = ACCOUNTS + "systemd-coredump:x:999:999::/:/usr/sbin/nologin\n"
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": accounts,
            ".ssh/authorized_keys": f"ssh-ed25519 {_BLOB} planted\n",
        },
    )

    findings = SshAuthorizedKeys(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        ("/.ssh/authorized_keys", AccessLevel.USER)
    ]


@pytest.mark.parametrize(
    "accounts",
    [
        pytest.param(
            "x:x:1000:1000::/root:/bin/sh\nroot:x:0:0:root:/root:/bin/bash\n",
            id="user_first",
        ),
        pytest.param(
            "root:x:0:0:root:/root:/bin/bash\nx:x:1000:1000::/root:/bin/sh\n",
            id="superuser_first",
        ),
    ],
)
def test_key_in_a_home_root_shares_grants_root(tmp_path: Path, accounts: str) -> None:
    """sshd logs root in with a key of /root, whichever account lists /root first."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": accounts,
            "root/.ssh/authorized_keys": f"ssh-ed25519 {_BLOB} planted\n",
        },
    )

    findings = SshAuthorizedKeys(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        ("/root/.ssh/authorized_keys", AccessLevel.ROOT)
    ]
