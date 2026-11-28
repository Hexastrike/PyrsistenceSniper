"""Tests for the SSH daemon and SSH client command checks (T1546)."""

from __future__ import annotations

import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.linux.context import LinuxContext
from pyrsistencesniper.linux.ssh_config import words
from pyrsistencesniper.plugins.linux.base import LinuxPlugin
from pyrsistencesniper.plugins.linux.T1546 import ssh_commands
from pyrsistencesniper.plugins.linux.T1546.ssh_commands import (
    SshClientCommand,
    SshdConfigCommand,
)

from .conftest import ACCOUNTS, linux_context
from .trees import linked_context

_DAEMON_FILE = "etc/ssh/sshd_config"
_CLIENT_FILE = "etc/ssh/ssh_config"
_USER_FILE = "home/alice/.ssh/config"
_ACCOUNTS_FILE = "etc/passwd"
_MAX_CONFIG_BYTES = 1 << 20
_MAX_BLOCK_CHARS_SHOWN = 255

_MATCH_BLOCKS = """\
AuthorizedKeysCommandUser nobody
Match User bob
    ForceCommand /opt/agent/bob.sh
    AuthorizedKeysCommand /opt/agent/bob-keys %u
    AuthorizedKeysCommandUser root
Match Group staff
    AuthorizedKeysCommand /opt/agent/staff-keys %u
"""
_BOB_KEYS_COMMAND = "Match User bob\n    AuthorizedKeysCommand /opt/keys %u\n"
_BLOCKS_PAST_THE_BUDGET = 40


class _WalkCountingPieces(list[str]):
    """Pieces of a name that count every walk over them."""

    walks = 0

    def __iter__(self) -> Iterator[str]:
        """Count one walk and walk the pieces."""
        self.walks += 1
        return super().__iter__()


def _recorded_reads(
    context: LinuxContext, monkeypatch: pytest.MonkeyPatch
) -> list[str]:
    """Return the list of files besides the account list the check reads from now on."""
    opened: list[str] = []
    read_bytes = context.filesystem.read_bytes

    def recording(image_path: str, limit: int) -> bytes | None:
        """Note a file besides the account list and read it as the filesystem does."""
        if image_path != f"/{_ACCOUNTS_FILE}":
            opened.append(image_path)
        return read_bytes(image_path, limit)

    monkeypatch.setattr(context.filesystem, "read_bytes", recording)
    return opened


def test_daemon_command_keywords_are_rows_labelled_with_the_keyword(
    tmp_path: Path,
) -> None:
    """Each command sshd is set to run is a row labelled with its keyword."""
    config = """\
# Managed by the administrator
Port 22
ForceCommand /usr/local/bin/gate --log
AuthorizedKeysCommand /usr/local/bin/keys %u
AuthorizedKeysCommandUser nobody
AuthorizedPrincipalsCommand /usr/local/bin/principals %u
AuthorizedPrincipalsCommandUser root
"""
    context = linux_context(tmp_path, {_DAEMON_FILE: config})

    findings = SshdConfigCommand(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (
            "/etc/ssh/sshd_config [ForceCommand]",
            "/usr/local/bin/gate --log",
            AccessLevel.ROOT,
        ),
        (
            "/etc/ssh/sshd_config [AuthorizedKeysCommand]",
            "/usr/local/bin/keys %u",
            AccessLevel.USER,
        ),
        (
            "/etc/ssh/sshd_config [AuthorizedPrincipalsCommand]",
            "/usr/local/bin/principals %u",
            AccessLevel.ROOT,
        ),
    ]


@pytest.mark.parametrize(
    "line",
    [
        pytest.param("FORCECOMMAND /opt/agent/gate", id="upper_case"),
        pytest.param("forcecommand /opt/agent/gate", id="lower_case"),
        pytest.param("ForceCommand=/opt/agent/gate", id="equals_sign"),
    ],
)
def test_daemon_keyword_is_read_in_every_spelling_sshd_accepts(
    tmp_path: Path, line: str
) -> None:
    """A keyword in any letter case, or joined to its value by =, is the same row."""
    context = linux_context(tmp_path, {_DAEMON_FILE: line + "\n"})

    findings = SshdConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/ssh/sshd_config [ForceCommand]", "/opt/agent/gate")
    ]


def test_forced_command_keeps_the_equals_sign_sshd_keeps(tmp_path: Path) -> None:
    """sshd skips one equals sign after the keyword and runs the rest as written."""
    context = linux_context(tmp_path, {_DAEMON_FILE: "ForceCommand ==/opt/gate\n"})

    findings = SshdConfigCommand(context).run()

    assert [finding.value for finding in findings] == ["=/opt/gate"]


@pytest.mark.parametrize(
    ("line", "row"),
    [
        pytest.param(
            "Subsystem\tsftp\t/usr/lib/openssh/sftp-server",
            ("/etc/ssh/sshd_config [Subsystem sftp]", "/usr/lib/openssh/sftp-server"),
            id="plain_name",
        ),
        pytest.param(
            'Subsystem "my sftp" /opt/x --all',
            ("/etc/ssh/sshd_config [Subsystem my sftp]", "/opt/x --all"),
            id="quoted_name",
        ),
    ],
)
def test_subsystem_row_names_the_subsystem_and_holds_its_program(
    tmp_path: Path, line: str, row: tuple[str, str]
) -> None:
    """The first word of a Subsystem line names it and the rest is its command."""
    context = linux_context(tmp_path, {_DAEMON_FILE: line + "\n"})

    findings = SshdConfigCommand(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (*row, AccessLevel.ROOT)
    ]


@pytest.mark.parametrize(
    ("line", "value"),
    [
        pytest.param(
            "Subsystem backup \v/opt/backup", "\v/opt/backup", id="vertical_tab"
        ),
        pytest.param(
            "Subsystem backup /opt/backup\t--all",
            "/opt/backup --all",
            id="tab_inside_the_command",
        ),
        pytest.param(
            "Subsystem backup /opt/a\t-b  c # trailing",
            "/opt/a -b c",
            id="blanks_inside_and_a_comment",
        ),
        pytest.param(
            "Subsystem backup '/opt/my prog' --all",
            '"/opt/my prog" --all',
            id="word_holding_a_space",
        ),
        pytest.param(
            'Subsystem backup /opt/q "it\'s" a\\\\b',
            "/opt/q it\\'s a\\\\b",
            id="quote_and_backslash",
        ),
        pytest.param(
            'Subsystem backup /opt/a ""', "/opt/a", id="empty_word_at_the_end"
        ),
    ],
)
def test_subsystem_command_is_the_one_sshd_assembles_from_its_words(
    tmp_path: Path, line: str, value: str
) -> None:
    """The command is the words after the name, joined and quoted as sshd -G prints."""
    context = linux_context(tmp_path, {_DAEMON_FILE: line + "\n"})

    findings = SshdConfigCommand(context).run()

    assert [finding.value for finding in findings] == [value]


@pytest.mark.parametrize(
    "line",
    [
        pytest.param("Subsystem backup", id="name_alone"),
        pytest.param('Subsystem backup "" /opt/a', id="empty_command_word"),
    ],
)
def test_subsystem_without_a_command_word_yields_no_row(
    tmp_path: Path, line: str
) -> None:
    """sshd stops at a Subsystem whose command word is missing or empty: no row."""
    context = linux_context(tmp_path, {_DAEMON_FILE: line + "\n"})

    assert SshdConfigCommand(context).run() == []


@pytest.mark.parametrize(
    ("check", "config_file", "line"),
    [
        pytest.param(
            SshdConfigCommand,
            _DAEMON_FILE,
            "Subsystem sftp internal-sftp",
            id="internal_sftp_subsystem",
        ),
        pytest.param(
            SshdConfigCommand,
            _DAEMON_FILE,
            "ForceCommand internal-sftp -d /srv",
            id="internal_sftp_forced",
        ),
        pytest.param(
            SshdConfigCommand,
            _DAEMON_FILE,
            "AuthorizedKeysCommand none",
            id="keys_command_none",
        ),
        pytest.param(
            SshClientCommand,
            _CLIENT_FILE,
            "ProxyCommand none",
            id="proxy_command_none",
        ),
    ],
)
def test_argument_that_starts_no_program_yields_nothing(
    tmp_path: Path, check: type[LinuxPlugin], config_file: str, line: str
) -> None:
    """internal-sftp runs inside sshd and none switches a keyword off: no row."""
    context = linux_context(tmp_path, {config_file: line + "\n"})

    assert check(context).run() == []


def test_keyword_below_a_match_line_names_the_block(tmp_path: Path) -> None:
    """A command set inside a Match block carries the Match line in its label."""
    context = linux_context(tmp_path, {_DAEMON_FILE: _MATCH_BLOCKS})

    paths = [finding.path for finding in SshdConfigCommand(context).run()]

    assert paths == [
        "/etc/ssh/sshd_config [ForceCommand, Match User bob]",
        "/etc/ssh/sshd_config [AuthorizedKeysCommand, Match User bob]",
        "/etc/ssh/sshd_config [AuthorizedKeysCommand, Match Group staff]",
    ]


@pytest.mark.parametrize(
    ("user_line", "access"),
    [
        pytest.param("AuthorizedKeysCommandUser root\n", AccessLevel.ROOT, id="root"),
        pytest.param(
            "AuthorizedKeysCommandUser nobody\n", AccessLevel.USER, id="nobody"
        ),
    ],
)
def test_lookup_command_runs_as_the_account_named_for_it(
    tmp_path: Path, user_line: str, access: AccessLevel
) -> None:
    """A lookup command takes its user's level, and ForceCommand counts as root."""
    config = (
        "ForceCommand /opt/agent/gate\n"
        "AuthorizedKeysCommand /opt/agent/keys %u\n" + user_line
    )
    context = linux_context(tmp_path, {_DAEMON_FILE: config})

    findings = SshdConfigCommand(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/opt/agent/gate", AccessLevel.ROOT),
        ("/opt/agent/keys %u", access),
    ]


@pytest.mark.parametrize(
    "config",
    [
        pytest.param("AuthorizedKeysCommand /opt/keys %u\n", id="keys_command"),
        pytest.param("AuthorizedPrincipalsCommand /opt/p %u\n", id="principals"),
        pytest.param(_BOB_KEYS_COMMAND, id="in_a_match_block"),
        pytest.param(
            "AuthorizedKeysCommand /opt/keys %u\n"
            "AuthorizedPrincipalsCommandUser root\n",
            id="user_of_the_other_command",
        ),
        pytest.param(
            "AuthorizedKeysCommand /opt/keys %u\n"
            "Match User bob\n    AuthorizedKeysCommandUser root\n",
            id="top_level_command_with_its_user_in_a_match_block",
        ),
        pytest.param(
            "Match all\n    AuthorizedKeysCommand /opt/keys %u\n"
            "Match User bob\n    AuthorizedKeysCommandUser root\n",
            id="match_all_command_with_its_user_in_a_match_block",
        ),
    ],
)
def test_lookup_command_without_any_user_setting_yields_no_row(
    tmp_path: Path, config: str
) -> None:
    """A lookup command that no user line in force covers yields no row."""
    context = linux_context(tmp_path, {_DAEMON_FILE: config})

    assert SshdConfigCommand(context).run() == []


@pytest.mark.parametrize(
    ("config", "rows"),
    [
        pytest.param(
            _BOB_KEYS_COMMAND + "Match all\n    AuthorizedKeysCommandUser root\n",
            [("/opt/keys %u", AccessLevel.ROOT)],
            id="match_all",
        ),
        pytest.param(
            "AuthorizedKeysCommand /opt/keys %u\n"
            "Match all\n    AuthorizedKeysCommandUser root\n",
            [("/opt/keys %u", AccessLevel.ROOT)],
            id="top_level_command",
        ),
        pytest.param(
            _BOB_KEYS_COMMAND
            + "Match Group staff\n    AuthorizedKeysCommandUser nobody\n"
            "Match Group wheel\n    AuthorizedKeysCommandUser root\n",
            [("/opt/keys %u", AccessLevel.ROOT)],
            id="superuser_second",
        ),
        pytest.param(
            _BOB_KEYS_COMMAND
            + "Match Group wheel\n    AuthorizedKeysCommandUser root\n"
            "Match Group staff\n    AuthorizedKeysCommandUser nobody\n",
            [("/opt/keys %u", AccessLevel.ROOT)],
            id="superuser_first",
        ),
        pytest.param(
            _BOB_KEYS_COMMAND
            + "Match Group staff\n    AuthorizedKeysCommandUser nobody\n",
            [("/opt/keys %u", AccessLevel.USER)],
            id="ordinary_account",
        ),
        pytest.param(
            _BOB_KEYS_COMMAND
            + "Match Group staff\n    AuthorizedKeysCommandUser x%k\n",
            [],
            id="word_sshd_refuses",
        ),
    ],
)
def test_lookup_command_without_a_user_of_its_own_takes_the_highest_other_block(
    tmp_path: Path, config: str, rows: list[tuple[str, AccessLevel]]
) -> None:
    """With no user in its block or at the top, any block naming one may apply too."""
    context = linux_context(tmp_path, {_DAEMON_FILE: config})

    findings = SshdConfigCommand(context).run()

    assert [(f.value, f.access_gained) for f in findings] == rows


@pytest.mark.parametrize(
    ("config", "rows"),
    [
        pytest.param(
            "AuthorizedKeysCommand /bin/true\nAuthorizedKeysCommandUser nobody\n"
            "Match User psvlogin\n    AuthorizedKeysCommandUser root\n",
            [("/bin/true", AccessLevel.ROOT)],
            id="match_block_ahead_of_the_top_level",
        ),
        pytest.param(
            "Match User psv*\n    AuthorizedKeysCommandUser root\n"
            "Match User psvlogin\n    AuthorizedKeysCommand /bin/true\n"
            "    AuthorizedKeysCommandUser nobody\n",
            [("/bin/true", AccessLevel.ROOT)],
            id="earlier_block_ahead_of_the_own_one",
        ),
        pytest.param(
            "AuthorizedKeysCommandUser root\n"
            "Match all\n    AuthorizedKeysCommandUser nobody\n"
            "Match User psvlogin\n    AuthorizedKeysCommand /bin/true\n",
            [("/bin/true", AccessLevel.USER)],
            id="match_all_ahead_of_the_top_level",
        ),
        pytest.param(
            "Match all\n    AuthorizedKeysCommandUser nobody\n"
            "Match User psvlogin\n    AuthorizedKeysCommand /bin/true\n"
            "Match User psv*\n    AuthorizedKeysCommandUser root\n",
            [("/bin/true", AccessLevel.USER)],
            id="match_all_ahead_of_a_later_block",
        ),
        pytest.param(
            "Match all\n    AuthorizedKeysCommandUser nobody\n"
            "Match User psvlogin\n    AuthorizedKeysCommand /bin/true\n"
            "    AuthorizedKeysCommandUser root\n",
            [("/bin/true", AccessLevel.USER)],
            id="match_all_ahead_of_the_own_block",
        ),
        pytest.param(
            "Match User psv*\n    AuthorizedKeysCommand /bin/false\n"
            "    AuthorizedKeysCommandUser root\n"
            "Match User psvlogin\n    AuthorizedKeysCommand /bin/true\n"
            "    AuthorizedKeysCommandUser nobody\n",
            [("/bin/false", AccessLevel.ROOT), ("/bin/true", AccessLevel.USER)],
            id="earlier_block_running_its_own_command",
        ),
        pytest.param(
            "AuthorizedKeysCommand /bin/true\nAuthorizedKeysCommandUser x%k\n"
            "Match User psvlogin\n    AuthorizedKeysCommandUser root\n",
            [("/bin/true", AccessLevel.ROOT)],
            id="refused_top_level_user_beside_a_block_of_root",
        ),
        pytest.param(
            "AuthorizedKeysCommand /bin/true\nAuthorizedKeysCommandUser x%k\n"
            "Match User psvlogin\n    AuthorizedKeysCommandUser nobody\n",
            [("/bin/true", AccessLevel.USER)],
            id="refused_top_level_user_beside_an_ordinary_block",
        ),
        pytest.param(
            "Match User psv*\n    AuthorizedKeysCommandUser nobody\n"
            "Match User psvlogin\n    AuthorizedKeysCommand /bin/true\n"
            "    AuthorizedKeysCommandUser x%k\n",
            [("/bin/true", AccessLevel.USER)],
            id="refused_own_user_after_an_ordinary_block",
        ),
        pytest.param(
            "AuthorizedKeysCommand none\n"
            "Match all\n    AuthorizedKeysCommand /bin/true\n"
            "Match User psvlogin\n    AuthorizedKeysCommandUser root\n",
            [("/bin/true", AccessLevel.ROOT)],
            id="match_all_command_while_none_holds_at_start",
        ),
        pytest.param(
            "Match User psvlogin\n    AuthorizedKeysCommand /bin/true\n"
            "Match all\n    AuthorizedKeysCommandUser nobody\n"
            "Match User psvlogin\n    AuthorizedKeysCommandUser root\n",
            [("/bin/true", AccessLevel.USER)],
            id="repeated_block_read_after_match_all",
        ),
    ],
)
def test_lookup_command_runs_as_the_user_of_the_first_block_a_login_takes(
    tmp_path: Path, config: str, rows: list[tuple[str, AccessLevel]]
) -> None:
    """The first applying Match line that names a user wins, then the top level."""
    context = linux_context(tmp_path, {_DAEMON_FILE: config})

    findings = SshdConfigCommand(context).run()

    assert [(f.value, f.access_gained) for f in findings] == rows


@pytest.mark.parametrize(
    ("config", "rows"),
    [
        pytest.param(
            "AuthorizedKeysCommand /bin/false\nAuthorizedKeysCommandUser nobody\n"
            "Match all\n    AuthorizedKeysCommand /bin/true\n",
            [("/etc/ssh/sshd_config [AuthorizedKeysCommand, Match all]", "/bin/true")],
            id="top_level_lookup_command",
        ),
        pytest.param(
            "Match all\n    ForceCommand /opt/all\n"
            "Match User bob\n    ForceCommand /opt/bob\n",
            [("/etc/ssh/sshd_config [ForceCommand, Match all]", "/opt/all")],
            id="later_block",
        ),
        pytest.param(
            "ForceCommand /opt/top\nMatch all\n    ForceCommand none\n",
            [],
            id="switched_off_by_match_all",
        ),
        pytest.param(
            "Match User bob\n    ForceCommand /opt/bob\n"
            "Match all\n    ForceCommand /opt/all\n",
            [
                ("/etc/ssh/sshd_config [ForceCommand, Match User bob]", "/opt/bob"),
                ("/etc/ssh/sshd_config [ForceCommand, Match all]", "/opt/all"),
            ],
            id="earlier_block_kept",
        ),
        pytest.param(
            "Match User bob\n    Compression no\n"
            "Match all\n    ForceCommand /opt/all\n"
            "Match User bob\n    ForceCommand /opt/bob\n",
            [("/etc/ssh/sshd_config [ForceCommand, Match all]", "/opt/all")],
            id="repeated_block_read_after_match_all",
        ),
        pytest.param(
            "Subsystem sftp /opt/top\nSubsystem backup /opt/backup\n"
            "Match all\n    Subsystem sftp /opt/all\n",
            [
                ("/etc/ssh/sshd_config [Subsystem backup]", "/opt/backup"),
                ("/etc/ssh/sshd_config [Subsystem sftp, Match all]", "/opt/all"),
            ],
            id="subsystem_of_the_same_name",
        ),
    ],
)
def test_daemon_command_an_earlier_match_all_sets_yields_no_row(
    tmp_path: Path, config: str, rows: list[tuple[str, str]]
) -> None:
    """A Match all value replaces the top level's and a later block's at every login."""
    context = linux_context(tmp_path, {_DAEMON_FILE: config})

    findings = SshdConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == rows


@pytest.mark.parametrize(
    ("files", "rows"),
    [
        pytest.param(
            {
                _DAEMON_FILE: "SshdSessionPath /opt/top\nMatch all\n"
                "    SshdSessionPath /opt/all\n"
            },
            [("/etc/ssh/sshd_config [SshdSessionPath]", "/opt/top")],
            id="top_level_then_match_all",
        ),
        pytest.param(
            {
                _DAEMON_FILE: "Include /etc/ssh/inc.conf\nSshdSessionPath /opt/top\n",
                "etc/ssh/inc.conf": "Match all\nSshdSessionPath /opt/included\n",
            },
            [("/etc/ssh/inc.conf [SshdSessionPath, Match all]", "/opt/included")],
            id="included_match_all_then_top_level",
        ),
        pytest.param(
            {
                _DAEMON_FILE: "Match all\n    SshdAuthPath /opt/one\n"
                "Match all # again\n    SshdAuthPath /opt/two\n"
            },
            [("/etc/ssh/sshd_config [SshdAuthPath, Match all]", "/opt/one")],
            id="two_match_all_blocks",
        ),
    ],
)
def test_first_program_path_sshd_reads_at_start_is_the_one_row(
    tmp_path: Path, files: dict[str, str], rows: list[tuple[str, str]]
) -> None:
    """sshd keeps the first program path it reads across the top level and Match all."""
    context = linux_context(tmp_path, files)

    findings = SshdConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == rows


@pytest.mark.parametrize(
    "line",
    [
        pytest.param("AuthorizedKeysCommand bin/keys %u", id="relative"),
        pytest.param('AuthorizedKeysCommand "/opt/keys" %u', id="quoted"),
        pytest.param("AuthorizedKeysCommand ==/opt/keys", id="equals_signs"),
        pytest.param("AuthorizedPrincipalsCommand opt/principals", id="principals"),
    ],
)
def test_lookup_command_sshd_refuses_for_its_path_yields_no_row(
    tmp_path: Path, line: str
) -> None:
    """sshd refuses a lookup command whose first character is other than a slash."""
    config = (
        f"{line}\nAuthorizedKeysCommandUser root\n"
        "AuthorizedPrincipalsCommandUser root\n"
    )
    context = linux_context(tmp_path, {_DAEMON_FILE: config})

    assert SshdConfigCommand(context).run() == []


def test_account_named_in_the_same_block_comes_before_the_file_wide_one(
    tmp_path: Path,
) -> None:
    """A lookup command takes the account of its own block, else the file-wide one."""
    context = linux_context(tmp_path, {_DAEMON_FILE: _MATCH_BLOCKS})

    findings = SshdConfigCommand(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/opt/agent/bob.sh", AccessLevel.ROOT),
        ("/opt/agent/bob-keys %u", AccessLevel.ROOT),
        ("/opt/agent/staff-keys %u", AccessLevel.USER),
    ]


def test_setting_of_an_included_file_is_reported_under_that_file(
    tmp_path: Path,
) -> None:
    """A command set in a drop-in sshd_config includes is reported at the drop-in."""
    context = linux_context(
        tmp_path,
        {
            _DAEMON_FILE: "Include /etc/ssh/sshd_config.d/*.conf\n",
            "etc/ssh/sshd_config.d/50-agent.conf": "ForceCommand /opt/agent/gate\n",
        },
    )

    findings = SshdConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/ssh/sshd_config.d/50-agent.conf [ForceCommand]", "/opt/agent/gate")
    ]


def test_client_command_keywords_are_rows_naming_their_host_block(
    tmp_path: Path,
) -> None:
    """ProxyCommand, LocalCommand and KnownHostsCommand rows carry their Host line."""
    config = """\
Host *
    ProxyCommand /usr/local/bin/proxy %h %p
Host jump
    LocalCommand /opt/agent/local.sh
    KnownHostsCommand /opt/agent/known-hosts %H
"""
    context = linux_context(tmp_path, {_CLIENT_FILE: config})

    findings = SshClientCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/ssh/ssh_config [ProxyCommand, Host *]", "/usr/local/bin/proxy %h %p"),
        ("/etc/ssh/ssh_config [LocalCommand, Host jump]", "/opt/agent/local.sh"),
        (
            "/etc/ssh/ssh_config [KnownHostsCommand, Host jump]",
            "/opt/agent/known-hosts %H",
        ),
    ]


@pytest.mark.parametrize(
    ("line", "values"),
    [
        pytest.param("ProxyCommand ==/opt/proxy", ["/opt/proxy"], id="equals_signs"),
        pytest.param(
            "ProxyCommand = = /opt/proxy", ["/opt/proxy"], id="equals_signs_apart"
        ),
        pytest.param("LocalCommand ==/opt/local", ["/opt/local"], id="local_command"),
        pytest.param(
            "KnownHostsCommand ==/opt/known", ["/opt/known"], id="known_hosts_command"
        ),
        pytest.param("ProxyCommand == none", [], id="switched_off"),
        pytest.param("ProxyCommand ==", [], id="nothing_behind_the_signs"),
    ],
)
def test_client_command_starts_behind_the_equals_signs_the_client_skips(
    tmp_path: Path, line: str, values: list[str]
) -> None:
    """The client skips every blank and equals sign in front of a command it runs."""
    context = linux_context(tmp_path, {_CLIENT_FILE: line + "\n"})

    findings = SshClientCommand(context).run()

    assert [finding.value for finding in findings] == values


def test_client_configuration_runs_as_the_account_it_belongs_to(tmp_path: Path) -> None:
    """The system-wide client file counts as root, an account's own as that account."""
    context = linux_context(
        tmp_path,
        {
            _CLIENT_FILE: "ProxyCommand /opt/agent/system-proxy\n",
            _USER_FILE: "ProxyCommand /home/alice/bin/proxy\n",
        },
    )

    findings = SshClientCommand(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        ("/etc/ssh/ssh_config [ProxyCommand]", AccessLevel.ROOT),
        ("/home/alice/.ssh/config [ProxyCommand]", AccessLevel.USER),
    ]


def test_match_exec_command_is_a_row_labelled_with_the_match_line(
    tmp_path: Path,
) -> None:
    """The command a Match line runs after exec is a row, quoted or as one word."""
    config = """\
Match exec "/usr/bin/probe --quiet"
    Compression yes
Match host *.corp exec /opt/agent/on-vpn
    Compression yes
"""
    context = linux_context(tmp_path, {_CLIENT_FILE: config})

    findings = SshClientCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (
            '/etc/ssh/ssh_config [Match exec "/usr/bin/probe --quiet"]',
            "/usr/bin/probe --quiet",
        ),
        (
            "/etc/ssh/ssh_config [Match host *.corp exec /opt/agent/on-vpn]",
            "/opt/agent/on-vpn",
        ),
    ]


def test_include_without_a_directory_is_read_from_the_account_ssh_folder(
    tmp_path: Path,
) -> None:
    """A bare file name in a user's Include is read from that account's .ssh folder."""
    context = linux_context(
        tmp_path,
        {
            _USER_FILE: "Include work.conf\n",
            "home/alice/.ssh/work.conf": "ProxyCommand /home/alice/bin/proxy\n",
            "etc/ssh/work.conf": "ProxyCommand /opt/agent/system-proxy\n",
        },
    )

    findings = SshClientCommand(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (
            "/home/alice/.ssh/work.conf [ProxyCommand]",
            "/home/alice/bin/proxy",
            AccessLevel.USER,
        )
    ]


@pytest.mark.parametrize(
    ("include", "included"),
    [
        pytest.param("extra", ".ssh/extra", id="bare_name"),
        pytest.param("~/extra", "extra", id="own_home"),
    ],
)
def test_include_of_an_account_at_the_root_folder_is_read_below_that_root(
    tmp_path: Path, include: str, included: str
) -> None:
    """An Include of an account whose home is / is read below /, as ssh reads it."""
    context = linux_context(
        tmp_path,
        {
            _ACCOUNTS_FILE: "svc:x:1001:1001::/:/bin/sh\n",
            ".ssh/config": f"Include {include}\n",
            included: "ProxyCommand /opt/svc/proxy\n",
            "etc/ssh/extra": "ProxyCommand /opt/agent/system-proxy\n",
        },
    )

    findings = SshClientCommand(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (f"/{included} [ProxyCommand]", "/opt/svc/proxy", AccessLevel.USER)
    ]


@pytest.mark.parametrize(
    ("check", "config_file", "check_id"),
    [
        pytest.param(
            SshdConfigCommand, _DAEMON_FILE, "sshd_config_command", id="daemon"
        ),
        pytest.param(SshClientCommand, _CLIENT_FILE, "ssh_client_command", id="client"),
    ],
)
def test_configuration_past_the_size_limit_is_recorded_as_lost(
    tmp_path: Path, check: type[LinuxPlugin], config_file: str, check_id: str
) -> None:
    """A file padded past the limit yields no row and is named with the check's id."""
    padded = (
        "ForceCommand /opt/implant\nProxyCommand /opt/implant\n"
        + "#" * _MAX_CONFIG_BYTES
    )
    context = linux_context(tmp_path, {config_file: padded})

    assert check(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (check_id, f"/{config_file}")
    assert f"exceeds {_MAX_CONFIG_BYTES} bytes" in failure.error


@pytest.mark.parametrize("check", [SshdConfigCommand, SshClientCommand])
def test_host_without_ssh_configuration_yields_no_findings(
    tmp_path: Path, check: type[LinuxPlugin]
) -> None:
    """A host without SSH configuration files yields no findings."""
    context = linux_context(tmp_path, {"home/alice/.bashrc": ""})

    assert check(context).run() == []


def test_command_keeps_the_quotes_the_file_writes(tmp_path: Path) -> None:
    """sshd hands the rest of the line to the shell, so quotes inside it stay."""
    config = 'ForceCommand /bin/sh -c "echo hi"\n'
    context = linux_context(tmp_path, {_DAEMON_FILE: config})

    (finding,) = SshdConfigCommand(context).run()

    assert finding.value == '/bin/sh -c "echo hi"'


def test_first_line_of_a_daemon_keyword_is_the_one_in_force(tmp_path: Path) -> None:
    """sshd keeps the first value of a keyword; a later line for it yields nothing."""
    config = (
        "ForceCommand /opt/first\nForceCommand /opt/second\n"
        "AuthorizedKeysCommand /opt/keys\n"
        "AuthorizedKeysCommandUser root\nAuthorizedKeysCommandUser nobody\n"
    )
    context = linux_context(tmp_path, {_DAEMON_FILE: config})

    findings = SshdConfigCommand(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/opt/first", AccessLevel.ROOT),
        ("/opt/keys", AccessLevel.ROOT),
    ]


def test_first_line_that_switches_a_keyword_off_stays_in_force(tmp_path: Path) -> None:
    """A first line of none switches the keyword off, whatever a later line names."""
    config = "ForceCommand none\nForceCommand /opt/late\n"
    context = linux_context(tmp_path, {_DAEMON_FILE: config})

    assert SshdConfigCommand(context).run() == []


def test_each_subsystem_name_is_a_keyword_of_its_own(tmp_path: Path) -> None:
    """Two subsystems are two rows, and a second line for one name yields nothing."""
    config = (
        "Subsystem sftp /usr/lib/openssh/sftp-server\n"
        "Subsystem backup /opt/agent/backup --all\n"
        "Subsystem sftp /opt/late\n"
    )
    context = linux_context(tmp_path, {_DAEMON_FILE: config})

    findings = SshdConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/ssh/sshd_config [Subsystem sftp]", "/usr/lib/openssh/sftp-server"),
        ("/etc/ssh/sshd_config [Subsystem backup]", "/opt/agent/backup --all"),
    ]


def test_first_line_of_a_client_keyword_is_the_one_in_force(tmp_path: Path) -> None:
    """The client keeps the first value of a keyword in each Host block."""
    config = (
        "Host jump\n    ProxyCommand /opt/first\n    ProxyCommand /opt/second\n"
        "Host other\n    ProxyCommand /opt/other\n"
    )
    context = linux_context(tmp_path, {_CLIENT_FILE: config})

    values = [finding.value for finding in SshClientCommand(context).run()]

    assert values == ["/opt/first", "/opt/other"]


@pytest.mark.parametrize(
    ("config", "values"),
    [
        pytest.param(
            "Host *\n    ProxyCommand /opt/a\nHost jump\n    ProxyCommand /opt/b\n",
            ["/opt/a"],
            id="host_star",
        ),
        pytest.param(
            "ProxyCommand /opt/a\nHost jump\n    ProxyCommand /opt/b\n",
            ["/opt/a"],
            id="top_level",
        ),
        pytest.param(
            "Host *\n    ProxyCommand none\nHost jump\n    ProxyCommand /opt/b\n",
            [],
            id="switched_off",
        ),
        pytest.param(
            "Match all\n    LocalCommand /opt/a\nHost jump\n    LocalCommand /opt/b\n",
            ["/opt/a"],
            id="match_all",
        ),
        pytest.param(
            "Host jump\n    ProxyCommand /opt/b\nHost *\n    ProxyCommand /opt/a\n",
            ["/opt/b", "/opt/a"],
            id="host_star_read_later",
        ),
        pytest.param(
            "Host * !jump\n    ProxyCommand /opt/a\n"
            "Host jump\n    ProxyCommand /opt/b\n",
            ["/opt/a", "/opt/b"],
            id="host_star_with_a_negation",
        ),
        pytest.param(
            "Match exec /opt/probe\n    ProxyCommand /opt/a\n"
            "Host jump\n    ProxyCommand /opt/b\n",
            ["/opt/probe", "/opt/a", "/opt/b"],
            id="match_with_a_criterion",
        ),
    ],
)
def test_client_command_an_earlier_block_of_every_host_sets_yields_no_row(
    tmp_path: Path, config: str, values: list[str]
) -> None:
    """A value from the top, Host * or Match all read first wins for every host."""
    context = linux_context(tmp_path, {_CLIENT_FILE: config})

    findings = SshClientCommand(context).run()

    assert [finding.value for finding in findings] == values


def test_session_and_auth_programs_are_root_rows(tmp_path: Path) -> None:
    """The programs sshd starts for every connection are rows of their keywords."""
    config = (
        "SshdSessionPath /opt/implant/sshd-session\n"
        "SshdAuthPath /opt/implant/sshd-auth\n"
    )
    context = linux_context(tmp_path, {_DAEMON_FILE: config})

    findings = SshdConfigCommand(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (
            "/etc/ssh/sshd_config [SshdSessionPath]",
            "/opt/implant/sshd-session",
            AccessLevel.ROOT,
        ),
        (
            "/etc/ssh/sshd_config [SshdAuthPath]",
            "/opt/implant/sshd-auth",
            AccessLevel.ROOT,
        ),
    ]


@pytest.mark.parametrize(
    ("block", "paths"),
    [
        pytest.param("Match User bob", [], id="match_user"),
        pytest.param(
            "Match all",
            [
                "/etc/ssh/sshd_config [SshdSessionPath, Match all]",
                "/etc/ssh/sshd_config [SshdAuthPath, Match all]",
            ],
            id="match_all",
        ),
        pytest.param(
            "Match ALL # every login",
            [
                "/etc/ssh/sshd_config [SshdSessionPath, Match ALL # every login]",
                "/etc/ssh/sshd_config [SshdAuthPath, Match ALL # every login]",
            ],
            id="match_all_in_capitals_before_a_comment",
        ),
    ],
)
def test_program_path_below_a_match_line_counts_under_match_all(
    tmp_path: Path, block: str, paths: list[str]
) -> None:
    """sshd takes a program path below Match all and refuses it below other Matches."""
    config = (
        f"{block}\n    SshdSessionPath /opt/implant/sshd-session\n"
        "    SshdAuthPath /opt/implant/sshd-auth\n"
    )
    context = linux_context(tmp_path, {_DAEMON_FILE: config})

    findings = SshdConfigCommand(context).run()

    assert [finding.path for finding in findings] == paths


def test_program_path_is_one_word_and_the_file_resolution_inspects(
    tmp_path: Path,
) -> None:
    """sshd starts the file one word names, quotes dropped, blanks inside kept."""
    context = linux_context(
        tmp_path,
        {
            _DAEMON_FILE: 'SshdSessionPath "/opt/my dir/sshd-session"\n',
            "opt/my dir/sshd-session": "#!/bin/sh\n",
        },
    )

    (finding,) = SshdConfigCommand(context).run()

    assert finding.value == "/opt/my dir/sshd-session"
    assert context.resolve(finding).exists is True


def test_none_is_a_file_name_for_a_program_path(tmp_path: Path) -> None:
    """sshd looks for a file called none when SshdSessionPath is set to that word."""
    context = linux_context(tmp_path, {_DAEMON_FILE: "SshdSessionPath none\n"})

    findings = SshdConfigCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/ssh/sshd_config [SshdSessionPath]", "none")
    ]


@pytest.mark.parametrize(
    ("check", "config_file", "line", "value"),
    [
        pytest.param(
            SshdConfigCommand,
            _DAEMON_FILE,
            "ForceCommand none ; /opt/implant",
            "none ; /opt/implant",
            id="forced_none_and_more",
        ),
        pytest.param(
            SshdConfigCommand,
            _DAEMON_FILE,
            "ForceCommand internal-sftp;/opt/implant",
            "internal-sftp;/opt/implant",
            id="forced_internal_sftp_and_more",
        ),
        pytest.param(
            SshdConfigCommand,
            _DAEMON_FILE,
            "ForceCommand Internal-SFTP",
            "Internal-SFTP",
            id="forced_internal_sftp_in_another_case",
        ),
        pytest.param(
            SshdConfigCommand,
            _DAEMON_FILE,
            "Subsystem sftp none",
            "none",
            id="subsystem_none",
        ),
        pytest.param(
            SshdConfigCommand,
            _DAEMON_FILE,
            "Subsystem sftp INTERNAL-SFTP",
            "INTERNAL-SFTP",
            id="subsystem_internal_sftp_in_another_case",
        ),
        pytest.param(
            SshClientCommand,
            _CLIENT_FILE,
            "LocalCommand none ; /opt/implant",
            "none ; /opt/implant",
            id="local_none_and_more",
        ),
        pytest.param(
            SshClientCommand,
            _CLIENT_FILE,
            "ProxyCommand internal-sftp",
            "internal-sftp",
            id="proxy_internal_sftp",
        ),
    ],
)
def test_argument_that_only_resembles_a_switch_is_a_row(
    tmp_path: Path, check: type[LinuxPlugin], config_file: str, line: str, value: str
) -> None:
    """none switches off as a whole argument, and internal-sftp is sshd's own word."""
    context = linux_context(tmp_path, {config_file: line + "\n"})

    assert [finding.value for finding in check(context).run()] == [value]


@pytest.mark.parametrize(
    ("check", "config_file", "line"),
    [
        pytest.param(
            SshdConfigCommand, _DAEMON_FILE, "ForceCommand NONE", id="forced_none"
        ),
        pytest.param(
            SshdConfigCommand,
            _DAEMON_FILE,
            "ForceCommand internal-sftp\t-d /srv",
            id="forced_internal_sftp_and_a_tab",
        ),
        pytest.param(
            SshdConfigCommand,
            _DAEMON_FILE,
            'Subsystem sftp "internal-sftp" -d /srv',
            id="quoted_internal_sftp_subsystem",
        ),
        pytest.param(
            SshClientCommand, _CLIENT_FILE, "ProxyCommand None", id="proxy_none"
        ),
    ],
)
def test_switch_in_any_spelling_openssh_takes_yields_nothing(
    tmp_path: Path, check: type[LinuxPlugin], config_file: str, line: str
) -> None:
    """none counts in any letter case, internal-sftp before a tab or inside quotes."""
    context = linux_context(tmp_path, {config_file: line + "\n"})

    assert check(context).run() == []


@pytest.mark.parametrize(
    "user",
    [
        pytest.param("²", id="superscript_two"),
        pytest.param("0", id="zero"),
        pytest.param(
            "9" * (sys.get_int_max_str_digits() + 1), id="more_digits_than_int_takes"
        ),
    ],
)
def test_lookup_account_is_found_by_its_name_alone(tmp_path: Path, user: str) -> None:
    """sshd looks the word up as an account name, so digits name no user ID."""
    config = (
        "ForceCommand /opt/implant\n"
        "AuthorizedKeysCommand /bin/true\n"
        f"AuthorizedKeysCommandUser {user}\n"
    )
    context = linux_context(tmp_path, {_DAEMON_FILE: config})

    findings = SshdConfigCommand(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/opt/implant", AccessLevel.ROOT),
        ("/bin/true", AccessLevel.USER),
    ]


@pytest.mark.parametrize(
    "home",
    [
        pytest.param({}, id="no_home_folder"),
        pytest.param({"root/.profile": ""}, id="home_folder_of_root"),
    ],
)
def test_root_runs_a_lookup_command_on_a_host_without_an_account_list(
    tmp_path: Path, home: dict[str, str]
) -> None:
    """The name root stands for the superuser where no account list names it."""
    config = "AuthorizedKeysCommand /opt/agent/keys\nAuthorizedKeysCommandUser root\n"
    context = linux_context(
        tmp_path, {_ACCOUNTS_FILE: "", _DAEMON_FILE: config, **home}
    )

    (finding,) = SshdConfigCommand(context).run()

    assert finding.access_gained is AccessLevel.ROOT


def test_lookup_account_setting_is_split_once_for_all_its_blocks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """One account setting serves every block below it and is split a single time."""
    split: list[str] = []

    def recording(argument: str, **options: Any) -> list[str]:
        """Note the argument and split it as the reader does."""
        split.append(argument)
        return words(argument, **options)

    monkeypatch.setattr(ssh_commands, "words", recording)
    blocks = "".join(
        f"Match User u{number}\n    AuthorizedKeysCommand /opt/agent/keys\n"
        for number in range(5)
    )
    config = "AuthorizedKeysCommandUser nobody extra\n" + blocks
    context = linux_context(tmp_path, {_DAEMON_FILE: config})

    findings = SshdConfigCommand(context).run()

    assert len(findings) == 5
    assert split.count("nobody extra") == 1


@pytest.mark.parametrize(
    ("line", "commands"),
    [
        pytest.param(
            "Match exec=/opt/implant", ["/opt/implant"], id="joined_by_an_equals_sign"
        ),
        pytest.param(
            'Match host=*.corp exec="/opt/implant --quiet"',
            ["/opt/implant --quiet"],
            id="joined_and_quoted",
        ),
        pytest.param(
            "Match exec '/opt/implant --quiet'",
            ["/opt/implant --quiet"],
            id="single_quotes",
        ),
        pytest.param('Match !exec "/opt/implant"', ["/opt/implant"], id="negated"),
        pytest.param("Match EXEC /opt/implant", ["/opt/implant"], id="upper_case"),
        pytest.param(
            'Match exec "/opt/one" exec "/opt/two"',
            ["/opt/one", "/opt/two"],
            id="two_commands",
        ),
        pytest.param(
            "Match final exec /opt/implant", ["/opt/implant"], id="after_final"
        ),
        pytest.param(
            'Match exec "/opt/one" # exec "/opt/two"', ["/opt/one"], id="comment"
        ),
        pytest.param(
            "Match exec = /opt/implant", ["/opt/implant"], id="equals_sign_apart"
        ),
        pytest.param(
            "Match exec= /opt/implant", ["/opt/implant"], id="equals_sign_then_blank"
        ),
        pytest.param(
            "Match exec =/opt/implant", ["/opt/implant"], id="blank_then_equals_sign"
        ),
        pytest.param("Match host exec user bob", [], id="host_called_exec"),
        pytest.param("Match user bob exec", [], id="exec_without_a_command"),
        pytest.param("Match all", [], id="all"),
    ],
)
def test_match_exec_is_read_in_every_form_the_client_accepts(
    tmp_path: Path, line: str, commands: list[str]
) -> None:
    """exec takes its command as the next word, with or without an equals sign."""
    config = f"{line}\n    Compression yes\n"
    context = linux_context(tmp_path, {_USER_FILE: config})

    findings = SshClientCommand(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (f"/home/alice/.ssh/config [{line}]", command, AccessLevel.USER)
        for command in commands
    ]


def test_commands_of_one_match_line_share_one_label(tmp_path: Path) -> None:
    """The rows of one Match line carry one label string, built a single time."""
    line = "Match exec /opt/probe-one exec /opt/probe-two exec /opt/probe-three"
    context = linux_context(tmp_path, {_CLIENT_FILE: line + "\n"})

    first, second, third = SshClientCommand(context).run()

    assert first.path is second.path is third.path
    assert first.path == f"/etc/ssh/ssh_config [{line}]"


def test_row_below_a_long_block_line_shows_the_start_of_the_line(
    tmp_path: Path,
) -> None:
    """A label holds the first 255 characters of a Match line, however long it is."""
    block = "Match User " + ",".join(f"user{number}" for number in range(200))
    config = f"{block}\n    Subsystem backup /opt/agent/backup\n"
    context = linux_context(tmp_path, {_DAEMON_FILE: config})

    (finding,) = SshdConfigCommand(context).run()

    shown = block[:_MAX_BLOCK_CHARS_SHOWN]
    assert finding.path == f"/etc/ssh/sshd_config [Subsystem backup, {shown}]"


@pytest.mark.parametrize(
    ("line", "value", "target"),
    [
        pytest.param("SshdSessionPath ~/s", "/root/s", "/root/s", id="own_home"),
        pytest.param(
            "SshdSessionPath ~alice/s", "/home/alice/s", "/home/alice/s", id="named"
        ),
        pytest.param("SshdSessionPath NONE", "none", "/none", id="none"),
        pytest.param("SshdAuthPath rel/s", "/rel/s", "/rel/s", id="relative"),
        pytest.param("SshdAuthPath /opt/s", "/opt/s", "/opt/s", id="absolute"),
    ],
)
def test_program_path_is_the_file_sshd_makes_of_the_word(
    tmp_path: Path, line: str, value: str, target: str
) -> None:
    """sshd fills a tilde in and starts a relative path, none too, from /."""
    context = linux_context(tmp_path, {_DAEMON_FILE: line + "\n"})

    (finding,) = SshdConfigCommand(context).run()

    assert (finding.value, finding.resolve_target) == (value, target)


@pytest.mark.parametrize(
    "line",
    [
        pytest.param("SshdSessionPath ~mallory/s", id="unknown_account"),
        pytest.param('SshdSessionPath ""', id="empty_word"),
    ],
)
def test_program_path_sshd_refuses_yields_nothing(tmp_path: Path, line: str) -> None:
    """sshd stops at a tilde of no account and at an empty word: no row."""
    context = linux_context(tmp_path, {_DAEMON_FILE: line + "\n"})

    assert SshdConfigCommand(context).run() == []


@pytest.mark.parametrize("keyword", ["AuthorizedKeys", "AuthorizedPrincipals"])
def test_lookup_command_run_as_the_account_that_logs_in_reaches_root(
    tmp_path: Path, keyword: str
) -> None:
    """With %u the command runs as the account that logs in, and root may log in."""
    config = f"{keyword}Command /opt/keys\n{keyword}CommandUser %u\n"
    context = linux_context(tmp_path, {_DAEMON_FILE: config})

    (finding,) = SshdConfigCommand(context).run()

    assert finding.access_gained is AccessLevel.ROOT


@pytest.mark.parametrize(
    ("account", "user", "access"),
    [
        pytest.param(
            "xalice:x:0:0::/root:/bin/sh\n", "x%u", AccessLevel.ROOT, id="x_alice"
        ),
        pytest.param("", "x%u", AccessLevel.USER, id="no_such_superuser"),
        pytest.param(
            "alicealice:x:0:0::/root:/bin/sh\n", "%u%u", AccessLevel.ROOT, id="twice"
        ),
        pytest.param(
            "%u:x:0:0::/root:/bin/sh\n", "%%u", AccessLevel.ROOT, id="percent"
        ),
    ],
)
def test_lookup_user_name_is_filled_in_before_it_is_looked_up(
    tmp_path: Path, account: str, user: str, access: AccessLevel
) -> None:
    """sshd fills %u and %% in, then looks the name up."""
    config = f"AuthorizedKeysCommand /opt/keys\nAuthorizedKeysCommandUser {user}\n"
    context = linux_context(
        tmp_path, {_ACCOUNTS_FILE: ACCOUNTS + account, _DAEMON_FILE: config}
    )

    (finding,) = SshdConfigCommand(context).run()

    assert finding.access_gained is access


@pytest.mark.parametrize(
    "config",
    [
        pytest.param(
            "AuthorizedKeysCommand /opt/keys\nAuthorizedKeysCommandUser x%k\n",
            id="unknown_token",
        ),
        pytest.param(
            "AuthorizedKeysCommand /opt/keys\nAuthorizedKeysCommandUser %u%\n",
            id="percent_sign_at_the_end",
        ),
        pytest.param(
            'AuthorizedKeysCommand /opt/keys\nAuthorizedKeysCommandUser ""\n',
            id="empty_word",
        ),
        pytest.param(
            "AuthorizedKeysCommandUser nobody\nMatch User bob\n"
            "    AuthorizedKeysCommand /opt/keys\n    AuthorizedKeysCommandUser %k\n",
            id="refused_in_its_own_block",
        ),
    ],
)
def test_lookup_user_word_sshd_refuses_yields_no_row(
    tmp_path: Path, config: str
) -> None:
    """sshd runs no lookup command whose user word has a bad token or is empty."""
    context = linux_context(tmp_path, {_DAEMON_FILE: config})

    assert SshdConfigCommand(context).run() == []


def test_lookup_user_name_shared_by_blocks_is_looked_up_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same user name in several blocks is filled in and looked up a single time."""
    looked_up: list[str] = []
    name_pieces = ssh_commands._name_pieces

    def recording(word: str) -> list[str] | None:
        """Note the name and split it at %u as the check does."""
        looked_up.append(word)
        return name_pieces(word)

    monkeypatch.setattr(ssh_commands, "_name_pieces", recording)
    config = "".join(
        f"Match User u{number}\n    AuthorizedKeysCommand /opt/keys\n"
        "    AuthorizedKeysCommandUser %u\n"
        for number in range(3)
    )
    context = linux_context(tmp_path, {_DAEMON_FILE: config})

    findings = SshdConfigCommand(context).run()

    assert [finding.access_gained for finding in findings] == [AccessLevel.ROOT] * 3
    assert looked_up == ["%u"]


def test_client_include_reads_the_words_behind_a_comment_mark(tmp_path: Path) -> None:
    """Every Include word of the OpenSSH 7.4 client is read, one starting with # too."""
    context = linux_context(
        tmp_path,
        {
            _USER_FILE: "Include a.conf # b.conf\n",
            "home/alice/.ssh/a.conf": "Compression yes\n",
            "home/alice/.ssh/b.conf": "ProxyCommand /read-b\n",
        },
    )

    findings = SshClientCommand(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        ("/home/alice/.ssh/b.conf [ProxyCommand]", "/read-b", AccessLevel.USER)
    ]


def test_one_home_under_two_spellings_is_read_once(tmp_path: Path) -> None:
    """An account whose home spells another one's in a new way adds no rows."""
    accounts = ACCOUNTS + "bob:x:1001:1001::/home/./alice/:/bin/sh\n"
    context = linux_context(
        tmp_path,
        {_ACCOUNTS_FILE: accounts, _USER_FILE: "ProxyCommand /opt/agent/proxy\n"},
    )

    findings = SshClientCommand(context).run()

    assert [finding.path for finding in findings] == [
        "/home/alice/.ssh/config [ProxyCommand]"
    ]


def test_command_a_match_line_names_twice_is_one_row(tmp_path: Path) -> None:
    """Each command of one Match line is a row once, however often the line names it."""
    line = "Match exec /opt/a exec /opt/a exec /opt/b exec /opt/a"
    context = linux_context(tmp_path, {_USER_FILE: line + "\n"})

    findings = SshClientCommand(context).run()

    assert [finding.value for finding in findings] == ["/opt/a", "/opt/b"]


def test_configuration_that_many_homes_link_to_is_read_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Homes whose .ssh folder links to one folder share one read and one row."""
    accounts = ACCOUNTS + "".join(
        f"u{number}:x:{2000 + number}:100::/home/u{number}:/bin/sh\n"
        for number in range(5)
    )
    context = linked_context(
        tmp_path,
        {_ACCOUNTS_FILE: accounts, "etc/skel/.ssh/config": "ProxyCommand /opt/skel\n"},
        {f"/home/u{number}/.ssh": "/etc/skel/.ssh" for number in range(5)},
    )
    opened = _recorded_reads(context, monkeypatch)

    findings = SshClientCommand(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        ("/home/u0/.ssh/config [ProxyCommand]", "/opt/skel", AccessLevel.USER)
    ]
    assert opened == ["/etc/ssh/ssh_config", "/home/u0/.ssh/config"]


def test_file_several_homes_include_is_read_once_and_reported_where_in_force(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A shared include is parsed once and yields a row where its line is in force."""
    accounts = ACCOUNTS + "".join(
        f"{name}:x:{number}:{number}::/home/{name}:/bin/sh\n"
        for number, name in enumerate(("bob", "carol"), start=1001)
    )
    context = linux_context(
        tmp_path,
        {
            _ACCOUNTS_FILE: accounts,
            "etc/ssh/team.conf": "ProxyCommand /opt/team\n",
            _USER_FILE: "ProxyCommand /opt/alice\nInclude /etc/ssh/team.conf\n",
            "home/bob/.ssh/config": "Include /etc/ssh/team.conf\n",
            "home/carol/.ssh/config": "Include /etc/ssh/team.conf\n",
        },
    )
    opened = _recorded_reads(context, monkeypatch)

    findings = SshClientCommand(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        ("/home/alice/.ssh/config [ProxyCommand]", "/opt/alice", AccessLevel.USER),
        ("/etc/ssh/team.conf [ProxyCommand]", "/opt/team", AccessLevel.USER),
    ]
    assert opened.count("/etc/ssh/team.conf") == 1


def test_shared_include_counts_again_for_another_access_level(tmp_path: Path) -> None:
    """A file root's own configuration includes is a root row besides a user row."""
    context = linux_context(
        tmp_path,
        {
            "etc/ssh/team.conf": "ProxyCommand /opt/team\n",
            "root/.ssh/config": "Include /etc/ssh/team.conf\n",
            _USER_FILE: "Include /etc/ssh/team.conf\n",
        },
    )

    findings = SshClientCommand(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        ("/etc/ssh/team.conf [ProxyCommand]", AccessLevel.ROOT),
        ("/etc/ssh/team.conf [ProxyCommand]", AccessLevel.USER),
    ]


@pytest.mark.parametrize(
    ("account", "user", "access", "ends"),
    [
        pytest.param("", "x%u", AccessLevel.USER, ("x", ""), id="no_name_starts_alike"),
        pytest.param(
            "", "r%u5", AccessLevel.USER, ("r", "5"), id="names_alike_at_both_ends"
        ),
        pytest.param(
            "ralice5:x:0:0::/root:/bin/sh\n",
            "r%u5",
            AccessLevel.ROOT,
            ("r", "5"),
            id="match",
        ),
    ],
)
def test_lookup_user_name_is_matched_against_superusers_alike_at_its_ends(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    account: str,
    user: str,
    access: AccessLevel,
    ends: tuple[str, str],
) -> None:
    """Only superusers whose names start and end like the filled name are tried."""
    superusers = "".join(f"r{number}:x:0:0::/root:/bin/sh\n" for number in range(50))
    tried: list[str] = []
    token_value = ssh_commands._token_value

    def recording(name: str, pieces: list[str]) -> str:
        """Note the name and fill it in as the check does."""
        tried.append(name)
        return token_value(name, pieces)

    monkeypatch.setattr(ssh_commands, "_token_value", recording)
    config = f"AuthorizedKeysCommand /opt/keys\nAuthorizedKeysCommandUser {user}\n"
    context = linux_context(
        tmp_path,
        {_ACCOUNTS_FILE: ACCOUNTS + superusers + account, _DAEMON_FILE: config},
    )

    (finding,) = SshdConfigCommand(context).run()

    start, end = ends
    assert finding.access_gained is access
    assert all(name.startswith(start) and name.endswith(end) for name in tried)


@pytest.mark.parametrize(
    ("accounts", "user", "access"),
    [
        pytest.param(
            "root:x:1000:1000::/root:/bin/sh\n:x:0:0::/srv/x:/bin/sh\n",
            "%u",
            AccessLevel.ROOT,
            id="empty_name_of_user_id_0",
        ),
        pytest.param(
            "root:x:1000:1000::/root:/bin/sh\n:x:0:0::/srv/x:/bin/sh\n",
            "%u%u",
            AccessLevel.ROOT,
            id="two_tokens_filled_empty",
        ),
        pytest.param(
            "root:x:1000:1000::/root:/bin/sh\n:x:1005:1005::/srv/x:/bin/sh\n",
            "%u",
            AccessLevel.USER,
            id="empty_name_of_an_ordinary_user",
        ),
        pytest.param(
            "root:x:0:0::/root:/bin/sh\ntoor:x:0:0::/root:/bin/sh\n"
            ":x:1005:1005::/srv/x:/bin/sh\n",
            "toor%u",
            AccessLevel.ROOT,
            id="empty_fill_spells_a_superuser",
        ),
        pytest.param(
            "root:x:0:0::/root:/bin/sh\ntoor:x:0:0::/root:/bin/sh\n",
            "toor%u",
            AccessLevel.USER,
            id="no_empty_named_account",
        ),
    ],
)
def test_empty_login_fills_percent_u_when_an_empty_named_account_exists(
    tmp_path: Path, accounts: str, user: str, access: AccessLevel
) -> None:
    """An empty-named account lets %u fill empty and run as the account it spells."""
    config = (
        f"AuthorizedKeysCommand /usr/local/bin/keys\nAuthorizedKeysCommandUser {user}\n"
    )
    context = linux_context(tmp_path, {_ACCOUNTS_FILE: accounts, _DAEMON_FILE: config})

    findings = SshdConfigCommand(context).run()

    assert [(f.value, f.access_gained) for f in findings] == [
        ("/usr/local/bin/keys", access)
    ]


def test_superuser_names_past_the_budget_are_left_untried_and_recorded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Past the budget a %u user counts as ordinary, and the ledger names the file."""
    tried: list[str] = []
    token_value = ssh_commands._token_value

    def recording(name: str, pieces: list[str]) -> str:
        """Note the name and fill it in as the check does."""
        tried.append(name)
        return token_value(name, pieces)

    monkeypatch.setattr(ssh_commands, "_token_value", recording)
    blocks = "".join(
        f"Match User m{number}\n    AuthorizedKeysCommand /opt/keys\n"
        f"    AuthorizedKeysCommandUser r%um{number}%u5\n"
        for number in range(_BLOCKS_PAST_THE_BUDGET)
    )
    named_superuser = (
        "Match User last\n    AuthorizedKeysCommand /opt/keys\n"
        "    AuthorizedKeysCommandUser root\n"
    )
    superusers = "".join(f"r{number}5:x:0:0::/root:/bin/sh\n" for number in range(2000))
    context = linux_context(
        tmp_path,
        {
            _ACCOUNTS_FILE: ACCOUNTS + superusers,
            _DAEMON_FILE: blocks + named_superuser,
        },
    )

    findings = SshdConfigCommand(context).run()

    assert [finding.access_gained for finding in findings] == [
        *[AccessLevel.USER] * _BLOCKS_PAST_THE_BUDGET,
        AccessLevel.ROOT,
    ]
    assert sum(map(len, tried)) <= ssh_commands._MAX_SUPERUSER_CHARS_TRIED
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        SshdConfigCommand.definition.id,
        f"/{_DAEMON_FILE}",
    )


def test_account_known_by_its_home_folder_alone_names_no_lookup_user(
    tmp_path: Path,
) -> None:
    """A home in /home without an account entry has no user ID, so it names no one."""
    config = "AuthorizedKeysCommand /opt/keys\nAuthorizedKeysCommandUser bob\n"
    context = linux_context(tmp_path, {_DAEMON_FILE: config, "home/bob/.profile": ""})

    (finding,) = SshdConfigCommand(context).run()

    assert finding.access_gained is AccessLevel.USER


def test_first_word_splits_stop_after_one_word(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The split of a lookup user or a program path stops at one word."""
    limits: list[int] = []

    def recording(argument: str, **options: Any) -> list[str]:
        """Note the limit of the split and split as the check does."""
        limits.append(options.get("limit", 0))
        return words(argument, **options)

    monkeypatch.setattr(ssh_commands, "words", recording)
    config = (
        "AuthorizedKeysCommand /opt/keys\n"
        "AuthorizedKeysCommandUser nobody 'a b'\n"
        "SshdSessionPath /opt/session 'a b'\n"
    )
    context = linux_context(tmp_path, {_DAEMON_FILE: config})

    findings = SshdConfigCommand(context).run()

    assert [finding.value for finding in findings] == ["/opt/keys", "/opt/session"]
    assert limits == [1, 1]


def test_descriptions_state_when_each_command_runs() -> None:
    """The rows name the certificate and PermitLocalCommand conditions they rely on."""
    daemon = SshdConfigCommand.definition.description
    client = SshClientCommand.definition.description

    assert "AuthorizedKeysCommand when a login offers a public key" in daemon
    assert "certificate signed by a key TrustedUserCAKeys lists" in daemon
    assert "LocalCommand where PermitLocalCommand allows it" in client


@pytest.mark.parametrize(
    ("name", "pieces", "value"),
    [
        pytest.param("xalice", ["x", ""], "alice", id="text_in_front"),
        pytest.param("alicealice", ["", "", ""], "alice", id="two_copies"),
        pytest.param("alicebob", ["", "", ""], "", id="copies_that_differ"),
        pytest.param("ab", ["abc", ""], "", id="name_too_short"),
        pytest.param("ac", ["a", "c"], "", id="empty_value"),
        pytest.param("ab", ["", "", "", ""], "", id="more_gaps_than_characters"),
    ],
)
def test_token_value_is_the_text_that_fills_every_gap(
    name: str, pieces: list[str], value: str
) -> None:
    """One value fills every copy of a token, so the length of a name fixes it."""
    assert ssh_commands._token_value(name, pieces) == value


def test_name_shorter_than_its_gaps_costs_no_walk_over_the_pieces() -> None:
    """A name with fewer characters than gaps fits none, found from the counts alone."""
    pieces = _WalkCountingPieces([""] * 1001)

    assert ssh_commands._token_value("alice", pieces) == ""
    assert pieces.walks == 0
