"""Tests for the SSH authorized keys file check (T1098.004)."""

from __future__ import annotations

import base64
import time
from collections.abc import Callable
from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.linux.context import LinuxContext, build_context
from pyrsistencesniper.linux.files import Listings, Place, located
from pyrsistencesniper.plugins.linux.T1098 import ssh_authorized_keys_file
from pyrsistencesniper.plugins.linux.T1098.ssh_authorized_keys_file import (
    SshAuthorizedKeysFile,
)
from pyrsistencesniper.posix.filesystem import PosixImage

from ...posix.conftest import make_tree
from .conftest import ACCOUNTS, linux_context
from .trees import linked_context

_BLOB = base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519" + bytes(36)).decode("ascii")
_FURTHER_ACCOUNTS = 50
_TIME_LIMIT_SECONDS = 5.0


def _key(comment: str) -> str:
    """Return one key file line that holds a key with the given comment."""
    return f"ssh-ed25519 {_BLOB} {comment}\n"


def _stored(path: str) -> str:
    """Return a tree path as a collection stores it, a percent sign as %25."""
    return path.lstrip("/").replace("%", "%25")


def _with_further_accounts(home: str) -> str:
    """Return the two stock accounts and fifty more, homes spelled from their number."""
    return ACCOUNTS + "".join(
        f"u{number}:x:{2000 + number}:100::{home.format(number=number)}:/bin/sh\n"
        for number in range(_FURTHER_ACCOUNTS)
    )


def _resolved_paths(
    context: LinuxContext, monkeypatch: pytest.MonkeyPatch
) -> list[str]:
    """Return the list of paths the tree is asked to resolve from now on."""
    resolved: list[str] = []
    resolve = context.filesystem.resolve

    def recording(path: str) -> str:
        """Note the path and resolve it as the tree does."""
        resolved.append(path)
        return resolve(path)

    monkeypatch.setattr(context.filesystem, "resolve", recording)
    return resolved


def _located_paths(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Return the list of paths the check locates in the tree from now on."""
    asked: list[str] = []

    def recording(
        filesystem: PosixImage, path: str, *, listings: Listings | None = None
    ) -> Place | None:
        """Note the path and locate it as the check does."""
        asked.append(path)
        return located(filesystem, path, listings=listings)

    monkeypatch.setattr(ssh_authorized_keys_file, "located", recording)
    return asked


def _named_paths(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Return the list of paths the check cuts to their first name from now on."""
    named: list[str] = []
    first_name = ssh_authorized_keys_file._first_name

    def recording(path: str) -> str:
        """Note the path and return its first name as the check does."""
        named.append(path)
        return first_name(path)

    monkeypatch.setattr(ssh_authorized_keys_file, "_first_name", recording)
    return named


def test_keys_of_a_further_key_file_are_rows_of_its_account(tmp_path: Path) -> None:
    """A pattern with %u names one file per account, read as that account's keys."""
    config = "AuthorizedKeysFile .ssh/authorized_keys /etc/ssh/keys/%u\n"
    context = linux_context(
        tmp_path,
        {
            "etc/ssh/sshd_config": config,
            "etc/ssh/keys/root": _key("admin@jump"),
            "etc/ssh/keys/alice": _key("alice@laptop"),
        },
    )

    findings = SshAuthorizedKeysFile(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        ("/etc/ssh/keys/root", AccessLevel.ROOT),
        ("/etc/ssh/keys/alice", AccessLevel.USER),
    ]
    assert findings[0].value.startswith("ssh-ed25519 SHA256:")
    assert findings[0].value.endswith("admin@jump")


def test_default_files_and_none_are_left_to_the_other_check(tmp_path: Path) -> None:
    """The two files sshd reads without the keyword, and none, yield no row here."""
    sshd_config = (
        "AuthorizedKeysFile .ssh/authorized_keys .ssh/authorized_keys2\n"
        "Match User deploy\n"
        "    AuthorizedKeysFile none\n"
    )
    context = linux_context(
        tmp_path,
        {
            "etc/ssh/sshd_config": sshd_config,
            "home/alice/.ssh/authorized_keys": _key("alice@laptop"),
            "home/alice/.ssh/authorized_keys2": _key("legacy"),
            # Read as a pattern, the word none would name this file below the home.
            "home/alice/none": _key("stray"),
        },
    )

    assert SshAuthorizedKeysFile(context).run() == []


def test_none_in_capitals_names_no_file(tmp_path: Path) -> None:
    """sshd compares the word none without regard to case, so NONE is skipped too."""
    context = linux_context(
        tmp_path,
        {
            "etc/ssh/sshd_config": "AuthorizedKeysFile NONE /etc/ssh/keys/%u\n",
            "home/alice/NONE": _key("stray"),
            "etc/ssh/keys/alice": _key("alice@laptop"),
        },
    )

    paths = [finding.path for finding in SshAuthorizedKeysFile(context).run()]

    assert paths == ["/etc/ssh/keys/alice"]


def test_default_key_file_under_another_spelling_is_left_to_the_other_check(
    tmp_path: Path,
) -> None:
    """%h/.ssh/authorized_keys names a default file, which the other check reports."""
    config = "AuthorizedKeysFile %h/.ssh/authorized_keys /etc/ssh/keys/%u\n"
    context = linux_context(
        tmp_path,
        {
            "etc/ssh/sshd_config": config,
            "home/alice/.ssh/authorized_keys": _key("default"),
            "etc/ssh/keys/alice": _key("further"),
        },
    )

    paths = [finding.path for finding in SshAuthorizedKeysFile(context).run()]

    assert paths == ["/etc/ssh/keys/alice"]


@pytest.mark.parametrize(
    ("pattern", "key_file"),
    [
        pytest.param("%h/.keys", "/home/alice/.keys", id="home_directory"),
        pytest.param("/etc/ssh/uid/%U", "/etc/ssh/uid/1000", id="user_id"),
        pytest.param("/etc/ssh/keys%%/%u", "/etc/ssh/keys%/alice", id="percent_sign"),
        pytest.param(".config/keys", "/home/alice/.config/keys", id="below_the_home"),
    ],
)
def test_pattern_names_the_key_file_of_each_account(
    tmp_path: Path, pattern: str, key_file: str
) -> None:
    """Tokens are filled in per account, and a relative pattern lies below the home."""
    context = linux_context(
        tmp_path,
        {
            "etc/ssh/sshd_config": f"AuthorizedKeysFile {pattern}\n",
            _stored(key_file): _key("alice@laptop"),
        },
    )

    findings = SshAuthorizedKeysFile(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        (key_file, AccessLevel.USER)
    ]


@pytest.mark.parametrize(
    "home",
    [pytest.param("", id="empty_home"), pytest.param("/", id="root_directory")],
)
def test_account_without_a_home_has_its_file_below_the_root(
    tmp_path: Path, home: str
) -> None:
    """sshd joins home, slash and pattern, so an empty home or / leads to /pattern."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + f"sync:x:4:65534:sync:{home}:/bin/sync\n",
            "etc/ssh/sshd_config": "AuthorizedKeysFile .config/keys\n",
            ".config/keys": _key("planted"),
        },
    )

    findings = SshAuthorizedKeysFile(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        ("/.config/keys", AccessLevel.USER)
    ]


def test_relative_pattern_that_climbs_out_of_the_home_reads_the_file_it_names(
    tmp_path: Path,
) -> None:
    """A pattern starting with .. leaves the home, so its listing rules nothing out."""
    context = linux_context(
        tmp_path,
        {
            "etc/ssh/sshd_config": "AuthorizedKeysFile ../shared/%u\n",
            "home/alice/.profile": "",
            "home/shared/alice": _key("alice@laptop"),
        },
    )

    findings = SshAuthorizedKeysFile(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        ("/home/alice/../shared/alice", AccessLevel.USER)
    ]


def test_relative_home_comes_in_front_of_its_own_key_file_path(tmp_path: Path) -> None:
    """sshd puts a relative home in front of %h/.keys again, as the path is relative."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + "carol:x:1003:1003::srv/carol:/bin/sh\n",
            "etc/ssh/sshd_config": "AuthorizedKeysFile %h/.keys\n",
            "srv/carol/srv/carol/.keys": _key("carol@laptop"),
        },
    )

    findings = SshAuthorizedKeysFile(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        ("srv/carol/srv/carol/.keys", AccessLevel.USER)
    ]


def test_command_option_of_a_key_is_what_resolution_inspects(tmp_path: Path) -> None:
    """A command= option is the command a login runs; a plain key runs nothing."""
    forced_key = 'command="/usr/local/bin/hook -x",no-pty ' + _key("backup")
    context = linux_context(
        tmp_path,
        {
            "etc/ssh/sshd_config": "AuthorizedKeysFile /etc/ssh/keys/%u\n",
            "etc/ssh/keys/alice": forced_key + _key("alice@laptop"),
            "usr/local/bin/hook": "#!/bin/sh\n",
        },
    )

    forced, plain = SshAuthorizedKeysFile(context).run()

    assert (forced.command, plain.command) == ("/usr/local/bin/hook -x", "")
    assert context.resolve(forced).exists is True
    assert context.resolve(plain).exists is None


def test_file_named_without_tokens_is_read_once_for_all_accounts(
    tmp_path: Path,
) -> None:
    """A key file every account shares is read once and counts as root access."""
    context = linux_context(
        tmp_path,
        {
            "etc/ssh/sshd_config": "AuthorizedKeysFile /etc/ssh/shared_keys\n",
            "etc/ssh/shared_keys": _key("ops@jump"),
        },
    )

    findings = SshAuthorizedKeysFile(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        ("/etc/ssh/shared_keys", AccessLevel.ROOT)
    ]


def test_keyword_inside_a_match_block_counts(tmp_path: Path) -> None:
    """A pattern that applies to some logins still names key files to read."""
    config = "Match Group deploy\n    AuthorizedKeysFile /etc/ssh/deploy/%u\n"
    context = linux_context(
        tmp_path,
        {
            "etc/ssh/sshd_config": config,
            "etc/ssh/deploy/alice": _key("alice@ci"),
        },
    )

    paths = [finding.path for finding in SshAuthorizedKeysFile(context).run()]

    assert paths == ["/etc/ssh/deploy/alice"]


@pytest.mark.parametrize(
    "files",
    [
        pytest.param({"etc/ssh/sshd_config": "Port 22\n"}, id="keyword_absent"),
        pytest.param({}, id="configuration_absent"),
    ],
)
def test_host_without_the_keyword_yields_no_findings(
    tmp_path: Path, files: dict[str, str]
) -> None:
    """Without an AuthorizedKeysFile line no further key file is read."""
    context = linux_context(
        tmp_path, {**files, "etc/ssh/keys/alice": _key("alice@laptop")}
    )

    assert SshAuthorizedKeysFile(context).run() == []


def test_key_file_past_the_size_limit_is_recorded_as_lost(tmp_path: Path) -> None:
    """A key file padded past the limit yields no row and is named in the ledger."""
    context = linux_context(
        tmp_path,
        {
            "etc/ssh/sshd_config": "AuthorizedKeysFile /etc/ssh/keys/%u\n",
            "etc/ssh/keys/alice": _key("planted") + "#" * (4 << 20),
        },
    )

    assert SshAuthorizedKeysFile(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "ssh_authorized_keys_file",
        "/etc/ssh/keys/alice",
    )
    assert "exceeds 4194304 bytes" in failure.error


def test_first_line_of_the_keyword_is_the_one_in_force(tmp_path: Path) -> None:
    """sshd keeps the first AuthorizedKeysFile line, so a later one adds no file."""
    config = (
        "AuthorizedKeysFile /etc/ssh/keys/%u\nAuthorizedKeysFile /etc/ssh/late/%u\n"
    )
    context = linux_context(
        tmp_path,
        {
            "etc/ssh/sshd_config": config,
            "etc/ssh/keys/alice": _key("first"),
            "etc/ssh/late/alice": _key("late"),
        },
    )

    paths = [finding.path for finding in SshAuthorizedKeysFile(context).run()]

    assert paths == ["/etc/ssh/keys/alice"]


def test_line_that_names_no_file_leaves_the_next_one_in_force(tmp_path: Path) -> None:
    """A line whose argument is a comment names no file, so the next line counts."""
    config = (
        "AuthorizedKeysFile # moved below\n"
        "AuthorizedKeysFile /etc/ssh/keys/%u # /etc/ssh/old/%u\n"
        "AuthorizedKeysFile /etc/ssh/late/%u\n"
    )
    context = linux_context(
        tmp_path,
        {
            "etc/ssh/sshd_config": config,
            "etc/ssh/keys/alice": _key("in-force"),
            "etc/ssh/old/alice": _key("commented"),
            "etc/ssh/late/alice": _key("late"),
        },
    )

    paths = [finding.path for finding in SshAuthorizedKeysFile(context).run()]

    assert paths == ["/etc/ssh/keys/alice"]


@pytest.mark.parametrize(
    "refused",
    [
        pytest.param("%n", id="unknown_token"),
        pytest.param("%", id="percent_sign_at_the_end"),
    ],
)
def test_token_sshd_fails_to_fill_in_ends_its_line(
    tmp_path: Path, refused: str
) -> None:
    """sshd stops at a token it fails to fill in, so that file and later ones go."""
    config = (
        f"AuthorizedKeysFile /etc/ssh/a/%u /etc/ssh/b/{refused} /etc/ssh/c/%u\n"
        "Match User alice\n"
        "    AuthorizedKeysFile /etc/ssh/d/%u\n"
    )
    context = linux_context(
        tmp_path,
        {
            "etc/ssh/sshd_config": config,
            "etc/ssh/a/alice": _key("before"),
            _stored(f"/etc/ssh/b/{refused}"): _key("refused"),
            "etc/ssh/c/alice": _key("after"),
            "etc/ssh/d/alice": _key("other block"),
        },
    )

    paths = [finding.path for finding in SshAuthorizedKeysFile(context).run()]

    assert paths == ["/etc/ssh/a/alice", "/etc/ssh/d/alice"]


def test_quoted_pattern_keeps_its_blank(tmp_path: Path) -> None:
    """A pattern in double quotes may hold a blank and names one file per account."""
    config = 'AuthorizedKeysFile "/etc/ssh/key store/%u"\n'
    context = linux_context(
        tmp_path,
        {"etc/ssh/sshd_config": config, "etc/ssh/key store/alice": _key("spaced")},
    )

    paths = [finding.path for finding in SshAuthorizedKeysFile(context).run()]

    assert paths == ["/etc/ssh/key store/alice"]


@pytest.mark.parametrize(
    ("pattern", "key_file"),
    [
        pytest.param("~/.ssh/extra_keys", "/root/.ssh/extra_keys", id="tilde"),
        pytest.param("~//.ssh/extra_keys", "/root/.ssh/extra_keys", id="tilde_slashes"),
        pytest.param("~alice/.keys", "/home/alice/.keys", id="tilde_and_a_name"),
    ],
)
def test_tilde_names_one_file_for_all_accounts(
    tmp_path: Path, pattern: str, key_file: str
) -> None:
    """sshd fills ~ in for itself and ~name for that account, once for every login."""
    context = linux_context(
        tmp_path,
        {
            "etc/ssh/sshd_config": f"AuthorizedKeysFile {pattern}\n",
            key_file.lstrip("/"): _key("planted"),
            # Joined to each home, the pattern would name these files.
            "root/~/.ssh/extra_keys": _key("stray"),
            "home/alice/~alice/.keys": _key("stray"),
        },
    )

    findings = SshAuthorizedKeysFile(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        (key_file, AccessLevel.ROOT)
    ]
    assert findings[0].value.endswith("planted")


@pytest.mark.parametrize(
    ("accounts", "pattern"),
    [
        pytest.param(ACCOUNTS, "~mallory/keys", id="unknown_name"),
        pytest.param(
            "alice:x:1000:1000:Alice:/home/alice:/bin/bash\n",
            "~/keys",
            id="host_without_a_superuser",
        ),
    ],
)
def test_tilde_of_no_account_names_no_file(
    tmp_path: Path, accounts: str, pattern: str
) -> None:
    """sshd refuses a tilde it finds no account for, so the pattern names nothing."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": accounts,
            "etc/ssh/sshd_config": f"AuthorizedKeysFile {pattern}\n",
            "home/alice/~mallory/keys": _key("stray"),
            "home/alice/~/keys": _key("stray"),
        },
    )

    assert SshAuthorizedKeysFile(context).run() == []
    assert ledger.failures() == ()


@pytest.mark.parametrize(
    "patterns",
    [
        pytest.param(
            [f"/etc/ssh/keys/{number:02}/%u" for number in range(65)],
            id="more_patterns_than_the_scan_follows",
        ),
        pytest.param(
            ["/etc/ssh/keys/00/%u", "/etc/ssh/keys/64/" + "%u" * 2040],
            id="pattern_longer_than_a_path",
        ),
    ],
)
def test_patterns_past_the_limits_are_recorded_as_lost(
    tmp_path: Path, patterns: list[str]
) -> None:
    """The scan follows 64 patterns, each a path long at most, and records the cut."""
    context = linux_context(
        tmp_path,
        {
            "etc/ssh/sshd_config": "AuthorizedKeysFile " + " ".join(patterns) + "\n",
            "etc/ssh/keys/00/alice": _key("followed"),
            "etc/ssh/keys/64/alice": _key("beyond"),
        },
    )

    paths = [finding.path for finding in SshAuthorizedKeysFile(context).run()]

    assert paths == ["/etc/ssh/keys/00/alice"]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "ssh_authorized_keys_file",
        "/etc/ssh/sshd_config",
    )
    assert "left unread" in failure.error


def test_pattern_grown_past_a_path_names_no_file_for_the_account(
    tmp_path: Path,
) -> None:
    """A pattern that grows past 4096 bytes for an account names nothing for it."""
    long_name = "u" * 100_000
    patterns = [
        "/etc/ssh/keys/%u",
        *(f"k{number}" + "%u" * 2040 for number in range(63)),
    ]
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + f"{long_name}:x:1001:1001::/home/u:/bin/sh\n",
            "etc/ssh/sshd_config": "AuthorizedKeysFile " + " ".join(patterns) + "\n",
            "etc/ssh/keys/alice": _key("alice@laptop"),
        },
    )

    findings = SshAuthorizedKeysFile(context).run()

    assert [finding.path for finding in findings] == ["/etc/ssh/keys/alice"]
    assert ledger.failures() == ()


def test_relative_pattern_past_a_path_with_its_home_names_no_file(
    tmp_path: Path,
) -> None:
    """The home in front of a relative pattern counts toward the length of the path."""
    context = linux_context(
        tmp_path,
        {
            "etc/ssh/sshd_config": "AuthorizedKeysFile " + "k" * 4090 + "\n",
            "home/alice/.ssh/authorized_keys": _key("alice@laptop"),
        },
    )

    assert SshAuthorizedKeysFile(context).run() == []
    assert ledger.failures() == ()


def test_absolute_pattern_past_a_path_with_its_folder_names_no_file(
    tmp_path: Path,
) -> None:
    """The folder in front of a pattern's tokens counts toward the path's length."""
    folder = "d" * 100
    context = linux_context(
        tmp_path,
        {
            "etc/ssh/sshd_config": f"AuthorizedKeysFile /{folder}/%u/{'k' * 3990}\n",
            f"{folder}/alice/keep": "",
        },
    )

    assert SshAuthorizedKeysFile(context).run() == []
    assert ledger.failures() == ()


def test_folder_of_an_absolute_pattern_is_looked_up_once_for_all_accounts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A folder the tree lacks before a pattern's tokens rules out every account."""
    config = "AuthorizedKeysFile /k00/%u /k01/%u/keys\n"
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": _with_further_accounts("/home/u{number}"),
            "etc/ssh/sshd_config": config,
        },
    )
    resolved = _resolved_paths(context, monkeypatch)

    assert SshAuthorizedKeysFile(context).run() == []
    looked_up = [path for path in resolved if path.startswith("/k")]
    assert not any(path.startswith(("/k00/", "/k01/")) for path in looked_up)
    assert len(looked_up) == len(set(looked_up))


def test_files_of_many_accounts_in_one_folder_come_from_one_listing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Below a fixed folder only the names that folder lists are looked up."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": _with_further_accounts("/home/u{number}"),
            "etc/ssh/sshd_config": "AuthorizedKeysFile /etc/ssh/keys/%u\n",
            "etc/ssh/keys/alice": _key("alice@laptop"),
        },
    )
    resolved = _resolved_paths(context, monkeypatch)

    paths = [finding.path for finding in SshAuthorizedKeysFile(context).run()]

    assert paths == ["/etc/ssh/keys/alice"]
    assert {path for path in resolved if path.startswith("/etc/ssh/keys/")} == {
        "/etc/ssh/keys/alice"
    }


def test_pattern_below_a_home_the_tree_lacks_is_passed_over(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A relative pattern or one led by %h names nothing for a home the tree lacks."""
    config = "AuthorizedKeysFile .config/keys %h/.keys\n"
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": _with_further_accounts("/home/u{number}"),
            "etc/ssh/sshd_config": config,
            "home/alice/.keys": _key("alice@laptop"),
        },
    )
    resolved = _resolved_paths(context, monkeypatch)

    paths = [finding.path for finding in SshAuthorizedKeysFile(context).run()]

    assert paths == ["/home/alice/.keys"]
    assert {path for path in resolved if path.startswith("/home/u")} == {
        f"/home/u{number}" for number in range(_FURTHER_ACCOUNTS)
    }


def test_key_file_reached_under_two_spellings_of_a_home_is_read_once(
    tmp_path: Path,
) -> None:
    """Accounts whose homes spell one folder in several ways read its key file once."""
    accounts = ACCOUNTS + (
        "bob:x:1001:1001::/home/./alice:/bin/sh\n"
        "carol:x:1002:1002::/home//alice/:/bin/sh\n"
    )
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": accounts,
            "etc/ssh/sshd_config": "AuthorizedKeysFile .config/keys\n",
            "home/alice/.config/keys": _key("alice@laptop"),
        },
    )

    findings = SshAuthorizedKeysFile(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        ("/home/alice/.config/keys", AccessLevel.USER)
    ]


@pytest.mark.parametrize(
    ("pattern", "listed"),
    [
        pytest.param("%u", "alice", id="name"),
        pytest.param("%u.%U", "alice.1000", id="name_and_id"),
    ],
)
def test_accounts_of_an_absolute_pattern_come_from_its_folder_listing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pattern: str, listed: str
) -> None:
    """Below a fixed folder only the key file of a name the folder lists is located."""
    config = f"AuthorizedKeysFile /k00/{pattern} /k01/{pattern}\n"
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": _with_further_accounts("/h"),
            "etc/ssh/sshd_config": config,
            "k00/zz": "x\n",
            "k01/zz": "x\n",
            f"k01/{listed}": _key("alice@laptop"),
        },
    )
    located = _located_paths(monkeypatch)

    findings = SshAuthorizedKeysFile(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        (f"/k01/{listed}", AccessLevel.USER)
    ]
    assert [path for path in located if path.startswith(("/k00/", "/k01/"))] == [
        f"/k01/{listed}"
    ]


def test_relative_pattern_is_tried_in_the_homes_that_list_its_first_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A relative pattern is looked up only in a home that lists its first name."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": _with_further_accounts("/home/u{number}"),
            **{f"home/u{number}/.profile": "" for number in range(_FURTHER_ACCOUNTS)},
            "etc/ssh/sshd_config": "AuthorizedKeysFile .k00/x .k01/x\n",
            "home/alice/.k00/x": _key("alice@laptop"),
        },
    )
    resolved = _resolved_paths(context, monkeypatch)

    findings = SshAuthorizedKeysFile(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        ("/home/alice/.k00/x", AccessLevel.USER)
    ]
    assert {path for path in resolved if path.endswith(("/.k00/x", "/.k01/x"))} == {
        "/home/alice/.k00/x"
    }


def test_key_file_many_accounts_name_through_their_home_is_located_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fifty accounts sharing the home /h name one file through %h, located once."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": _with_further_accounts("/h"),
            "etc/ssh/sshd_config": "AuthorizedKeysFile /k00%h /k01%h\n",
            "k00/zz": "x\n",
            "k01/h": _key("shared@k01"),
        },
    )
    located = _located_paths(monkeypatch)

    findings = SshAuthorizedKeysFile(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        ("/k01/h", AccessLevel.USER)
    ]
    assert located.count("/k01/h") == 1


def test_pattern_text_is_read_a_fixed_number_of_times_for_any_count_of_accounts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pattern is cut at its tokens once, and an account adds up the lengths alone."""
    scanned: list[str] = []
    token = ssh_authorized_keys_file._TOKEN

    class RecordingToken:
        """The token expression of the check, noting each text it is asked to read."""

        def __getattr__(self, method: str) -> Callable[..., object]:
            """Return the expression's method, noting the text it reads."""
            search = getattr(token, method)

            def recording(*arguments: str) -> object:
                """Note the text and search it."""
                scanned.append(arguments[-1])
                return search(*arguments)

            return recording

    monkeypatch.setattr(ssh_authorized_keys_file, "_TOKEN", RecordingToken())
    patterns = ["k0" + "%u" * 2040, "/k01/" + "%u%U" * 1000]
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": _with_further_accounts("/home/u{number}"),
            **{f"home/u{number}/.profile": "" for number in range(_FURTHER_ACCOUNTS)},
            "etc/ssh/sshd_config": "AuthorizedKeysFile " + " ".join(patterns) + "\n",
            "k01/zz": "x\n",
        },
    )

    assert SshAuthorizedKeysFile(context).run() == []
    assert len(scanned) < _FURTHER_ACCOUNTS


@pytest.mark.parametrize(
    ("pattern", "key_file"),
    [
        pytest.param(
            "/etc/ssh/keys/%u/authorized_keys",
            "/etc/ssh/keys/alice/authorized_keys",
            id="folder_of_each_account",
        ),
        pytest.param("/etc/ssh/keys/%%%u", "/etc/ssh/keys/%alice", id="percent_sign"),
        pytest.param("/srv%h/keys", "/srv/home/alice/keys", id="home_inside"),
        pytest.param(
            "/etc/ssh/keys/%u.%U", "/etc/ssh/keys/alice.1000", id="name_and_id"
        ),
        pytest.param("%u.d/keys", "/home/alice/alice.d/keys", id="name_below_the_home"),
        pytest.param("%h.keys", "/home/alice.keys", id="home_beside_the_file"),
    ],
)
def test_pattern_with_its_token_inside_a_name_reads_the_file_of_each_account(
    tmp_path: Path, pattern: str, key_file: str
) -> None:
    """A token anywhere in a path names the key file of the account that logs in."""
    context = linux_context(
        tmp_path,
        {
            "etc/ssh/sshd_config": f"AuthorizedKeysFile {pattern}\n",
            _stored(key_file): _key("alice@laptop"),
        },
    )

    findings = SshAuthorizedKeysFile(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        (key_file, AccessLevel.USER)
    ]


@pytest.mark.parametrize(
    "pattern",
    [
        pytest.param("/etc/ssh/keys/%u/" + "%u" * 2000, id="absolute"),
        pytest.param("x" + "%u" * 2040, id="below_the_home"),
    ],
)
def test_pattern_grown_past_a_path_for_a_listed_account_names_nothing(
    tmp_path: Path, pattern: str
) -> None:
    """An account the listing names gets no key file once its path outgrows a path."""
    context = linux_context(
        tmp_path,
        {
            "etc/ssh/sshd_config": f"AuthorizedKeysFile {pattern}\n",
            "etc/ssh/keys/alice/keys": _key("alice@laptop"),
            "home/alice/.profile": "",
        },
    )

    assert SshAuthorizedKeysFile(context).run() == []
    assert ledger.failures() == ()


def test_home_the_account_list_lacks_names_no_file_through_a_user_id(
    tmp_path: Path,
) -> None:
    """The user ID behind an unlisted home is unknown, so %U names no file for it."""
    context = linux_context(
        tmp_path,
        {
            "etc/ssh/sshd_config": "AuthorizedKeysFile /etc/ssh/id/%U /etc/ssh/as/%u\n",
            "home/bob/.profile": "",
            "etc/ssh/id/-1": _key("unknown id"),
            "etc/ssh/as/bob": _key("bob@laptop"),
        },
    )

    findings = SshAuthorizedKeysFile(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        ("/etc/ssh/as/bob", AccessLevel.USER)
    ]


def test_folders_too_deep_to_walk_are_recorded_as_lost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The walks to the key files take so many looks, and the cut is recorded."""
    monkeypatch.setattr(ssh_authorized_keys_file, "_MAX_LOOKS", 1)
    folder = "d/" * 12
    context = linux_context(
        tmp_path,
        {
            "etc/ssh/sshd_config": f"AuthorizedKeysFile /{folder}%u\n",
            f"{folder}alice": _key("alice@laptop"),
        },
    )

    assert SshAuthorizedKeysFile(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "ssh_authorized_keys_file",
        "/etc/ssh/sshd_config",
    )
    assert "left unread" in failure.error


@pytest.mark.parametrize(
    ("link", "paths"),
    [
        pytest.param(
            "/etc/ssh/keys/root",
            [("/etc/ssh/keys/root", AccessLevel.ROOT)],
            id="file_of_another_account",
        ),
        pytest.param("/etc/ssh/keys/alice", [], id="file_of_the_same_account"),
    ],
)
def test_link_to_a_default_key_file_is_left_out_only_for_its_own_account(
    tmp_path: Path, link: str, paths: list[tuple[str, AccessLevel]]
) -> None:
    """A further file of root that leads to alice's default file is a row for root."""
    config = "AuthorizedKeysFile %h/.ssh/authorized_keys /etc/ssh/keys/%u\n"
    context = linked_context(
        tmp_path,
        {
            "etc/ssh/sshd_config": config,
            "root/.profile": "",
            "home/alice/.ssh/authorized_keys": _key("alice@laptop"),
            "etc/ssh/keys/.keep": "",
        },
        {link: "/home/alice/.ssh/authorized_keys"},
    )

    findings = SshAuthorizedKeysFile(context).run()

    assert [(f.path, f.access_gained) for f in findings] == paths


def test_deep_home_leaves_the_walk_budget_to_the_further_key_files(
    tmp_path: Path,
) -> None:
    """A home 320 folders deep costs the walks nothing, so alice's key file is a row."""
    deep = "/".join(["d"] * 320)
    context = linked_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + f"deep:x:3000:100::/{deep}:/bin/sh\n",
            "etc/ssh/sshd_config": "AuthorizedKeysFile /etc/ssh/keys/%u\n",
            "etc/ssh/keys/alice": _key("alice@laptop"),
        },
        {f"/{deep}/.marker": "/nowhere"},
    )

    paths = [finding.path for finding in SshAuthorizedKeysFile(context).run()]

    assert paths == ["/etc/ssh/keys/alice"]
    assert ledger.failures() == ()


@pytest.mark.parametrize(
    "config",
    [
        pytest.param("AuthorizedKeysFile /k00/a" + "%u" * 1000 + "\n", id="absolute"),
        pytest.param("AuthorizedKeysFile a" + "%u" * 1000 + "\n", id="below_the_home"),
    ],
)
def test_long_name_below_a_folder_costs_no_work_per_account(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, config: str
) -> None:
    """A first name past NAME_MAX rules the accounts out before any lookup or fill."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": _with_further_accounts("/home/u{number}"),
            "etc/ssh/sshd_config": config,
            "k00/zz": "x\n",
        },
    )
    named = _named_paths(monkeypatch)
    located = _located_paths(monkeypatch)

    assert SshAuthorizedKeysFile(context).run() == []
    assert len(named) < _FURTHER_ACCOUNTS
    assert [path for path in located if path.startswith("/home/u")] == []


@pytest.mark.parametrize(
    ("shape", "key_file"),
    [
        pytest.param("%h.k{number:02}", "/home/alice.k01", id="home_beside_the_file"),
        pytest.param("/k{number:02}%h", "/k01/home/alice", id="home_inside_a_folder"),
    ],
)
def test_home_between_fixed_texts_is_looked_up_in_the_listing_of_its_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, shape: str, key_file: str
) -> None:
    """Fifty homes the tree lacks name no path to locate, and alice's file is a row."""
    patterns = " ".join(shape.format(number=number) for number in range(2))
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": _with_further_accounts("/home/u{number}"),
            "etc/ssh/sshd_config": f"AuthorizedKeysFile {patterns}\n",
            "k00/zz": "x\n",
            key_file.lstrip("/"): _key("alice@laptop"),
        },
    )
    located = _located_paths(monkeypatch)

    findings = SshAuthorizedKeysFile(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        (key_file, AccessLevel.USER)
    ]
    assert [path for path in located if "/home/u" in path] == []


@pytest.mark.parametrize(
    ("extra", "paths"),
    [
        pytest.param("", ["/etc/ssh/keys/root"], id="one_line"),
        pytest.param(
            "Match User alice\n    AuthorizedKeysFile /etc/ssh/keys/%u\n",
            ["/etc/ssh/keys/root", "/etc/ssh/keys/alice"],
            id="other_line_for_the_account",
        ),
    ],
)
def test_relative_pattern_reaching_path_max_ends_its_line_for_the_account(
    tmp_path: Path, extra: str, paths: list[str]
) -> None:
    """sshd stops for alice, whose home makes the first path 4097 long, on that line."""
    config = "AuthorizedKeysFile " + "k" * 4085 + " /etc/ssh/keys/%u\n" + extra
    context = linux_context(
        tmp_path,
        {
            "etc/ssh/sshd_config": config,
            "etc/ssh/keys/root": _key("root@jump"),
            "etc/ssh/keys/alice": _key("alice@laptop"),
        },
    )

    found = [finding.path for finding in SshAuthorizedKeysFile(context).run()]

    assert found == paths


def test_account_sshd_stops_for_leaves_a_shared_file_to_the_next_account(
    tmp_path: Path,
) -> None:
    """With root stopped on the long first path, alice's login reads the shared file."""
    accounts = f"root:x:0:0::/{'r' * 4000}:/bin/sh\nalice:x:1000:1000::/home/alice:/s\n"
    config = "AuthorizedKeysFile " + "k" * 100 + " /etc/ssh/shared_keys\n"
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": accounts,
            "etc/ssh/sshd_config": config,
            "etc/ssh/shared_keys": _key("ops@jump"),
        },
    )

    findings = SshAuthorizedKeysFile(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        ("/etc/ssh/shared_keys", AccessLevel.USER)
    ]


def test_first_word_in_sorted_order_spells_the_path_of_a_shared_file(
    tmp_path: Path,
) -> None:
    """Of two words naming one file, the first in sorted order spells the row's path."""
    context = linux_context(
        tmp_path,
        {
            "etc/ssh/sshd_config": "AuthorizedKeysFile ~/k /sbin/../root/k\n",
            "sbin/.keep": "",
            "root/k": _key("root@k"),
        },
    )

    findings = SshAuthorizedKeysFile(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        ("/sbin/../root/k", AccessLevel.ROOT)
    ]


def test_home_led_pattern_filled_from_the_root_leaves_the_line_to_later_patterns(
    tmp_path: Path,
) -> None:
    """%h with a home from / makes the long path absolute, so sshd reads on."""
    config = "AuthorizedKeysFile %h" + "k" * 4085 + " /etc/ssh/keys/%u\n"
    context = linux_context(
        tmp_path,
        {
            "etc/ssh/sshd_config": config,
            "etc/ssh/keys/alice": _key("alice@laptop"),
        },
    )

    paths = [finding.path for finding in SshAuthorizedKeysFile(context).run()]

    assert paths == ["/etc/ssh/keys/alice"]


def test_home_with_slashes_leaves_its_names_to_the_walk(tmp_path: Path) -> None:
    """The slashes of a home split %h into short names, so bob's file is a row."""
    folders = "/".join(["a"] * 24)
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + "bob:x:1001:1001::/a:/bin/sh\n",
            "etc/ssh/sshd_config": "AuthorizedKeysFile /k/" + "%h" * 24 + "\n",
            f"k/{folders}": _key("bob@laptop"),
        },
    )

    findings = SshAuthorizedKeysFile(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        (f"/k//{folders}", AccessLevel.USER)
    ]


def test_home_at_the_root_puts_its_file_beside_the_home_at_the_root(
    tmp_path: Path,
) -> None:
    """With the home /, %h.keys is the absolute /.keys, which sshd reads."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + "sync:x:4:65534:sync:/:/bin/sync\n",
            "etc/ssh/sshd_config": "AuthorizedKeysFile %h.keys\n",
            ".keys": _key("planted"),
        },
    )

    findings = SshAuthorizedKeysFile(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        ("/.keys", AccessLevel.USER)
    ]


@pytest.mark.parametrize(
    ("home", "paths"),
    [
        pytest.param("", ["/etc/ssh/keys/alice"], id="empty_home"),
        pytest.param(
            "/", ["/etc/ssh/keys/alice", "/etc/ssh/keys/sync"], id="root_directory"
        ),
    ],
)
def test_home_led_long_path_ends_the_line_where_the_home_leaves_it_relative(
    tmp_path: Path, home: str, paths: list[str]
) -> None:
    """%h%u... stays relative with an empty home, so sshd stops on it; / reads on."""
    config = "AuthorizedKeysFile %h%u" + "k" * 4092 + " /etc/ssh/keys/%u\n"
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + f"sync:x:4:65534:sync:{home}:/bin/sync\n",
            "etc/ssh/sshd_config": config,
            "etc/ssh/keys/alice": _key("alice@laptop"),
            "etc/ssh/keys/sync": _key("planted"),
        },
    )

    found = [finding.path for finding in SshAuthorizedKeysFile(context).run()]

    assert found == paths


def test_accounts_of_one_name_resolve_through_the_first_entry_once_per_pattern(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Of fifty accounts named u, the first entry fills %U, as getpwnam gives sshd."""
    accounts = ACCOUNTS + "".join(
        f"u:x:{2000 + number}:100::/h:/bin/sh\n" for number in range(_FURTHER_ACCOUNTS)
    )
    listed = {
        f"k{folder:02}/u{number}": ""
        for folder in range(2)
        for number in range(_FURTHER_ACCOUNTS)
    }
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": accounts,
            "etc/ssh/sshd_config": "AuthorizedKeysFile /k00/%u%U /k01/%u%U\n",
            **listed,
            "k01/u2000": _key("u@k01"),
            "k01/u2003": _key("u@k01"),
        },
    )
    named = _named_paths(monkeypatch)

    findings = SshAuthorizedKeysFile(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        ("/k01/u2000", AccessLevel.USER)
    ]
    assert len(named) < 3 * _FURTHER_ACCOUNTS


def test_accounts_stopped_beside_a_long_line_take_one_pass_over_its_words(
    tmp_path: Path,
) -> None:
    """Four hundred accounts stopped on a pattern cost a line of 300000 words once."""
    stopped = "".join(
        f"s{number}:x:{2000 + number}:100::/{'h' * 4094}{number}:/bin/sh\n"
        for number in range(400)
    )
    config = (
        "AuthorizedKeysFile " + "/a " * 300_000 + "\n"
        "Match User s1\n    AuthorizedKeysFile k /etc/ssh/keys/%u\n"
    )
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + stopped,
            "etc/ssh/sshd_config": config,
            "etc/ssh/keys/alice": _key("alice@laptop"),
            "etc/ssh/keys/s1": _key("planted"),
        },
    )

    started = time.perf_counter()
    paths = [finding.path for finding in SshAuthorizedKeysFile(context).run()]

    assert time.perf_counter() - started < _TIME_LIMIT_SECONDS
    assert paths == ["/etc/ssh/keys/alice"]


def test_relative_pattern_past_path_max_ends_its_line(tmp_path: Path) -> None:
    """sshd stops on a relative word too long to follow, so the next word is unread."""
    config = "AuthorizedKeysFile " + "k" * 5000 + " /etc/ssh/keys/%u\n"
    context = linux_context(
        tmp_path,
        {
            "etc/ssh/sshd_config": config,
            "home/alice/.profile": "",
            "etc/ssh/keys/alice": _key("alice@laptop"),
        },
    )

    assert SshAuthorizedKeysFile(context).run() == []
    (failure,) = ledger.failures()
    assert "left unread" in failure.error


@pytest.mark.parametrize(
    ("letter", "paths"),
    [
        pytest.param("e", ["/etc/ssh/keys/wide"], id="one_byte_letters"),
        pytest.param("\u00e9", [], id="two_byte_letters"),
    ],
)
def test_path_max_counts_the_bytes_of_the_home(
    tmp_path: Path, letter: str, paths: list[str]
) -> None:
    """A home of 2000 two-byte letters takes the first path past PATH_MAX in bytes."""
    config = "AuthorizedKeysFile " + "k" * 100 + " /etc/ssh/keys/%u\n"
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": ACCOUNTS + f"wide:x:3000:100::/{letter * 2000}:/bin/sh\n",
            "etc/ssh/sshd_config": config,
            "etc/ssh/keys/wide": _key("wide@laptop"),
        },
    )

    found = [finding.path for finding in SshAuthorizedKeysFile(context).run()]

    assert found == paths


def test_tree_without_accounts_yields_no_findings(tmp_path: Path) -> None:
    """Without /etc/passwd, /home and /root no account logs in through a key file."""
    root = make_tree(
        tmp_path / "image",
        {
            "etc/ssh/sshd_config": "AuthorizedKeysFile /etc/ssh/keys/%u\n",
            "etc/ssh/keys/alice": _key("alice@laptop"),
        },
    )
    context = build_context(root, hostname="LAB")

    assert context.accounts == ()
    assert SshAuthorizedKeysFile(context).run() == []
