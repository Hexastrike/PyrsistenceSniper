"""Tests for linux/ssh_config.py: keywords, blocks and included files."""

from __future__ import annotations

import sys
from collections.abc import Iterable
from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.linux import ssh_config
from pyrsistencesniper.linux.context import LinuxContext
from pyrsistencesniper.linux.ssh_config import (
    Setting,
    first_values,
    read_settings,
    tilde_homes,
    without_tilde,
    words,
)
from pyrsistencesniper.posix.filesystem import encode_component
from pyrsistencesniper.posix.passwd import Account

from ..plugins.linux.conftest import ACCOUNTS, linux_context
from ..plugins.linux.trees import linked_context
from ..posix.conftest import body_line, make_tree

_CHECK_ID = "probe"
_DAEMON_CONFIG = "/etc/ssh/sshd_config"
_DAEMON_FILE = _DAEMON_CONFIG.lstrip("/")
_CLIENT_CONFIG = "/etc/ssh/ssh_config"
_CLIENT_FILE = _CLIENT_CONFIG.lstrip("/")
_USER_HOME = "/home/alice"
_USER_CONFIG = f"{_USER_HOME}/.ssh/config"
_USER_FILE = _USER_CONFIG.lstrip("/")
_PASSWD_WITH_BOB = (
    f"{ACCOUNTS}bob:x:1001:1001::/srv/bob:/bin/sh\n"
    "bob:x:1002:1002::/srv/second-bob:/bin/sh\n"
    "net:x:1003:1003::/:/bin/sh\n"
)
_MAX_FILE_BYTES = ssh_config._MAX_FILE_BYTES
_DROP_INS = "Include /etc/ssh/sshd_config.d/*.conf\n"


def _daemon_settings(tmp_path: Path, files: dict[str, str]) -> list[Setting]:
    """Return what sshd_config holds in a tree built from the given files."""
    return read_settings(linux_context(tmp_path, files), _DAEMON_CONFIG, _CHECK_ID)


def _user_settings(
    context: LinuxContext,
    name: str,
    shared: dict[tuple[str, str], list[Setting]] | None = None,
) -> list[Setting]:
    """Return what the client configuration of one account below /home holds."""
    home = f"/home/{name}"
    return read_settings(
        context, f"{home}/.ssh/config", _CHECK_ID, home=home, client=True, shared=shared
    )


def _context_with_bytes(
    tmp_path: Path, file: str, content: bytes, files: dict[str, str]
) -> LinuxContext:
    """Build a tree from the given files and one more file that holds these bytes."""
    context = linux_context(tmp_path, {file: "", **files})
    (context.root / file).write_bytes(content)
    return context


def _recorded_reads(
    context: LinuxContext, monkeypatch: pytest.MonkeyPatch
) -> list[str]:
    """Return the list of files that the reader opens from now on."""
    opened: list[str] = []
    read_bytes = context.filesystem.read_bytes

    def recording(image_path: str, limit: int) -> bytes | None:
        """Note the file and read it as the tree does."""
        opened.append(image_path)
        return read_bytes(image_path, limit)

    monkeypatch.setattr(context.filesystem, "read_bytes", recording)
    return opened


@pytest.mark.parametrize(
    ("line", "keyword", "argument"),
    [
        pytest.param(
            "ForceCommand /opt/agent/gate --log",
            "forcecommand",
            "/opt/agent/gate --log",
            id="lower_cased_keyword",
        ),
        pytest.param(
            'Banner "/etc/issue net"',
            "banner",
            '"/etc/issue net"',
            id="quoted_argument",
        ),
        pytest.param("PermitRootLogin=no", "permitrootlogin", "no", id="equals_sign"),
        pytest.param(
            "PermitRootLogin = no", "permitrootlogin", "no", id="spaced_equals_sign"
        ),
    ],
)
def test_line_is_split_into_a_lower_cased_keyword_and_its_argument(
    tmp_path: Path, line: str, keyword: str, argument: str
) -> None:
    """A line is split into a lower-cased keyword and its argument as written."""
    settings = _daemon_settings(tmp_path, {_DAEMON_FILE: line + "\n"})

    assert settings == [Setting(_DAEMON_CONFIG, "", keyword, argument)]


def test_keyword_is_lowered_in_its_ascii_letters_alone(tmp_path: Path) -> None:
    """OpenSSH lowers ASCII letters alone, so a Kelvin sign keeps a keyword unknown."""
    config = "Authorized\u212aeysCommand /opt/agent/keys\n"

    settings = _daemon_settings(tmp_path, {_DAEMON_FILE: config})

    assert [setting.keyword for setting in settings] == ["authorized\u212aeyscommand"]


def test_comment_and_blank_lines_yield_no_setting(tmp_path: Path) -> None:
    """A comment line and a blank line hold no keyword."""
    config = "# ForceCommand /opt/agent/gate\n\n    \nPort 22\n"

    settings = _daemon_settings(tmp_path, {_DAEMON_FILE: config})

    assert settings == [Setting(_DAEMON_CONFIG, "", "port", "22")]


def test_keyword_carries_the_block_line_that_it_stands_below(tmp_path: Path) -> None:
    """A Host or Match line is the block of what follows, until the next such line."""
    config = (
        "Compression yes\n"
        "Host jump\n    ProxyCommand /opt/agent/proxy\n"
        "Match user alice\n    LocalCommand /opt/agent/local.sh\n"
    )
    context = linux_context(tmp_path, {_CLIENT_FILE: config})

    settings = read_settings(context, _CLIENT_CONFIG, _CHECK_ID, client=True)

    assert [(setting.block, setting.keyword) for setting in settings] == [
        ("", "compression"),
        ("Host jump", "host"),
        ("Host jump", "proxycommand"),
        ("Match user alice", "match"),
        ("Match user alice", "localcommand"),
    ]


def test_label_names_the_keyword_and_the_block_that_it_stands_in() -> None:
    """A label is the keyword's name, followed by its block when it stands in one."""
    top = Setting(_DAEMON_CONFIG, "", "forcecommand", "/opt/agent/gate")
    matched = Setting(_DAEMON_CONFIG, "Match User bob", "forcecommand", "/opt/bob.sh")

    assert top.label("ForceCommand") == "ForceCommand"
    assert matched.label("ForceCommand") == "ForceCommand, Match User bob"


def test_include_with_a_wildcard_reads_every_matching_file(tmp_path: Path) -> None:
    """Files that an Include pattern matches are read sorted, each under its path."""
    settings = _daemon_settings(
        tmp_path,
        {
            _DAEMON_FILE: _DROP_INS + "Port 22\n",
            "etc/ssh/sshd_config.d/20-auth.conf": "PasswordAuthentication no\n",
            "etc/ssh/sshd_config.d/10-root.conf": "PermitRootLogin no\n",
            "etc/ssh/sshd_config.d/notes.txt": "Banner /etc/issue\n",
        },
    )

    assert [(setting.file, setting.keyword) for setting in settings] == [
        ("/etc/ssh/sshd_config.d/10-root.conf", "permitrootlogin"),
        ("/etc/ssh/sshd_config.d/20-auth.conf", "passwordauthentication"),
        (_DAEMON_CONFIG, "port"),
    ]


def test_client_include_without_a_directory_is_read_beside_its_configuration(
    tmp_path: Path,
) -> None:
    """ssh reads a bare name from /etc/ssh or from the .ssh folder of the home given."""
    context = linux_context(
        tmp_path,
        {
            _CLIENT_FILE: "Include extra.conf\n",
            "etc/ssh/extra.conf": "ProxyCommand /opt/agent/system-proxy\n",
            _USER_FILE: "Include extra.conf\n",
            "home/alice/.ssh/extra.conf": "ProxyCommand /home/alice/bin/proxy\n",
        },
    )

    system = read_settings(context, _CLIENT_CONFIG, _CHECK_ID, client=True)
    user = _user_settings(context, "alice")

    assert [setting.file for setting in system] == ["/etc/ssh/extra.conf"]
    assert [setting.file for setting in user] == ["/home/alice/.ssh/extra.conf"]


def test_include_line_with_several_patterns_reads_each_of_them(tmp_path: Path) -> None:
    """Every pattern of one Include line is followed, with or without quotes."""
    settings = _daemon_settings(
        tmp_path,
        {
            _DAEMON_FILE: 'Include one.conf "two.conf" /etc/ssh/more/*.conf\n',
            "etc/ssh/one.conf": "Port 22\n",
            "etc/ssh/two.conf": "Port 2222\n",
            "etc/ssh/more/three.conf": "Port 8022\n",
        },
    )

    assert [setting.file for setting in settings] == [
        "/etc/ssh/one.conf",
        "/etc/ssh/two.conf",
        "/etc/ssh/more/three.conf",
    ]


def test_client_tilde_include_is_the_home_and_skipped_in_the_system_file(
    tmp_path: Path,
) -> None:
    """ssh reads ~/ of a user file from its home; ~/ of the system file is skipped."""
    context = linux_context(
        tmp_path,
        {
            _CLIENT_FILE: "Include ~/.ssh/work.conf\n",
            ".ssh/work.conf": "ProxyCommand /opt/agent/stray-proxy\n",
            _USER_FILE: "Include ~/.ssh/work.conf\n",
            "home/alice/.ssh/work.conf": "ProxyCommand /home/alice/bin/proxy\n",
        },
    )

    system = read_settings(context, _CLIENT_CONFIG, _CHECK_ID, client=True)
    user = _user_settings(context, "alice")

    assert system == []
    assert [setting.file for setting in user] == ["/home/alice/.ssh/work.conf"]


@pytest.mark.parametrize(
    "word",
    [
        pytest.param("~bob/evil.conf", id="name"),
        pytest.param("~b\\ob/evil.conf", id="name_with_an_escaped_letter"),
        pytest.param("~bob//evil.conf", id="slashes_behind_the_name"),
        pytest.param("~net/srv/bob/evil.conf", id="account_whose_home_is_the_root"),
    ],
)
def test_client_include_led_by_a_tilde_name_reads_that_account_home(
    tmp_path: Path, word: str
) -> None:
    """ssh fills ~name in with the home of the first account of that name."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": _PASSWD_WITH_BOB,
            _USER_FILE: f"Include {word}\n",
            "srv/bob/evil.conf": "ProxyCommand /from-bob\n",
            "srv/second-bob/evil.conf": "ProxyCommand /from-second-bob\n",
            "home/alice/.ssh/~bob/evil.conf": "ProxyCommand /from-alice-ssh\n",
        },
    )

    settings = _user_settings(context, "alice")

    assert [(setting.file, setting.argument) for setting in settings] == [
        ("/srv/bob/evil.conf", "/from-bob")
    ]


def test_client_include_led_by_an_unknown_tilde_name_is_skipped(
    tmp_path: Path,
) -> None:
    """A ~name word naming no account is skipped: ssh globs it in its working folder."""
    context = linux_context(
        tmp_path,
        {
            _USER_FILE: "Include ~mallory/evil.conf\n",
            "home/alice/.ssh/~mallory/evil.conf": "ProxyCommand /from-alice-ssh\n",
        },
    )

    assert _user_settings(context, "alice") == []


def test_system_client_include_led_by_a_tilde_name_is_skipped(tmp_path: Path) -> None:
    """In the system file a ~name word is skipped like a ~/ word."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": _PASSWD_WITH_BOB,
            _CLIENT_FILE: "Include ~bob/evil.conf\n",
            "srv/bob/evil.conf": "ProxyCommand /from-bob\n",
            "etc/ssh/~bob/evil.conf": "ProxyCommand /from-etc-ssh\n",
        },
    )

    assert read_settings(context, _CLIENT_CONFIG, _CHECK_ID, client=True) == []


def test_client_include_of_a_lone_tilde_names_the_home_folder(tmp_path: Path) -> None:
    """A lone ~ names the home folder itself, which holds no settings."""
    context = linux_context(
        tmp_path,
        {
            _USER_FILE: "Include ~\nProxyCommand /after\n",
            "home/alice/.ssh/~": "ProxyCommand /from-alice-ssh\n",
        },
    )

    settings = _user_settings(context, "alice")

    assert settings == [Setting(_USER_CONFIG, "", "proxycommand", "/after")]
    assert ledger.failures() == ()


def test_tilde_names_of_several_reads_map_the_accounts_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reads of one context map account names to homes once, for every ~name word."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": _PASSWD_WITH_BOB,
            _USER_FILE: "Include ~bob/a.conf ~net/b.conf\n",
            "home/carol/.ssh/config": "Include ~bob/c.conf\n",
        },
    )
    mapped: list[Iterable[Account]] = []

    def recording(accounts: Iterable[Account]) -> dict[str, str]:
        """Note the accounts and map them as the module does."""
        mapped.append(accounts)
        return tilde_homes(accounts)

    monkeypatch.setattr(ssh_config, "tilde_homes", recording)

    for name in ("alice", "carol"):
        _user_settings(context, name)

    assert mapped == [context.accounts]


@pytest.mark.parametrize("word", ["~/x.conf", "~x.conf"])
def test_daemon_include_led_by_a_tilde_is_read_from_the_root(
    tmp_path: Path, word: str
) -> None:
    """sshd globs an Include word led by ~ as written, from / where it starts."""
    settings = _daemon_settings(
        tmp_path,
        {
            _DAEMON_FILE: f"Include {word}\n",
            word: "ForceCommand /from-root\n",
            f"etc/ssh/{word}": "ForceCommand /from-etc-ssh\n",
        },
    )

    assert [(setting.file, setting.argument) for setting in settings] == [
        (f"/{word}", "/from-root")
    ]


def test_include_below_a_home_holding_a_backslash_reads_that_home(
    tmp_path: Path,
) -> None:
    """ssh globs a home's backslash as written: it fills ~ in after the escapes."""
    name = "e\\ve"
    home = f"/home/{name}"
    stored_home = f"home/{encode_component(name)}"
    planted = {
        f"{folder}/{file}": "ProxyCommand /opt/agent/proxy\n"
        for folder in (stored_home, "home/eve")
        for file in (".ssh/rel.conf", "own.conf", "named.conf")
    }
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": f"{ACCOUNTS}eve:x:1001:1001::{home}:/bin/sh\n",
            f"{stored_home}/.ssh/config": "Include rel.conf\nInclude ~/own.conf\n",
            _USER_FILE: "Include ~eve/named.conf\n",
            **planted,
        },
    )

    eve = read_settings(
        context, f"{home}/.ssh/config", _CHECK_ID, home=home, client=True
    )
    alice = _user_settings(context, "alice")

    assert [setting.file for setting in (*eve, *alice)] == [
        f"{home}/.ssh/rel.conf",
        f"{home}/own.conf",
        f"{home}/named.conf",
    ]


def test_file_that_includes_itself_is_read_once(tmp_path: Path) -> None:
    """A file opened before is left out of every later Include, so a loop ends."""
    settings = _daemon_settings(
        tmp_path,
        {
            _DAEMON_FILE: "Include sshd_config extra.conf\nPort 22\n",
            "etc/ssh/extra.conf": "Include extra.conf sshd_config\nBanner /etc/issue\n",
        },
    )

    assert [(setting.file, setting.keyword) for setting in settings] == [
        ("/etc/ssh/extra.conf", "banner"),
        (_DAEMON_CONFIG, "port"),
    ]


def test_included_file_inherits_the_block_of_its_include_line(tmp_path: Path) -> None:
    """An included file starts in its Include line's block and leaves it unchanged."""
    settings = _daemon_settings(
        tmp_path,
        {
            _DAEMON_FILE: (
                "Match User bob\n    Include bob.conf\n    X11Forwarding no\n"
            ),
            "etc/ssh/bob.conf": (
                "ForceCommand /opt/agent/bob.sh\n"
                "Match User carol\n    ForceCommand /opt/agent/carol.sh\n"
            ),
        },
    )

    assert [(s.file, s.block, s.keyword) for s in settings] == [
        (_DAEMON_CONFIG, "Match User bob", "match"),
        ("/etc/ssh/bob.conf", "Match User bob", "forcecommand"),
        ("/etc/ssh/bob.conf", "Match User carol", "match"),
        ("/etc/ssh/bob.conf", "Match User carol", "forcecommand"),
        (_DAEMON_CONFIG, "Match User bob", "x11forwarding"),
    ]


def test_includes_are_followed_sixteen_files_deep(tmp_path: Path) -> None:
    """A chain of includes is read sixteen files deep, the most that OpenSSH accepts."""
    files = {
        f"etc/ssh/{depth}.conf": f"Include {depth + 1}.conf\nPort {depth}\n"
        for depth in range(1, 19)
    }
    files[_DAEMON_FILE] = "Include 1.conf\n"

    settings = _daemon_settings(tmp_path, files)

    assert [setting.file for setting in settings] == [
        f"/etc/ssh/{depth}.conf" for depth in range(16, 0, -1)
    ]


def test_configuration_past_the_size_limit_is_recorded_as_lost(tmp_path: Path) -> None:
    """A file past the limit yields no setting and is recorded under the caller's id."""
    padded = "ForceCommand /opt/implant\n" + "#" * _MAX_FILE_BYTES

    assert _daemon_settings(tmp_path, {_DAEMON_FILE: padded}) == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (_CHECK_ID, _DAEMON_CONFIG)
    assert f"exceeds {_MAX_FILE_BYTES} bytes" in failure.error


def test_absent_configuration_yields_no_settings(tmp_path: Path) -> None:
    """A host without the file yields no settings and leaves the ledger empty."""
    assert _daemon_settings(tmp_path, {}) == []
    assert ledger.failures() == ()


def test_first_values_keeps_the_first_setting_of_each_place(tmp_path: Path) -> None:
    """OpenSSH uses the first value of a keyword in the file and in each block."""
    text = (
        "ForceCommand /opt/first\nForceCommand /opt/second\n"
        "Match User bob\n    ForceCommand /opt/bob\n    ForceCommand /opt/late\n"
    )
    settings = _daemon_settings(tmp_path, {_DAEMON_FILE: text})

    in_force = first_values(settings)

    assert in_force["", "forcecommand"].argument == "/opt/first"
    assert in_force["Match User bob", "forcecommand"].argument == "/opt/bob"


def test_file_named_twice_on_one_include_line_is_read_once(tmp_path: Path) -> None:
    """A file that an earlier pattern of the same line pulled in is read once."""
    settings = _daemon_settings(
        tmp_path,
        {
            _DAEMON_FILE: "Include a.conf b.conf\n",
            "etc/ssh/a.conf": "Include b.conf\nPort 1\n",
            "etc/ssh/b.conf": "Port 2\n",
        },
    )

    assert [(setting.file, setting.argument) for setting in settings] == [
        ("/etc/ssh/b.conf", "2"),
        ("/etc/ssh/a.conf", "1"),
    ]


@pytest.mark.parametrize(
    ("line", "argument"),
    [
        pytest.param('"ForceCommand" /opt/implant', "/opt/implant", id="quoted"),
        pytest.param(
            'Force"Command" /opt/implant', "/opt/implant", id="quote_inside_it"
        ),
        pytest.param(
            "ForceCommand\r/opt/implant", "/opt/implant", id="carriage_return_after_it"
        ),
        pytest.param(
            '"ForceCommand"=/opt/implant', "=/opt/implant", id="equals_sign_after_quote"
        ),
        pytest.param(
            "ForceCommand==/opt/implant", "=/opt/implant", id="second_equals_sign"
        ),
        pytest.param("=ForceCommand /opt/implant", "/opt/implant", id="equals_first"),
        pytest.param(
            '"" ForceCommand /opt/implant', "/opt/implant", id="empty_quotes_first"
        ),
        pytest.param(
            " \t\r ForceCommand /opt/implant \t\r\x0c",
            "/opt/implant",
            id="blanks_around_the_line",
        ),
    ],
)
def test_keyword_is_read_in_the_spellings_that_openssh_accepts(
    tmp_path: Path, line: str, argument: str
) -> None:
    """A keyword counts in the spellings that OpenSSH takes: quoted, by =, before CR."""
    settings = _daemon_settings(tmp_path, {_DAEMON_FILE: line + "\n"})

    assert settings == [Setting(_DAEMON_CONFIG, "", "forcecommand", argument)]


@pytest.mark.parametrize(
    ("client", "config", "keyword", "expected"),
    [
        pytest.param(
            False,
            _DAEMON_CONFIG,
            "ForceCommand",
            [("forcecommand", "/opt/implant")],
            id="daemon",
        ),
        pytest.param(True, _USER_CONFIG, "ProxyCommand", [], id="client"),
    ],
)
def test_empty_quotes_behind_leading_blanks_hide_the_keyword_from_the_client(
    tmp_path: Path,
    client: bool,
    config: str,
    keyword: str,
    expected: list[tuple[str, str]],
) -> None:
    """sshd drops the blanks that start a line, so it alone reads past such quotes."""
    line = f'  ""  {keyword} /opt/implant\n'
    context = linux_context(tmp_path, {config.lstrip("/"): line})

    settings = read_settings(context, config, _CHECK_ID, home=_USER_HOME, client=client)

    assert [(setting.keyword, setting.argument) for setting in settings] == expected


@pytest.mark.parametrize(
    "character",
    [
        pytest.param("\x0c", id="form_feed"),
        pytest.param("\x0b", id="vertical_tab"),
        pytest.param("\r", id="carriage_return"),
        pytest.param("\x1c", id="file_separator"),
        pytest.param("\u0085", id="next_line"),
        pytest.param("\u2028", id="line_separator"),
    ],
)
def test_line_ends_at_a_line_feed_alone(tmp_path: Path, character: str) -> None:
    """A comment runs on to its line feed, past any other character that parts lines."""
    config = f"# managed{character}ForceCommand none\nForceCommand /opt/implant\n"

    settings = _daemon_settings(tmp_path, {_DAEMON_FILE: config})

    assert settings == [Setting(_DAEMON_CONFIG, "", "forcecommand", "/opt/implant")]


@pytest.mark.parametrize(
    "line",
    [
        pytest.param("ForceCommand", id="keyword_alone"),
        pytest.param("ForceCommand=", id="keyword_and_equals_sign"),
        pytest.param('"ForceCommand /opt/first', id="quote_left_open"),
        pytest.param("==ForceCommand /opt/first", id="two_equals_signs_first"),
        pytest.param('"#ForceCommand" /opt/first', id="quoted_comment_mark"),
    ],
)
def test_line_without_keyword_or_argument_sets_nothing(
    tmp_path: Path, line: str
) -> None:
    """A line yielding no keyword and argument sets nothing, and a later line counts."""
    config = f"{line}\nForceCommand /opt/implant\n"

    settings = _daemon_settings(tmp_path, {_DAEMON_FILE: config})

    assert settings == [Setting(_DAEMON_CONFIG, "", "forcecommand", "/opt/implant")]


def test_include_wildcard_passes_over_a_name_with_a_leading_period(
    tmp_path: Path,
) -> None:
    """Include follows glob(7): a star leaves out a name that starts with a period."""
    settings = _daemon_settings(
        tmp_path,
        {
            _DAEMON_FILE: _DROP_INS,
            "etc/ssh/sshd_config.d/.a.conf": "ForceCommand none\n",
            "etc/ssh/sshd_config.d/50-x.conf": "ForceCommand /opt/implant\n",
        },
    )

    assert [(setting.file, setting.argument) for setting in settings] == [
        ("/etc/ssh/sshd_config.d/50-x.conf", "/opt/implant")
    ]


def test_include_with_a_bracket_set_reads_the_matching_files(tmp_path: Path) -> None:
    """Include follows glob(7): a bracket set stands for one of its characters."""
    settings = _daemon_settings(
        tmp_path,
        {
            _DAEMON_FILE: "Include /etc/ssh/sshd_config.d/0[12].conf\n",
            "etc/ssh/sshd_config.d/01.conf": "ForceCommand /opt/bracket\n",
            "etc/ssh/sshd_config.d/03.conf": "Banner /etc/issue\n",
        },
    )

    assert [(setting.file, setting.argument) for setting in settings] == [
        ("/etc/ssh/sshd_config.d/01.conf", "/opt/bracket")
    ]


def test_include_path_keeps_its_backslash_for_the_pattern(tmp_path: Path) -> None:
    """A backslash before a letter stays in the word, and glob(7) drops it there."""
    settings = _daemon_settings(
        tmp_path,
        {
            _DAEMON_FILE: "Include /etc/ssh/e\\xtra.conf\n",
            "etc/ssh/extra.conf": "Port 2222\n",
        },
    )

    assert [setting.file for setting in settings] == ["/etc/ssh/extra.conf"]


def test_include_reads_its_files_in_the_order_of_their_bytes(tmp_path: Path) -> None:
    """Files of one pattern are read in glob() order: sorted by their bytes."""
    settings = _daemon_settings(
        tmp_path,
        {
            _DAEMON_FILE: "Include /etc/ssh/*/x.conf\n",
            "etc/ssh/a/x.conf": "ForceCommand /opt/a\n",
            "etc/ssh/a.d/x.conf": "ForceCommand /opt/a.d\n",
        },
    )

    assert [setting.file for setting in settings] == [
        "/etc/ssh/a.d/x.conf",
        "/etc/ssh/a/x.conf",
    ]


def test_file_included_below_two_blocks_is_read_in_each(tmp_path: Path) -> None:
    """Every Include line reads its files in its own block."""
    config = (
        "Match User alice\n"
        "    ForceCommand /usr/local/bin/alice-gate\n"
        "    Include /etc/ssh/restricted.conf\n"
        "Match User bob\n"
        "    Include /etc/ssh/restricted.conf\n"
    )
    settings = _daemon_settings(
        tmp_path,
        {
            _DAEMON_FILE: config,
            "etc/ssh/restricted.conf": "ForceCommand /usr/local/bin/gate\n",
        },
    )

    assert [(s.file, s.block, s.keyword) for s in settings] == [
        (_DAEMON_CONFIG, "Match User alice", "match"),
        (_DAEMON_CONFIG, "Match User alice", "forcecommand"),
        ("/etc/ssh/restricted.conf", "Match User alice", "forcecommand"),
        (_DAEMON_CONFIG, "Match User bob", "match"),
        ("/etc/ssh/restricted.conf", "Match User bob", "forcecommand"),
    ]


def test_file_named_under_several_spellings_is_read_once(tmp_path: Path) -> None:
    """Spellings of one path with extra slashes and parent steps name one file."""
    config = (
        "Include /etc/ssh/b.conf /etc/ssh/x/../b.conf /etc/ssh//b.conf\n"
        "Include /0/../etc/ssh/sshd_config /etc/ssh/./sshd_config\n"
        "Port 22\n"
    )
    settings = _daemon_settings(
        tmp_path, {_DAEMON_FILE: config, "etc/ssh/b.conf": "Port 2222\n"}
    )

    assert [(setting.file, setting.argument) for setting in settings] == [
        ("/etc/ssh/b.conf", "2222"),
        (_DAEMON_CONFIG, "22"),
    ]


def test_file_that_two_blocks_include_under_two_spellings_keeps_the_first_spelling(
    tmp_path: Path,
) -> None:
    """A file that two blocks include under two spellings keeps the first spelling."""
    config = (
        "Match User a\nInclude /etc/ssh/x.conf\n"
        "Match User b\nInclude /etc/ssh/d/../x.conf\n"
    )
    settings = _daemon_settings(
        tmp_path,
        {
            _DAEMON_FILE: config,
            "etc/ssh/x.conf": "ForceCommand /opt/agent/gate\n",
            "etc/ssh/d/placeholder": "",
        },
    )

    assert [(s.file, s.block) for s in settings if s.keyword == "forcecommand"] == [
        ("/etc/ssh/x.conf", "Match User a"),
        ("/etc/ssh/x.conf", "Match User b"),
    ]


def test_pattern_of_a_later_include_line_is_expanded_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pattern that a second Include line spells is taken from its first expansion."""
    config = f"Match User a\n{_DROP_INS}Match User b\n{_DROP_INS}"
    context = linux_context(
        tmp_path,
        {
            _DAEMON_FILE: config,
            "etc/ssh/sshd_config.d/50-x.conf": "ForceCommand /opt/agent/gate\n",
        },
    )
    listed: list[str] = []
    list_names = context.filesystem.list_names

    def recording(path: str) -> list[str]:
        """Note the directory and list it as the tree does."""
        listed.append(path)
        return list_names(path)

    monkeypatch.setattr(context.filesystem, "list_names", recording)

    settings = read_settings(context, _DAEMON_CONFIG, _CHECK_ID)

    assert [s.block for s in settings if s.keyword == "forcecommand"] == [
        "Match User a",
        "Match User b",
    ]
    assert listed == ["/etc/ssh/sshd_config.d"]


def test_include_words_and_files_past_the_limit_are_recorded_as_lost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each Include word and each file read counts, and the cut is recorded."""
    monkeypatch.setattr(ssh_config, "_MAX_INCLUDE_WORDS_AND_FILES", 3)
    settings = _daemon_settings(
        tmp_path,
        {
            _DAEMON_FILE: "Include a.conf b.conf\nInclude c.conf\nPort 22\n",
            "etc/ssh/a.conf": "Port 1\n",
            "etc/ssh/b.conf": "Port 2\n",
            "etc/ssh/c.conf": "Port 3\n",
        },
    )

    assert [setting.file for setting in settings] == [
        "/etc/ssh/a.conf",
        _DAEMON_CONFIG,
    ]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (_CHECK_ID, _DAEMON_CONFIG)
    assert "Include words and included files" in failure.error
    assert "left unread" in failure.error


def test_text_of_included_files_past_the_limit_is_recorded_as_lost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A file counts its bytes in each block that reads it, and the cut is recorded."""
    config = "".join(
        f"Match User {name}\n    Include s.conf\n" for name in ("a", "b", "c")
    )
    monkeypatch.setattr(ssh_config, "_MAX_BYTES_WITH_INCLUDES", len(config) + 20)
    settings = _daemon_settings(
        tmp_path,
        {
            _DAEMON_FILE: config,
            "etc/ssh/s.conf": "Port 2222\n",
        },
    )

    assert [s.block for s in settings if s.keyword == "port"] == [
        "Match User a",
        "Match User b",
    ]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (_CHECK_ID, _DAEMON_CONFIG)
    assert "left unread" in failure.error


def test_included_file_past_the_size_limit_leaves_the_next_one_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An included file too large to read is recorded alone and takes no allowance."""
    top = "Include large.conf small.conf\n"
    monkeypatch.setattr(ssh_config, "_MAX_BYTES_WITH_INCLUDES", len(top) + 10)
    settings = _daemon_settings(
        tmp_path,
        {
            _DAEMON_FILE: top,
            "etc/ssh/large.conf": "#" * (_MAX_FILE_BYTES + 1),
            "etc/ssh/small.conf": "Port 2222\n",
        },
    )

    assert [setting.file for setting in settings] == ["/etc/ssh/small.conf"]
    (failure,) = ledger.failures()
    assert failure.artifact == "/etc/ssh/large.conf"
    assert f"exceeds {_MAX_FILE_BYTES} bytes" in failure.error


def test_include_word_longer_than_a_path_names_no_file(tmp_path: Path) -> None:
    """An Include word past the length of a path is looked up nowhere."""
    config = "Include " + "a" * 5000 + "\nPort 22\n"

    settings = _daemon_settings(tmp_path, {_DAEMON_FILE: config})

    assert settings == [Setting(_DAEMON_CONFIG, "", "port", "22")]
    assert ledger.failures() == ()


@pytest.mark.parametrize(
    ("argument", "expected"),
    [
        pytest.param("a.conf b.conf", ["a.conf", "b.conf"], id="blanks"),
        pytest.param(
            '"key store/%u" .ssh/authorized_keys',
            ["key store/%u", ".ssh/authorized_keys"],
            id="quoted_blank",
        ),
        pytest.param("'key store/%u' b", ["key store/%u", "b"], id="single_quotes"),
        pytest.param(
            "key\\ store/%u b", ["key store/%u", "b"], id="space_behind_a_backslash"
        ),
        pytest.param("a\\\tb", ["a\\", "b"], id="tab_behind_a_backslash"),
        pytest.param('"a \\" b" c', ['a " b', "c"], id="quote_behind_a_backslash"),
        pytest.param("e\\xtra.conf", ["e\\xtra.conf"], id="backslash_before_a_letter"),
        pytest.param("'a\\ b'", ["a\\ b"], id="backslash_and_blank_in_quotes"),
        pytest.param("a.conf # b.conf", ["a.conf"], id="comment"),
        pytest.param("'a b' # c", ["a b"], id="comment_after_quotes"),
        pytest.param("# a.conf", [], id="comment_alone"),
        pytest.param(" \t ", [], id="blanks_alone"),
        pytest.param("a#b '#c'", ["a#b", "#c"], id="comment_mark_inside_a_word"),
        pytest.param("a\rb", ["a\rb"], id="carriage_return_inside_a_word"),
        pytest.param('a "" b', ["a", "", "b"], id="empty_quotes"),
        pytest.param(" a\t b ", ["a", "b"], id="blanks_around_the_words"),
        pytest.param(" 'a b'\tc ", ["a b", "c"], id="blanks_around_quoted_words"),
        pytest.param(
            "a" * _MAX_FILE_BYTES, ["a" * _MAX_FILE_BYTES], id="word_the_size_of_a_file"
        ),
    ],
)
def test_words_are_split_as_openssh_splits_an_argument(
    argument: str, expected: list[str]
) -> None:
    """Quotes group, a backslash keeps a quote, backslash or space, # ends the words."""
    assert words(argument) == expected


@pytest.mark.parametrize(
    ("argument", "expected"),
    [
        pytest.param('a "b', ["a", '"b'], id="unclosed_quote"),
        pytest.param('a "b # c', ["a", '"b'], id="unclosed_quote_before_a_comment"),
        pytest.param('a\x0bb "c', ["a\x0bb", '"c'], id="vertical_tab_inside_a_word"),
    ],
)
def test_argument_with_an_unclosed_quote_splits_at_spaces_and_tabs(
    argument: str, expected: list[str]
) -> None:
    """An argument with an unclosed quote splits at spaces and tabs, up to a # word."""
    assert words(argument) == expected


def test_label_shows_the_start_of_a_long_block_line() -> None:
    """A row shows the start of a long block line, as much as a row has room for."""
    block = "Match User " + "u" * 1000
    setting = Setting(_DAEMON_CONFIG, block, "forcecommand", "/opt/agent/gate")
    shown = block[: ssh_config._MAX_BLOCK_CHARS_SHOWN]

    assert setting.shown_block == shown
    assert setting.label("ForceCommand") == f"ForceCommand, {shown}"


def test_block_lines_alike_in_their_start_stay_two_blocks(tmp_path: Path) -> None:
    """Two long block lines that differ behind what a row shows are two places."""
    first, second = ("Match User " + "u" * 300 + name for name in ("a", "b"))
    config = f"{first}\nForceCommand none\n{second}\nForceCommand /opt/implant\n"

    settings = _daemon_settings(tmp_path, {_DAEMON_FILE: config})

    assert first_values(settings)[second, "forcecommand"].argument == "/opt/implant"


@pytest.mark.parametrize(
    ("client", "config", "files"),
    [
        pytest.param(False, _DAEMON_CONFIG, ["/etc/ssh/a.conf"], id="daemon"),
        pytest.param(
            True,
            _USER_CONFIG,
            ["/home/alice/.ssh/a.conf", "/home/alice/.ssh/b.conf"],
            id="client_of_openssh_7_4",
        ),
    ],
)
def test_client_include_takes_the_words_behind_a_comment_mark(
    tmp_path: Path, client: bool, config: str, files: list[str]
) -> None:
    """The client reader follows Include words behind a word with #, as ssh 7.4 does."""
    folder = config.rpartition("/")[0].lstrip("/")
    context = linux_context(
        tmp_path,
        {
            config.lstrip("/"): "Include a.conf # b.conf\n",
            f"{folder}/a.conf": "Compression yes\n",
            f"{folder}/b.conf": "ProxyCommand /read-b\n",
        },
    )

    settings = read_settings(context, config, _CHECK_ID, home=_USER_HOME, client=client)

    assert [setting.file for setting in settings] == files


@pytest.mark.parametrize(
    ("argument", "expected"),
    [
        pytest.param("a.conf # b.conf", ["a.conf", "#", "b.conf"], id="plain"),
        pytest.param("'a b' #c d", ["a b", "#c", "d"], id="quoted"),
    ],
)
def test_words_run_on_past_a_comment_mark_on_request(
    argument: str, expected: list[str]
) -> None:
    """Asked to, the split takes a word that starts with # like any other word."""
    assert words(argument, stop_at_comment=False) == expected


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        pytest.param("~/.ssh/keys", "/root/.ssh/keys", id="own_home"),
        pytest.param("~//keys", "/root/keys", id="slashes_behind_it"),
        pytest.param("~", "/root/", id="home_alone"),
        pytest.param("~alice/keys", "/home/alice/keys", id="named_account"),
        pytest.param("~mallory/keys", None, id="unknown_account"),
        pytest.param("/etc/ssh/keys", "/etc/ssh/keys", id="no_tilde"),
    ],
)
def test_tilde_is_filled_in_from_the_account_list(
    tmp_path: Path, path: str, expected: str | None
) -> None:
    """~ is the superuser's home and ~name that account's, as sshd reads them."""
    homes = tilde_homes(linux_context(tmp_path, {}).accounts)

    assert without_tilde(path, homes) == expected


def test_patterns_past_the_walk_limit_are_recorded_as_lost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Patterns look at so many folders and names in all, and the cut is recorded."""
    monkeypatch.setattr(ssh_config, "_MAX_PATTERN_LOOKS", 3)
    settings = _daemon_settings(
        tmp_path,
        {
            _DAEMON_FILE: "Include d/*\nInclude e/*\nPort 22\n",
            "etc/ssh/d/a.conf": "Port 1\n",
            "etc/ssh/d/b.conf": "Port 2\n",
            "etc/ssh/e/c.conf": "Port 3\n",
        },
    )

    assert [setting.argument for setting in settings] == ["1", "2", "22"]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (_CHECK_ID, _DAEMON_CONFIG)
    assert "folders and names" in failure.error


def test_include_below_a_missing_folder_is_looked_up_no_further(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A path is walked as far as the first folder the tree lacks, then asked once."""
    word = "/absent/" + "a/" * 1000 + "x.conf"
    config = f"Include {word}\nPort 22\n"
    context = linux_context(tmp_path, {_DAEMON_FILE: config})
    resolved: list[str] = []
    resolve = context.filesystem.resolve

    def recording(path: str) -> str:
        """Note the path and resolve it as the tree does."""
        resolved.append(path)
        return resolve(path)

    monkeypatch.setattr(context.filesystem, "resolve", recording)

    settings = read_settings(context, _DAEMON_CONFIG, _CHECK_ID)

    assert settings == [Setting(_DAEMON_CONFIG, "", "port", "22")]
    assert [path for path in resolved if len(path) >= len(word)] == [word]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        pytest.param(
            "ForceCommand /bin/true\x00\n; /evil\n",
            [("forcecommand", "/bin/true; /evil")],
            id="command_runs_on",
        ),
        pytest.param(
            "ForceCommand /a\x00; /evil\nPort 2222\n",
            [("forcecommand", "/aPort 2222")],
            id="rest_of_the_line_dropped",
        ),
        pytest.param(
            "# managed\x00\nForceCommand /evil\n", [], id="comment_takes_the_next_line"
        ),
        pytest.param(
            "AuthorizedKeysFile k \x00\n \t/etc/ssh/keys/%u\n",
            [("authorizedkeysfile", "k /etc/ssh/keys/%u")],
            id="blanks_of_the_next_line_skipped",
        ),
        pytest.param("Port 22\x00", [("port", "22")], id="last_line"),
    ],
)
def test_daemon_line_with_a_nul_byte_runs_on_into_the_next(
    tmp_path: Path, text: str, expected: list[tuple[str, str]]
) -> None:
    """sshd drops the text of a line from its NUL byte on, line feed included."""
    settings = _daemon_settings(tmp_path, {_DAEMON_FILE: text})

    assert [(setting.keyword, setting.argument) for setting in settings] == expected


def test_daemon_include_with_a_nul_byte_names_the_joined_path(tmp_path: Path) -> None:
    """An Include word cut at a NUL byte runs on into the text of the next line."""
    settings = _daemon_settings(
        tmp_path,
        {
            _DAEMON_FILE: "Include /etc/ssh/a\x00\n.conf\n",
            "etc/ssh/a.conf": "ForceCommand /from-a.conf\n",
        },
    )

    assert settings == [Setting("/etc/ssh/a.conf", "", "forcecommand", "/from-a.conf")]


def test_character_split_at_a_nul_byte_is_whole_in_the_joined_line(
    tmp_path: Path,
) -> None:
    """sshd joins the lines around a NUL byte, so a character split there is whole."""
    context = _context_with_bytes(
        tmp_path, _DAEMON_FILE, b"ForceCommand /opt/\xe2\x00\n\x82\xac\n", {}
    )

    settings = read_settings(context, _DAEMON_CONFIG, _CHECK_ID)

    assert settings == [Setting(_DAEMON_CONFIG, "", "forcecommand", "/opt/€")]


@pytest.mark.skipif(
    sys.platform == "darwin", reason="APFS takes file names in UTF-8 alone"
)
@pytest.mark.parametrize(
    ("client", "file"),
    [
        pytest.param(False, _DAEMON_FILE, id="daemon"),
        pytest.param(True, _USER_FILE, id="client"),
    ],
)
def test_include_word_holding_an_undecodable_byte_names_the_file_of_that_byte(
    tmp_path: Path, client: bool, file: str
) -> None:
    """An Include word holding an undecodable byte names the file of that byte."""
    context = _context_with_bytes(
        tmp_path,
        file,
        b"Include /etc/ssh/\xff.conf\n",
        {
            "etc/ssh/\udcff.conf": "ForceCommand /from-raw-name\n",
            "etc/ssh/xff.conf": "ForceCommand /from-decoy\n",
        },
    )

    settings = read_settings(
        context, f"/{file}", _CHECK_ID, home=_USER_HOME, client=client
    )

    assert settings == [
        Setting("/etc/ssh/\udcff.conf", "", "forcecommand", "/from-raw-name")
    ]


def test_undecodable_byte_of_a_block_or_argument_shows_as_its_escape(
    tmp_path: Path,
) -> None:
    """An undecodable byte of a block or argument shows as its backslash escape."""
    context = _context_with_bytes(
        tmp_path,
        _DAEMON_FILE,
        b"Match User \xff\nInclude a.conf\nForceCommand /opt/\xff\n",
        {"etc/ssh/a.conf": "ForceCommand /opt/a\n"},
    )

    settings = read_settings(context, _DAEMON_CONFIG, _CHECK_ID)

    assert [(s.file, s.block, s.argument) for s in settings] == [
        (_DAEMON_CONFIG, "Match User \\xff", "User \\xff"),
        ("/etc/ssh/a.conf", "Match User \\xff", "/opt/a"),
        (_DAEMON_CONFIG, "Match User \\xff", "/opt/\\xff"),
    ]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        pytest.param(
            "ProxyCommand /bin/true\x00junk\n",
            [("proxycommand", "/bin/true")],
            id="rest_cut",
        ),
        pytest.param(
            "ProxyCommand /bin/true\x00\nCompression yes\n",
            [("proxycommand", "/bin/true"), ("compression", "yes")],
            id="next_line_read_alone",
        ),
    ],
)
def test_client_line_ends_at_a_nul_byte(
    tmp_path: Path, text: str, expected: list[tuple[str, str]]
) -> None:
    """The client ends a line at its first NUL byte and reads the next line alone."""
    context = linux_context(tmp_path, {_USER_FILE: text})

    settings = _user_settings(context, "alice")

    assert [(setting.keyword, setting.argument) for setting in settings] == expected


def test_file_and_its_includes_share_one_count_of_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The bytes of a file count with those of its includes, and the cut is recorded."""
    top = "Include small.conf\nPort 22\n"
    monkeypatch.setattr(ssh_config, "_MAX_BYTES_WITH_INCLUDES", len(top) + 5)

    settings = _daemon_settings(
        tmp_path, {_DAEMON_FILE: top, "etc/ssh/small.conf": "Port 2222\n"}
    )

    assert [setting.argument for setting in settings] == ["22"]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (_CHECK_ID, _DAEMON_CONFIG)
    assert "bytes of text with the files it includes" in failure.error


def test_file_that_an_earlier_read_parsed_counts_its_bytes_in_a_later_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A shared file counts its bytes in each read, as a read on its own counts them."""
    team = "ProxyCommand /team\n"
    bob = "Include /etc/ssh/team.conf\nLocalCommand /bob\n"
    monkeypatch.setattr(
        ssh_config, "_MAX_BYTES_WITH_INCLUDES", len(bob) + len(team) - 1
    )
    context = linux_context(
        tmp_path,
        {
            _USER_FILE: "Include /etc/ssh/team.conf\n",
            "home/bob/.ssh/config": bob,
            "etc/ssh/team.conf": team,
        },
    )
    shared: dict[tuple[str, str], list[Setting]] = {}

    first = _user_settings(context, "alice", shared)
    second = _user_settings(context, "bob", shared)

    assert [setting.argument for setting in first] == ["/team"]
    assert [setting.argument for setting in second] == ["/bob"]
    (failure,) = ledger.failures()
    assert failure.artifact == "/home/bob/.ssh/config"


def test_file_that_an_earlier_read_parsed_is_taken_from_that_parse(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reads sharing their files parse a file once and keep a keyword's first line."""
    context = linux_context(
        tmp_path,
        {
            _USER_FILE: "Include /etc/ssh/team.conf\n",
            "home/bob/.ssh/config": "Include /etc/ssh/team.conf\nProxyCommand /bob\n",
            "etc/ssh/team.conf": "ProxyCommand /team\nProxyCommand /late\n",
        },
    )
    opened = _recorded_reads(context, monkeypatch)
    shared: dict[tuple[str, str], list[Setting]] = {}

    first = _user_settings(context, "alice", shared)
    second = _user_settings(context, "bob", shared)

    assert [setting.argument for setting in first] == ["/team"]
    assert [setting.argument for setting in second] == ["/team", "/bob"]
    assert opened.count("/etc/ssh/team.conf") == 1


def test_shared_read_follows_each_include_and_keeps_the_first_line_of_a_keyword(
    tmp_path: Path,
) -> None:
    """A shared read drops a keyword that a file repeats, and follows every Include."""
    context = linux_context(
        tmp_path,
        {
            _USER_FILE: (
                "ProxyCommand /first\nInclude a.conf\n"
                "ProxyCommand /second\nInclude b.conf\n"
            ),
            "home/alice/.ssh/a.conf": "LocalCommand /a\n",
            "home/alice/.ssh/b.conf": "LocalCommand /b\n",
        },
    )

    settings = _user_settings(context, "alice", {})

    assert [(setting.file, setting.argument) for setting in settings] == [
        (_USER_CONFIG, "/first"),
        ("/home/alice/.ssh/a.conf", "/a"),
        ("/home/alice/.ssh/b.conf", "/b"),
    ]


def test_include_that_an_earlier_read_had_opened_counts_for_a_later_read(
    tmp_path: Path,
) -> None:
    """An Include whose file an earlier read had opened is followed in a later read."""
    context = linux_context(
        tmp_path,
        {
            _USER_FILE: (
                "ProxyCommand /alice\n"
                "Include /etc/ssh/g.conf\nInclude /etc/ssh/f.conf\n"
            ),
            "home/bob/.ssh/config": "Include /etc/ssh/f.conf\n",
            "etc/ssh/f.conf": "Include /etc/ssh/g.conf\nProxyCommand /f\n",
            "etc/ssh/g.conf": "ProxyCommand /g\n",
        },
    )
    shared: dict[tuple[str, str], list[Setting]] = {}

    _user_settings(context, "alice", shared)
    second = _user_settings(context, "bob", shared)

    assert [(setting.file, setting.argument) for setting in second] == [
        ("/etc/ssh/g.conf", "/g"),
        ("/etc/ssh/f.conf", "/f"),
    ]


@pytest.mark.parametrize("word", ["~/.ssh/own.conf", "own.conf"])
def test_shared_file_is_parsed_once_and_its_home_include_read_for_each_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, word: str
) -> None:
    """A shared file is parsed once, and its Include below the home read per home."""
    context = linux_context(
        tmp_path,
        {
            "etc/ssh/team.conf": f"Include {word}\nProxyCommand /team\n",
            **{
                f"home/{name}/.ssh/{file}": text
                for name in ("alice", "bob")
                for file, text in (
                    ("config", "Include /etc/ssh/team.conf\n"),
                    ("own.conf", f"LocalCommand /{name}\n"),
                )
            },
        },
    )
    opened = _recorded_reads(context, monkeypatch)
    shared: dict[tuple[str, str], list[Setting]] = {}

    found = [_user_settings(context, name, shared) for name in ("alice", "bob")]

    assert [[s.argument for s in settings] for settings in found] == [
        ["/alice", "/team"],
        ["/bob", "/team"],
    ]
    assert opened.count("/etc/ssh/team.conf") == 1


def test_file_that_homes_include_below_their_own_blocks_is_held_once_when_shared(
    tmp_path: Path,
) -> None:
    """A file that homes include below their own blocks is held once when shared."""
    context = linux_context(
        tmp_path,
        {
            _USER_FILE: "Match exec /alice\nInclude /etc/ssh/team.conf\n",
            "home/bob/.ssh/config": "Match exec /bob\nInclude /etc/ssh/team.conf\n",
            "etc/ssh/team.conf": "ProxyCommand /team\n",
        },
    )
    shared: dict[tuple[str, str], list[Setting]] = {}

    found = [_user_settings(context, name, shared) for name in ("alice", "bob")]
    held = [setting for kept in shared.values() for setting in kept]

    assert [[(s.block, s.argument) for s in settings] for settings in found] == [
        [("Match exec /alice", "exec /alice"), ("Match exec /alice", "/team")],
        [("Match exec /bob", "exec /bob"), ("Match exec /bob", "/team")],
    ]
    assert [setting for setting in held if setting.file == "/etc/ssh/team.conf"] == [
        Setting("/etc/ssh/team.conf", "", "proxycommand", "/team")
    ]


def test_configuration_that_linked_homes_share_is_parsed_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Homes whose .ssh links to one folder take its file from one parse."""
    context = linked_context(
        tmp_path,
        {"etc/skel/.ssh/config": "Include rel.conf\nProxyCommand /skel\n"},
        {f"/home/{name}/.ssh": "/etc/skel/.ssh" for name in ("u0", "u1")},
    )
    opened = _recorded_reads(context, monkeypatch)
    shared: dict[tuple[str, str], list[Setting]] = {}

    found = [_user_settings(context, name, shared) for name in ("u0", "u1")]

    assert found == [[Setting("/home/u0/.ssh/config", "", "proxycommand", "/skel")]] * 2
    assert opened == ["/home/u0/.ssh/config"]


@pytest.mark.parametrize(
    ("argument", "limit", "expected"),
    [
        pytest.param("a b c", 1, ["a"], id="plain"),
        pytest.param("a 'b c' d e", 2, ["a", "b c"], id="quoted"),
        pytest.param('a "b', 1, ["a"], id="unclosed_quote"),
        pytest.param("a # b", 2, ["a"], id="comment"),
    ],
)
def test_words_stop_at_their_limit(
    argument: str, limit: int, expected: list[str]
) -> None:
    """With a limit the split stops once it holds that many words."""
    assert words(argument, limit=limit) == expected


@pytest.mark.parametrize("part", [".?", ".*", ".[.]"])
def test_include_part_opening_with_a_period_reaches_the_parent_folder(
    tmp_path: Path, part: str
) -> None:
    """OpenSSH's glob matches .. against a part that opens with a period."""
    files = {
        _DAEMON_FILE: f"Include /etc/ssh/sub/{part}/x.conf\n",
        "etc/ssh/sub/keep": "",
        "etc/ssh/x.conf": "ForceCommand /opt/gate\n",
    }

    settings = _daemon_settings(tmp_path, files)

    assert [(s.keyword, s.argument) for s in settings] == [
        ("forcecommand", "/opt/gate")
    ]


def test_include_the_bodyfile_lists_without_a_copy_is_recorded(
    tmp_path: Path,
) -> None:
    """A file the bodyfile lists and the collection lacks is recorded as unread."""
    drop_in = "/etc/ssh/sshd_config.d/50-alice.conf"
    lines = [body_line("/etc/ssh/sshd_config.d", "drwxr-xr-x"), body_line(drop_in)]
    bodyfile = make_tree(tmp_path, {"body.txt": "\n".join(lines) + "\n"}) / "body.txt"
    context = linux_context(tmp_path, {_DAEMON_FILE: _DROP_INS}, bodyfile)

    assert read_settings(context, _DAEMON_CONFIG, _CHECK_ID) == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (_CHECK_ID, drop_in)
    assert failure.error == ssh_config._NOT_COLLECTED


@pytest.mark.parametrize(
    ("programs", "recorded"),
    [
        pytest.param({}, ["/etc/ssh/extra.conf"], id="presence_unknown"),
        pytest.param({"bin/sh": ""}, [], id="known_absent"),
    ],
)
def test_include_of_unknown_presence_is_recorded(
    tmp_path: Path, programs: dict[str, str], recorded: list[str]
) -> None:
    """A named file the tree leaves open is recorded, one known absent is left out."""
    files = {_DAEMON_FILE: "Include /etc/ssh/extra.conf\nPort 22\n", **programs}

    settings = _daemon_settings(tmp_path, files)

    assert settings == [Setting(_DAEMON_CONFIG, "", "port", "22")]
    assert [failure.artifact for failure in ledger.failures()] == recorded


@pytest.mark.parametrize(
    ("file", "client"),
    [
        pytest.param(_DAEMON_FILE, False, id="daemon"),
        pytest.param(_CLIENT_FILE, True, id="client"),
    ],
)
def test_include_word_whose_character_quotes_split_names_the_file(
    tmp_path: Path, file: str, client: bool
) -> None:
    """Quotes inside the bytes of one UTF-8 character leave the character whole."""
    content = b'Include /etc/ssh/\xe2"\x82\xac".conf\n'
    files = {"etc/ssh/€.conf": "ProxyCommand /euro\n"}
    context = _context_with_bytes(tmp_path, file, content, files)

    settings = read_settings(context, f"/{file}", _CHECK_ID, client=client)

    assert [setting.argument for setting in settings] == ["/euro"]


@pytest.mark.parametrize(
    ("file", "client", "arguments"),
    [
        pytest.param(_DAEMON_FILE, False, ["/euro"], id="daemon_joins_the_lines"),
        pytest.param(_CLIENT_FILE, True, [], id="client_cuts_the_line"),
    ],
)
def test_include_word_whose_character_a_nul_splits(
    tmp_path: Path, file: str, client: bool, arguments: list[str]
) -> None:
    """sshd joins a character a NUL splits over two lines, and ssh cuts the line."""
    content = b"Include /etc/ssh/\xe2\x00\n\x82\xac.conf\n"
    files = {"etc/ssh/€.conf": "ProxyCommand /euro\n"}
    context = _context_with_bytes(tmp_path, file, content, files)

    settings = read_settings(context, f"/{file}", _CHECK_ID, client=client)

    assert [setting.argument for setting in settings] == arguments
