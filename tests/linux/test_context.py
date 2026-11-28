"""Tests for linux/context.py: detection, accounts, hostname and source inventory."""

from __future__ import annotations

import errno
import logging
from collections.abc import Iterator
from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel, Finding, SourceStatus
from pyrsistencesniper.linux.context import LINUX, build_context, detects
from pyrsistencesniper.linux.ssh_config import tilde_homes
from pyrsistencesniper.posix.bodyfile import Bodyfile
from pyrsistencesniper.posix.passwd import Account

from ..conftest import link_directory
from ..posix.conftest import body_line, make_tree

_ACCOUNTS = """\
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
alice:x:1000:1000:Alice,,,:/home/alice:/bin/bash
broken line
"""
_ALICE_AS_ROOT = "alice:x:0:0::/srv:/bin/sh\n"
_ALICE_AS_USER = "alice:x:1000:1000::/home/alice:/bin/sh\n"
_ALICE_WITH_LETTERS_FOR_ID = "alice:x:abc:0::/srv:/bin/sh\n"
_FOREIGN_BODYFILE_WARNING = (
    "Ignoring bodyfile {}: its /etc/passwd entry fails to match this tree. "
    "Pass it with --bodyfile to use it anyway."
)
_EMPTY_BODYFILE_WARNING = "No usable entries in bodyfile {}"
_MAX_ACCOUNTS_FILE_BYTES = 8 << 20
_CONTEXT_LOGGER = "pyrsistencesniper.linux.context"


def _image(tmp_path: Path, files: dict[str, str]) -> Path:
    """Build a tree inside the test's folder, beside only what the test plants there."""
    return make_tree(tmp_path / "image", files)


def _passwd_entry(size: int) -> str:
    """Return the bodyfile line of an /etc/passwd of the given size in bytes."""
    return body_line("/etc/passwd").replace("|10|", f"|{size}|") + "\n"


def _refuse_to_read(monkeypatch: pytest.MonkeyPatch, locked: Path) -> None:
    """Make the host refuse to read one bodyfile, as it refuses a locked file."""
    load = Bodyfile.load

    def load_unless_locked(source: Path) -> Bodyfile:
        """Refuse the locked bodyfile with PermissionError and parse any other."""
        if source == locked:
            raise PermissionError(errno.EACCES, "Permission denied", str(source))
        return load(source)

    monkeypatch.setattr(Bodyfile, "load", load_unless_locked)


@pytest.mark.parametrize(
    "marker", ["etc/passwd", "etc/os-release", "usr/lib/os-release"]
)
def test_folder_holding_an_account_list_or_os_release_is_a_linux_root(
    tmp_path: Path, marker: str
) -> None:
    """Each marker makes its folder a Linux root; the parent and the file fail."""
    root = _image(tmp_path, {marker: ""})

    assert detects(root) is True
    assert detects(tmp_path) is False
    assert detects(root / marker) is False


def test_platform_dates_findings_from_the_bodyfile_alone() -> None:
    """The report explains Last Change by the bodyfile, the one artifact it needs."""
    assert LINUX.change_basis == (
        "Set only from the modification time a bodyfile recorded for the file on "
        "the host when the evidence was taken. The times of the collected copies "
        "are left out because extraction and repacking replace them."
    )
    assert LINUX.change_artifacts == "bodyfile"


def test_file_given_as_the_tree_root_is_refused(tmp_path: Path) -> None:
    """A scan of a file stops with a message asking for the root folder of a tree."""
    target = make_tree(tmp_path, {"passwd": _ACCOUNTS}) / "passwd"

    with pytest.raises(ValueError, match="root folder of a Linux tree"):
        build_context(target)


def test_passwd_lines_become_accounts(tmp_path: Path) -> None:
    """Account lines become accounts, and a line lacking their fields is skipped."""
    context = build_context(_image(tmp_path, {"etc/passwd": _ACCOUNTS}))

    assert context.accounts == (
        Account(name="root", uid=0, home="/root"),
        Account(name="daemon", uid=1, home="/usr/sbin"),
        Account(name="alice", uid=1000, home="/home/alice"),
    )


def test_line_without_a_home_field_has_an_empty_home(tmp_path: Path) -> None:
    """A line ending at its group ID or comment is an account with an empty home."""
    accounts = "alice:x:1000:1000\nbob:x:1001:1001:Bob\n"

    context = build_context(_image(tmp_path, {"etc/passwd": accounts}))

    assert context.accounts == (
        Account(name="alice", uid=1000, home=""),
        Account(name="bob", uid=1001, home=""),
    )


@pytest.mark.parametrize(
    "blank",
    [" ", "\t", "\r", "\xa0", "\u3000"],
    ids=["space", "tab", "carriage_return", "no_break_space", "ideographic_space"],
)
def test_home_ending_its_line_keeps_the_blanks_behind_it(
    tmp_path: Path, blank: str
) -> None:
    """A six-field line's home runs to the line's end, the blanks behind it kept."""
    accounts = f"toor:x:0:0::/home/alice{blank}\n"

    context = build_context(_image(tmp_path, {"etc/passwd": accounts}))

    assert context.accounts == (
        Account(name="toor", uid=0, home=f"/home/alice{blank}"),
    )


def test_home_holding_a_byte_outside_utf_8_matches_its_folder(tmp_path: Path) -> None:
    """A home keeps a raw byte as the tree spells it, so its folder is walked."""
    root = tmp_path / "image"
    (root / "etc").mkdir(parents=True)
    (root / "etc" / "passwd").write_bytes(b"toor:x:0:0::/srv/\xff:/bin/sh\n")
    source = tmp_path / "body.txt"
    source.write_bytes(b"0|/srv/\xff|0|drwxr-xr-x|0|0|0|0|1750000000|0|0\n")

    context = build_context(root, metadata_file=source)

    assert context.user_homes == (Account(name="toor", uid=0, home="/srv/\udcff"),)


def test_name_holding_a_byte_outside_utf_8_is_spelled_as_read_text_spells_it(
    tmp_path: Path,
) -> None:
    """A raw byte in a name becomes the escape a cron or unit file's text carries."""
    root = tmp_path / "image"
    (root / "etc").mkdir(parents=True)
    (root / "etc" / "passwd").write_bytes(b"\xfftoor:x:0:0::/srv:/bin/sh\n")

    context = build_context(root)

    assert context.accounts[0] == Account(name="\\xfftoor", uid=0, home="/srv")
    assert context.access_of("\\xfftoor") is AccessLevel.ROOT


def test_line_whose_user_id_glibc_refuses_is_left_out_of_the_accounts(
    tmp_path: Path,
) -> None:
    """A user ID in superscript or Arabic-Indic digits, or past 32 bits, is refused."""
    accounts = (
        "sup:x:\u00b2:0::/home/sup:/bin/sh\n"
        "arabic:x:\u0663:0::/home/arabic:/bin/sh\n"
        f"long:x:{'1' * 5000}:0::/home/long:/bin/sh\n"
        "top:x:4294967295:0::/home/top:/bin/sh\n"
    )

    context = build_context(_image(tmp_path, {"etc/passwd": accounts}))

    assert context.accounts == (Account(name="top", uid=4294967295, home="/home/top"),)


@pytest.mark.parametrize("name", ["\u00b2", "\u0663", "1" * 5000])
def test_digit_text_other_than_a_user_id_names_an_account(
    tmp_path: Path, name: str
) -> None:
    """Superscript or Arabic-Indic digits and runs past ten digits name an account."""
    accounts = f"{_ACCOUNTS}{name}:x:0:0::/srv:/bin/sh\n"
    context = build_context(_image(tmp_path, {"etc/passwd": accounts}))

    assert context.access_of(name) is AccessLevel.ROOT
    assert context.access_of(f"{name}0") is AccessLevel.USER


@pytest.mark.parametrize(
    ("accounts", "files", "expected"),
    [
        pytest.param(
            _ALICE_AS_USER + _ALICE_AS_ROOT,
            {},
            AccessLevel.USER,
            id="user_entry_first",
        ),
        pytest.param(
            _ALICE_AS_ROOT + _ALICE_AS_USER,
            {},
            AccessLevel.ROOT,
            id="root_entry_first",
        ),
        pytest.param(
            _ALICE_WITH_LETTERS_FOR_ID + _ALICE_AS_ROOT,
            {},
            AccessLevel.ROOT,
            id="refused_entry_first",
        ),
        pytest.param(
            _ALICE_AS_ROOT + _ALICE_WITH_LETTERS_FOR_ID,
            {},
            AccessLevel.ROOT,
            id="refused_entry_last",
        ),
        pytest.param(
            "alice:x:0:abc::/srv:/bin/sh\n" + _ALICE_AS_USER,
            {},
            AccessLevel.USER,
            id="refused_group_id_first",
        ),
        pytest.param(
            "alice:x:0:::/srv:/bin/sh\n" + _ALICE_AS_USER,
            {},
            AccessLevel.USER,
            id="empty_group_id_first",
        ),
        pytest.param(
            "alice:x:4294967296:0::/srv:/bin/sh\n" + _ALICE_AS_ROOT,
            {},
            AccessLevel.ROOT,
            id="user_id_past_32_bits_first",
        ),
        pytest.param(
            "alice:x: 0:0::/srv:/bin/sh\n",
            {},
            AccessLevel.ROOT,
            id="blank_before_the_user_id",
        ),
        pytest.param(
            "alice:x:+0:0::/srv:/bin/sh\n",
            {},
            AccessLevel.ROOT,
            id="sign_before_the_user_id",
        ),
        pytest.param(
            "alice:x:00000000000:0::/srv:/bin/sh\n",
            {},
            AccessLevel.ROOT,
            id="zero_in_eleven_digits",
        ),
        pytest.param(
            "alice:x:0:0::/srv/alice:/bin/sh\n",
            {"home/alice/.bashrc": ""},
            AccessLevel.ROOT,
            id="unlisted_home_folder_of_the_name",
        ),
    ],
)
def test_name_takes_the_user_id_of_its_first_entry_glibc_accepts(
    tmp_path: Path, accounts: str, files: dict[str, str], expected: AccessLevel
) -> None:
    """A lookup by name finds the first entry glibc accepts; home folders state none."""
    context = build_context(_image(tmp_path, {"etc/passwd": accounts, **files}))

    assert context.access_of("alice") is expected


@pytest.mark.parametrize("name", ["+alice", "-bob"])
def test_name_starting_with_plus_or_minus_is_left_out_of_the_accounts(
    tmp_path: Path, name: str
) -> None:
    """glibc's lookups skip a + or - name, so it runs as a user, its home left out."""
    accounts = f"{_ACCOUNTS}{name}:x:0:0::/srv:/bin/sh\n"
    root = _image(tmp_path, {"etc/passwd": accounts, "srv/.bashrc": ""})

    context = build_context(root)

    assert [account.name for account in context.accounts] == ["root", "daemon", "alice"]
    assert context.user_homes == ()
    assert context.access_of(name) is AccessLevel.USER


def test_empty_name_is_an_account_whose_home_is_walked(tmp_path: Path) -> None:
    """glibc returns an entry without a name, so its home is walked as an account's."""
    accounts = f"{_ACCOUNTS}:x:0:0::/srv/x:/bin/sh\n"
    root = _image(tmp_path, {"etc/passwd": accounts, "srv/x/.bashrc": ""})

    context = build_context(root)

    unnamed = Account(name="", uid=0, home="/srv/x")
    assert context.accounts[-1] == unnamed
    assert unnamed in context.user_homes
    assert context.access_of("") is AccessLevel.USER
    assert "" not in context.user_ids


def test_empty_name_leaves_the_bare_tilde_to_the_superusers_home(
    tmp_path: Path,
) -> None:
    """A bare ~ leads to the home of user ID 0 when an empty-named user comes first."""
    accounts = f":x:1000:1000::/srv/x:/bin/sh\n{_ACCOUNTS}"

    context = build_context(_image(tmp_path, {"etc/passwd": accounts}))

    assert tilde_homes(context.accounts)[""] == "/root"


def test_user_ids_map_each_name_to_its_first_stated_user_id(tmp_path: Path) -> None:
    """Each name maps to the user ID of its first accepted entry, root to 0."""
    accounts = f"{_ALICE_WITH_LETTERS_FOR_ID}{_ALICE_AS_USER}{_ALICE_AS_ROOT}"

    context = build_context(_image(tmp_path, {"etc/passwd": accounts}))

    assert context.user_ids == {"alice": 1000, "root": 0}


def test_repeated_name_is_one_account_from_its_first_entry(tmp_path: Path) -> None:
    """A repeated name gives one account, from the entry getpwnam returns."""
    accounts = f"{_ALICE_AS_ROOT}{_ALICE_AS_USER}{_ALICE_AS_ROOT}"

    context = build_context(_image(tmp_path, {"etc/passwd": accounts}))

    assert context.accounts == (Account(name="alice", uid=0, home="/srv"),)


def test_user_ids_take_the_user_id_root_states(tmp_path: Path) -> None:
    """A root entry with a user ID other than 0 keeps that user ID."""
    accounts = "root:x:1000:1000::/root:/bin/sh\n"

    context = build_context(_image(tmp_path, {"etc/passwd": accounts}))

    assert context.user_ids == {"root": 1000}
    assert context.access_of("root") is AccessLevel.USER


def test_lookups_by_name_take_one_pass_over_the_accounts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every name a scan looks up is answered from one walk of the account list."""
    context = build_context(_image(tmp_path, {"etc/passwd": _ACCOUNTS}))
    passes: list[str] = []

    class CountedAccounts(tuple[Account, ...]):
        """An account list that notes each pass over it."""

        def __iter__(self) -> Iterator[Account]:
            """Note the pass and walk the accounts."""
            passes.append("pass")
            return super().__iter__()

    monkeypatch.setitem(vars(context), "accounts", CountedAccounts(context.accounts))

    levels = [context.access_of(user) for user in ("root", "alice", "daemon", "nobody")]

    assert levels == [
        AccessLevel.ROOT,
        AccessLevel.USER,
        AccessLevel.USER,
        AccessLevel.USER,
    ]
    assert passes == ["pass"]


def test_home_without_an_account_is_still_walked(tmp_path: Path) -> None:
    """A directory-service or deleted user's home keeps its startup files."""
    root = _image(
        tmp_path,
        {
            "etc/passwd": _ACCOUNTS,
            "root/.bashrc": "",
            "home/alice/.bashrc": "",
            "home/ghost/.bashrc": "",
        },
    )

    context = build_context(root)

    homes = {account.home: account for account in context.user_homes}
    assert set(homes) == {"/root", "/home/alice", "/home/ghost"}
    assert homes["/home/ghost"].uid == -1
    assert homes["/home/alice"].uid == 1000


def test_root_folder_of_a_tree_without_an_account_list_is_the_superusers(
    tmp_path: Path,
) -> None:
    """A tree that lost /etc/passwd walks /root as user ID 0 and runs root as root."""
    root = _image(tmp_path, {"etc/os-release": "ID=debian\n", "root/.bashrc": ""})

    context = build_context(root)

    assert context.user_homes == (Account(name="root", uid=0, home="/root"),)
    assert context.access_of("root") is AccessLevel.ROOT


def test_home_folder_named_root_keeps_root_the_superuser(tmp_path: Path) -> None:
    """In a tree without /etc/passwd, a /home/root folder leaves root user ID 0."""
    root = _image(tmp_path, {"home/root/.bashrc": "", "root/.bashrc": ""})

    context = build_context(root)

    assert context.access_of("root") is AccessLevel.ROOT


def test_root_directory_and_an_empty_home_are_one_home_walked_once(
    tmp_path: Path,
) -> None:
    """To sshd and login an empty home is /, walked once, as its first account."""
    accounts = (
        f"{_ACCOUNTS}"
        "bin:x:2:2:bin:/:/usr/sbin/nologin\n"
        "sync:x:4:65534:sync::/bin/sync\n"
    )

    context = build_context(_image(tmp_path, {"etc/passwd": accounts}))

    assert [account.name for account in context.user_homes] == ["bin"]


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
        pytest.param(
            "root:x:0:0:root:/root:/bin/bash\ntoor:x:0:0::/root:/bin/sh\n",
            id="second_superuser",
        ),
    ],
)
def test_shared_home_takes_the_superusers_access(tmp_path: Path, accounts: str) -> None:
    """A home folder an account of user ID 0 shares with others is walked as root's."""
    root = _image(tmp_path, {"etc/passwd": accounts, "root/.bashrc": ""})

    context = build_context(root)

    assert context.user_homes == (Account(name="root", uid=0, home="/root"),)


def test_home_folder_reached_through_a_link_counts_once(tmp_path: Path) -> None:
    """With /home a link to /var/home, a listed /var/home folder gains no stand-in."""
    accounts = (
        "root:x:0:0:root:/root:/bin/bash\n"
        "alice:x:1000:1000::/var/home/alice:/bin/bash\n"
    )
    root = _image(tmp_path, {"etc/passwd": accounts, "var/home/alice/.bashrc": ""})
    link = body_line("/home", "lrwxrwxrwx", target="var/home")
    make_tree(tmp_path, {"recorded/body.txt": f"{link}\n"})

    context = build_context(root, metadata_file=tmp_path / "recorded" / "body.txt")

    assert [account.name for account in context.accounts] == ["root", "alice"]
    assert [account.home for account in context.user_homes] == ["/var/home/alice"]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        pytest.param("web01\n", "web01", id="plain"),
        pytest.param("# set by cloud-init\n\n  web01  \n", "web01", id="comment_first"),
        pytest.param("# only a comment\n", "", id="comments_only"),
    ],
)
def test_hostname_is_the_first_entry_of_etc_hostname(
    tmp_path: Path, text: str, expected: str
) -> None:
    """Blank lines and comments are skipped, and the name loses its blanks."""
    root = _image(tmp_path, {"etc/passwd": _ACCOUNTS, "etc/hostname": text})

    assert build_context(root).hostname == expected


def test_hostname_given_by_the_analyst_wins(tmp_path: Path) -> None:
    """The override names the host whatever /etc/hostname holds."""
    root = _image(tmp_path, {"etc/passwd": _ACCOUNTS, "etc/hostname": "web01\n"})

    assert build_context(root, hostname="CASE-7").hostname == "CASE-7"


def test_failed_read_of_etc_hostname_is_recorded_under_its_source(
    tmp_path: Path,
) -> None:
    """An /etc/hostname past its size limit names no host and is recorded as such."""
    root = _image(tmp_path, {"etc/passwd": _ACCOUNTS, "etc/hostname": "x" * 4097})

    assert build_context(root).hostname == ""
    assert [failure.label for failure in ledger.failures()] == [
        "hostname artifact /etc/hostname"
    ]


def test_file_past_the_read_limit_is_recorded_and_read_as_empty(
    tmp_path: Path,
) -> None:
    """Padding past the limit costs the file, and the report names that loss."""
    root = _image(tmp_path, {"etc/passwd": _ACCOUNTS, "etc/crontab": "x" * 5})

    text = build_context(root).read_text("/etc/crontab", 4, "cron_system_table")

    assert text == ""
    assert [failure.label for failure in ledger.failures()] == [
        "cron_system_table artifact /etc/crontab"
    ]


def test_read_bytes_returns_a_file_within_the_limit_whole(tmp_path: Path) -> None:
    """A file of exactly the limit comes back as its bytes, and nothing is lost."""
    root = _image(tmp_path, {"etc/passwd": _ACCOUNTS, "etc/crontab": "x" * 4})

    content = build_context(root).read_bytes("/etc/crontab", 4, "cron_system_table")

    assert content == b"xxxx"
    assert ledger.failures() == ()


def test_read_bytes_of_an_absent_file_is_empty_and_unrecorded(tmp_path: Path) -> None:
    """A file the tree lacks yields no bytes and costs the scan no coverage."""
    root = _image(tmp_path, {"etc/passwd": _ACCOUNTS})

    content = build_context(root).read_bytes("/etc/crontab", 4, "cron_system_table")

    assert content == b""
    assert ledger.failures() == ()


def test_read_bytes_records_a_file_past_the_limit_under_the_check(
    tmp_path: Path,
) -> None:
    """A file a byte past the limit yields no bytes and is recorded under its check."""
    root = _image(tmp_path, {"etc/passwd": _ACCOUNTS, "etc/crontab": "x" * 5})

    content = build_context(root).read_bytes("/etc/crontab", 4, "cron_system_table")

    assert content == b""
    assert [failure.label for failure in ledger.failures()] == [
        "cron_system_table artifact /etc/crontab"
    ]


def test_findings_are_resolved_from_the_tree_and_dated_from_the_bodyfile(
    tmp_path: Path,
) -> None:
    """The context checks a target in the tree and dates it from the bodyfile."""
    root = _image(tmp_path, {"etc/passwd": _ACCOUNTS, "etc/cron.d/job": "* * * * *\n"})
    line = body_line("/etc/cron.d/job", modified=1_750_000_000)
    make_tree(tmp_path, {"recorded/body.txt": f"{line}\n"})
    context = build_context(root, metadata_file=tmp_path / "recorded" / "body.txt")
    finding = Finding(path="/etc/cron.d/job", resolve_target="/etc/cron.d/job")

    resolved = context.resolve(finding)
    dated = context.timestamp(finding)

    assert resolved.exists is True
    assert dated.last_change == "2025-06-15 15:06:40"


def test_triage_tree_is_caveated_and_keeps_its_coverage(tmp_path: Path) -> None:
    """A collection without programs is reported as such and costs no checks."""
    root = _image(tmp_path, {"etc/passwd": _ACCOUNTS})

    records = {record.name: record for record in build_context(root).inventory()}

    assert records["accounts"].status is SourceStatus.OPENED
    assert records["filesystem"].caveat == "Programs were not collected"
    assert records["filesystem"].caveat_detail == (
        "This is a triage collection without the system's programs. A target "
        "outside it is left unhashed, and only a bodyfile tells whether it exists."
    )
    assert not any(record.loses_coverage for record in records.values())


def test_tree_holding_its_programs_carries_no_caveat(tmp_path: Path) -> None:
    """A tree with its own /bin/sh is reported without the triage caveat."""
    root = _image(tmp_path, {"etc/passwd": _ACCOUNTS, "bin/sh": ""})

    records = {record.name: record for record in build_context(root).inventory()}

    assert records["filesystem"].caveat == ""
    assert records["filesystem"].caveat_detail == ""


def test_missing_account_list_costs_coverage(tmp_path: Path) -> None:
    """Without /etc/passwd the account list counts as lost, with what that cost."""
    root = _image(tmp_path, {"etc/os-release": "ID=debian\n"})

    records = {record.name: record for record in build_context(root).inventory()}

    assert records["accounts"].status is SourceStatus.NOT_COLLECTED
    assert records["accounts"].loses_coverage
    assert records["accounts"].loss == (
        "The account list was not read, so only /root and the folders in /home "
        "were walked as homes, and every account other than root counts as a user."
    )


def test_account_list_past_its_size_limit_is_a_failed_source(tmp_path: Path) -> None:
    """An /etc/passwd too large to read whole is refused, and the scan says why."""
    padded = _ACCOUNTS + "#" * _MAX_ACCOUNTS_FILE_BYTES
    context = build_context(_image(tmp_path, {"etc/passwd": padded}))

    records = {record.name: record for record in context.inventory()}

    assert records["accounts"].status is SourceStatus.OPEN_FAILED
    assert records["accounts"].error == (
        f"ValueError: file exceeds {_MAX_ACCOUNTS_FILE_BYTES} bytes"
    )
    assert records["accounts"].loses_coverage
    assert context.accounts == ()


def test_bodyfile_beside_the_root_is_used_when_it_matches(tmp_path: Path) -> None:
    """A sibling bodyfile describing this tree is picked up without being named."""
    root = _image(tmp_path, {"etc/passwd": _ACCOUNTS})
    make_tree(tmp_path, {"bodyfile/bodyfile.txt": _passwd_entry(len(_ACCOUNTS))})

    assert build_context(root).filesystem.bodyfile is not None


def test_bodyfile_of_another_host_is_ignored(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A neighbour's bodyfile would date findings from the wrong machine."""
    root = _image(tmp_path, {"etc/passwd": _ACCOUNTS})
    make_tree(tmp_path, {"other/bodyfile.txt": body_line("/etc/passwd") + "\n"})

    with caplog.at_level(logging.WARNING, logger=_CONTEXT_LOGGER):
        bodyfile = build_context(root).filesystem.bodyfile

    assert bodyfile is None
    assert caplog.messages == [
        _FOREIGN_BODYFILE_WARNING.format(tmp_path / "other" / "bodyfile.txt")
    ]


def test_bodyfile_of_this_tree_is_found_among_those_of_other_hosts(
    tmp_path: Path,
) -> None:
    """Bodyfiles beside the root are tried in name order until one fits the tree."""
    root = _image(tmp_path, {"etc/passwd": _ACCOUNTS})
    make_tree(
        tmp_path,
        {
            "a-other/bodyfile.txt": _passwd_entry(len(_ACCOUNTS) + 1),
            "b-empty/bodyfile.txt": "",
            "c-own/bodyfile.txt": _passwd_entry(len(_ACCOUNTS)),
        },
    )

    bodyfile = build_context(root).filesystem.bodyfile

    assert bodyfile is not None
    assert bodyfile.source == tmp_path / "c-own" / "bodyfile.txt"


def test_bodyfiles_tried_before_the_trees_own_leave_no_report(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Neighbours that fail to open or fit leave no report when the tree's own fits."""
    root = _image(tmp_path, {"etc/passwd": _ACCOUNTS})
    make_tree(
        tmp_path,
        {
            "a-other/bodyfile.txt": _passwd_entry(len(_ACCOUNTS) + 1),
            "b-locked/bodyfile.txt": _passwd_entry(len(_ACCOUNTS)),
            "c-own/bodyfile.txt": _passwd_entry(len(_ACCOUNTS)),
        },
    )
    _refuse_to_read(monkeypatch, tmp_path / "b-locked" / "bodyfile.txt")

    with caplog.at_level(logging.WARNING):
        bodyfile = build_context(root).filesystem.bodyfile

    assert bodyfile is not None
    assert bodyfile.source == tmp_path / "c-own" / "bodyfile.txt"
    assert caplog.messages == []
    assert ledger.failures() == ()


def test_each_bodyfile_found_is_reported_when_none_fits_the_tree(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without a fitting bodyfile, each one found is reported with why it is unused."""
    root = _image(tmp_path, {"etc/passwd": _ACCOUNTS})
    make_tree(
        tmp_path,
        {
            "a-other/bodyfile.txt": _passwd_entry(len(_ACCOUNTS) + 1),
            "b-empty/bodyfile.txt": "",
            "c-locked/bodyfile.txt": _passwd_entry(len(_ACCOUNTS)),
        },
    )
    locked = tmp_path / "c-locked" / "bodyfile.txt"
    _refuse_to_read(monkeypatch, locked)

    with caplog.at_level(logging.WARNING, logger=_CONTEXT_LOGGER):
        bodyfile = build_context(root).filesystem.bodyfile

    context_warnings = [
        message
        for logger_name, _level, message in caplog.record_tuples
        if logger_name == _CONTEXT_LOGGER
    ]
    assert bodyfile is None
    assert context_warnings == [
        _FOREIGN_BODYFILE_WARNING.format(tmp_path / "a-other" / "bodyfile.txt"),
        _EMPTY_BODYFILE_WARNING.format(tmp_path / "b-empty" / "bodyfile.txt"),
    ]
    assert [failure.label for failure in ledger.failures()] == [
        f"bodyfile artifact {locked}"
    ]


def test_size_check_reads_the_account_list_inside_the_tree(tmp_path: Path) -> None:
    """A bodyfile fitting a passwd outside the tree, reached through /etc, is unused."""
    outside = make_tree(tmp_path / "outside", {"passwd": _ACCOUNTS})
    root = tmp_path / "image"
    root.mkdir()
    link_directory(root / "etc", outside)
    make_tree(tmp_path, {"bodyfile/bodyfile.txt": _passwd_entry(len(_ACCOUNTS))})

    assert build_context(root).filesystem.bodyfile is None


def test_root_that_is_its_own_parent_takes_no_bodyfile_from_its_folders(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Folders beside a drive root are the image's, so a bodyfile in one is left out."""
    root = _image(
        tmp_path,
        {"etc/passwd": _ACCOUNTS, "home/bodyfile.txt": _passwd_entry(len(_ACCOUNTS))},
    )
    monkeypatch.chdir(root)

    assert build_context(Path()).filesystem.bodyfile is None


def test_named_bodyfile_is_used_as_given(tmp_path: Path) -> None:
    """A bodyfile passed by name is used even though it describes another tree."""
    root = _image(tmp_path, {"etc/passwd": _ACCOUNTS})
    make_tree(tmp_path, {"elsewhere/body.txt": body_line("/etc/shadow") + "\n"})

    context = build_context(root, metadata_file=tmp_path / "elsewhere" / "body.txt")

    assert context.filesystem.bodyfile is not None
    assert "bodyfile" in {record.name for record in context.inventory()}


def test_named_bodyfile_that_fails_to_open_is_recorded(tmp_path: Path) -> None:
    """A bodyfile the host refuses to read is a lost artifact, and the scan goes on."""
    root = _image(tmp_path, {"etc/passwd": _ACCOUNTS})

    context = build_context(root, metadata_file=tmp_path)

    assert context.filesystem.bodyfile is None
    assert [failure.check_id for failure in ledger.failures()] == ["bodyfile"]


def test_named_bodyfile_without_a_usable_line_is_left_out(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A bodyfile that lists nothing usable leaves the scan without one, and says so."""
    root = _image(tmp_path, {"etc/passwd": _ACCOUNTS})
    source = tmp_path / "elsewhere" / "body.txt"
    make_tree(tmp_path, {"elsewhere/body.txt": "a line of free text\n"})

    with caplog.at_level(logging.WARNING, logger=_CONTEXT_LOGGER):
        context = build_context(root, metadata_file=source)

    assert context.filesystem.bodyfile is None
    assert "bodyfile" not in {record.name for record in context.inventory()}
    assert caplog.messages == [_EMPTY_BODYFILE_WARNING.format(source)]
