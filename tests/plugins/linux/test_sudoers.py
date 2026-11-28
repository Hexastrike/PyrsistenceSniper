"""Tests for the sudoers and doas rule checks (T1548.003)."""

from __future__ import annotations

from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.linux.T1548.sudoers import DoasRule, SudoersRule

from .conftest import linux_context
from .trees import linked_context

_SUDOERS_FILE = "/etc/sudoers"
_DOAS_CONF = "/etc/doas.conf"
_DOAS_D = "/etc/doas.d"
_READ_LIMIT_BYTES = 1 << 20

_SUDOERS_ROOT_RULE = "root ALL=(ALL:ALL) ALL"
_SUDOERS_GRANT = "eve ALL=(ALL) NOPASSWD: ALL"
_DOAS_GRANT = "permit nopass eve"
_DOAS_OTHER_GRANT = "permit nopass bob"
_DOAS_ECHO_RULE = "permit nopass eve cmd /bin/echo args"


def test_every_sudoers_statement_is_a_row_naming_its_file(tmp_path: Path) -> None:
    """Each statement of the main file and of an included file is a row as root."""
    drop_in = "/etc/sudoers.d/90-deploy"
    granted = "deploy ALL=(ALL) NOPASSWD: ALL"
    sudoers = f"Defaults env_reset\n{_SUDOERS_ROOT_RULE}\n@includedir /etc/sudoers.d\n"
    context = linux_context(
        tmp_path,
        {
            _SUDOERS_FILE.lstrip("/"): sudoers,
            drop_in.lstrip("/"): f"{granted}\n",
        },
    )

    findings = SudoersRule(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (_SUDOERS_FILE, "Defaults env_reset", AccessLevel.ROOT),
        (_SUDOERS_FILE, _SUDOERS_ROOT_RULE, AccessLevel.ROOT),
        (drop_in, granted, AccessLevel.ROOT),
    ]
    assert all(f.command == "" for f in findings)


def test_sudoers_rule_leaves_the_file_columns_empty(tmp_path: Path) -> None:
    """A rule starts no program, so resolution fills no file column for it."""
    context = linux_context(
        tmp_path,
        {_SUDOERS_FILE.lstrip("/"): "alice ALL=(ALL) /bin/sh\n", "bin/sh": "elf"},
    )

    (finding,) = SudoersRule(context).run()
    resolved = context.resolve(finding)

    assert (resolved.exists, resolved.is_in_os_directory) == (None, None)
    assert resolved.triage_notes == ""


def test_sudoers_rule_behind_a_comment_ending_in_a_backslash_is_a_row(
    tmp_path: Path,
) -> None:
    """A comment ends at its own newline, so the rule on the next line is reported."""
    context = linux_context(
        tmp_path,
        {_SUDOERS_FILE.lstrip("/"): f"# see ticket 4711 \\\n{_SUDOERS_GRANT}\n"},
    )

    (finding,) = SudoersRule(context).run()

    assert (finding.path, finding.value) == (_SUDOERS_FILE, _SUDOERS_GRANT)


def test_statements_of_the_sudo_rs_file_are_rows_naming_it(tmp_path: Path) -> None:
    """sudo-rs takes its policy from /etc/sudoers-rs, so its statements are rows too."""
    context = linux_context(
        tmp_path,
        {
            _SUDOERS_FILE.lstrip("/"): f"{_SUDOERS_ROOT_RULE}\n",
            "etc/sudoers-rs": f"{_SUDOERS_GRANT}\n",
        },
    )

    findings = SudoersRule(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (_SUDOERS_FILE, _SUDOERS_ROOT_RULE, AccessLevel.ROOT),
        ("/etc/sudoers-rs", _SUDOERS_GRANT, AccessLevel.ROOT),
    ]


def test_sudoers_rule_stated_again_and_again_is_one_row(tmp_path: Path) -> None:
    """A sudoers file that repeats one rule gives one finding for it."""
    context = linux_context(
        tmp_path, {_SUDOERS_FILE.lstrip("/"): f"{_SUDOERS_GRANT}\n" * 1000}
    )

    (finding,) = SudoersRule(context).run()

    assert (finding.path, finding.value) == (_SUDOERS_FILE, _SUDOERS_GRANT)


def test_sudoers_padded_past_the_size_limit_is_recorded_as_lost(tmp_path: Path) -> None:
    """An oversized sudoers file costs its rules and is named in the ledger."""
    padded = f"{_SUDOERS_GRANT}\n" + "#" * _READ_LIMIT_BYTES
    context = linux_context(tmp_path, {_SUDOERS_FILE.lstrip("/"): padded})

    assert SudoersRule(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == ("sudoers_rule", _SUDOERS_FILE)


def test_each_doas_rule_is_a_row_with_its_blanks_collapsed(tmp_path: Path) -> None:
    """Each rule of doas.conf and of a .conf file in doas.d is a row as root."""
    drop_in = f"{_DOAS_D}/backup.conf"
    granted = "permit nopass backup cmd /usr/bin/rsync"
    context = linux_context(
        tmp_path,
        {
            _DOAS_CONF.lstrip("/"): (
                "permit   persist  :wheel\n"
                "permit nopass\tdeploy as root cmd /usr/bin/systemctl\n"
            ),
            drop_in.lstrip("/"): f"{granted}\n",
        },
    )

    findings = DoasRule(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (_DOAS_CONF, "permit persist :wheel", AccessLevel.ROOT),
        (
            _DOAS_CONF,
            "permit nopass deploy as root cmd /usr/bin/systemctl",
            AccessLevel.ROOT,
        ),
        (drop_in, granted, AccessLevel.ROOT),
    ]
    assert all(f.command == "" for f in findings)


def test_doas_comment_and_blank_lines_are_skipped(tmp_path: Path) -> None:
    """Comment lines, flush or indented, and blank lines yield no finding."""
    text = "# permit nopass eve\n\n    # permit nopass mallory\npermit :wheel\n"
    context = linux_context(tmp_path, {_DOAS_CONF.lstrip("/"): text})

    values = [finding.value for finding in DoasRule(context).run()]

    assert values == ["permit :wheel"]


def test_doas_rule_stated_again_and_again_is_one_row(tmp_path: Path) -> None:
    """A doas.conf that repeats a rule, in other blanks too, gives one finding."""
    text = f"{_DOAS_GRANT}\n" * 1000 + "permit  nopass\teve\n"
    context = linux_context(tmp_path, {_DOAS_CONF.lstrip("/"): text})

    (finding,) = DoasRule(context).run()

    assert (finding.path, finding.value) == (_DOAS_CONF, _DOAS_GRANT)


@pytest.mark.parametrize(
    "argument",
    ['"a  b"', '"a\tb"', "a\\  b", "a\\ "],
    ids=["quoted-spaces", "quoted-tab", "escaped-space", "escaped-trailing-space"],
)
def test_doas_quoted_or_escaped_blanks_stay_as_written(
    tmp_path: Path, argument: str
) -> None:
    """doas keeps a quoted or escaped blank in its word, so the row keeps it too."""
    rule = f"{_DOAS_ECHO_RULE} {argument}"
    context = linux_context(tmp_path, {_DOAS_CONF.lstrip("/"): f"{rule}\n"})

    values = [finding.value for finding in DoasRule(context).run()]

    assert values == [rule]


def test_doas_rules_apart_only_in_quoted_blanks_are_two_rows(tmp_path: Path) -> None:
    """Rules whose quoted arguments differ only in their blanks are two rows."""
    rules = [f'{_DOAS_ECHO_RULE} "a  b"', f'{_DOAS_ECHO_RULE} "a b"']
    context = linux_context(
        tmp_path, {_DOAS_CONF.lstrip("/"): "".join(f"{rule}\n" for rule in rules)}
    )

    values = [finding.value for finding in DoasRule(context).run()]

    assert values == rules


def test_doas_d_file_of_another_suffix_is_skipped(tmp_path: Path) -> None:
    """A file in /etc/doas.d whose name ends in another suffix is left unread."""
    context = linux_context(
        tmp_path,
        {
            f"{_DOAS_D}/site.conf.bak".lstrip("/"): f"{_DOAS_GRANT}\n",
            f"{_DOAS_D}/README".lstrip("/"): "permit nopass mallory\n",
        },
    )

    assert DoasRule(context).run() == []


def test_hidden_conf_files_of_doas_d_are_rows(tmp_path: Path) -> None:
    """doas reads each name in doas.d that ends in .conf, a leading dot included."""
    bare = f"{_DOAS_D}/.conf"
    hidden = f"{_DOAS_D}/.hidden.conf"
    context = linux_context(
        tmp_path,
        {
            bare.lstrip("/"): f"{_DOAS_OTHER_GRANT}\n",
            hidden.lstrip("/"): f"{_DOAS_GRANT}\n",
        },
    )

    findings = DoasRule(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (bare, _DOAS_OTHER_GRANT),
        (hidden, _DOAS_GRANT),
    ]


def test_link_in_doas_d_to_a_rule_file_is_a_row(tmp_path: Path) -> None:
    """doas follows a link in doas.d to a file, so the rule the file holds is a row."""
    target = "/srv/rules/eve"
    link = f"{_DOAS_D}/eve.conf"
    context = linked_context(
        tmp_path, {target.lstrip("/"): f"{_DOAS_GRANT}\n"}, {link: target}
    )

    findings = DoasRule(context).run()

    assert [(f.path, f.value) for f in findings] == [(link, _DOAS_GRANT)]


def test_doas_d_that_is_a_link_is_left_unread(tmp_path: Path) -> None:
    """doas skips a doas.d that is a link, so the rules behind the link yield no row."""
    store = "/srv/rules"
    context = linked_context(
        tmp_path,
        {
            _DOAS_CONF.lstrip("/"): f"{_DOAS_OTHER_GRANT}\n",
            f"{store}/eve.conf".lstrip("/"): f"{_DOAS_GRANT}\n",
        },
        {_DOAS_D: store},
    )

    values = [finding.value for finding in DoasRule(context).run()]

    assert values == [_DOAS_OTHER_GRANT]


def test_doas_d_that_is_a_file_is_left_unread(tmp_path: Path) -> None:
    """doas lists doas.d as a folder, so a plain file of that name yields no row."""
    context = linux_context(
        tmp_path,
        {
            _DOAS_CONF.lstrip("/"): f"{_DOAS_OTHER_GRANT}\n",
            _DOAS_D.lstrip("/"): f"{_DOAS_GRANT}\n",
        },
    )

    values = [finding.value for finding in DoasRule(context).run()]

    assert values == [_DOAS_OTHER_GRANT]


def test_doas_conf_that_is_a_folder_is_left_unread(tmp_path: Path) -> None:
    """doas fails to read a folder at doas.conf, so the files in it yield no row."""
    context = linux_context(
        tmp_path,
        {
            f"{_DOAS_CONF}/rules".lstrip("/"): f"{_DOAS_GRANT}\n",
            f"{_DOAS_CONF}/rules.conf".lstrip("/"): f"{_DOAS_GRANT}\n",
        },
    )

    assert DoasRule(context).run() == []


@pytest.mark.parametrize(
    "line_break",
    ["\v", "\f", "\r", "\x1c", "\x85", "\N{LINE SEPARATOR}"],
    ids=[
        "vertical-tab",
        "form-feed",
        "carriage-return",
        "file-separator",
        "next-line",
        "line-separator",
    ],
)
def test_doas_rule_behind_another_line_break_stays_in_the_comment(
    tmp_path: Path, line_break: str
) -> None:
    """Only a newline ends a doas line, so a rule after another break is commented."""
    text = f"# retired{line_break}{_DOAS_GRANT}\n"
    context = linux_context(tmp_path, {_DOAS_CONF.lstrip("/"): text})

    assert DoasRule(context).run() == []


def test_doas_rule_continued_on_the_next_line_is_one_row(tmp_path: Path) -> None:
    """A backslash before the newline joins the next line, so the rule is one row."""
    context = linux_context(
        tmp_path, {_DOAS_CONF.lstrip("/"): "permit nopass \\\n\teve\n"}
    )

    values = [finding.value for finding in DoasRule(context).run()]

    assert values == [_DOAS_GRANT]


@pytest.mark.parametrize("argument", ['"a#b"', "a\\#b"], ids=["quoted", "escaped"])
def test_doas_hash_quoted_or_escaped_leaves_the_line_continued(
    tmp_path: Path, argument: str
) -> None:
    """A quoted or escaped "#" opens no comment, so the next line is joined."""
    rule = f"{_DOAS_ECHO_RULE} {argument}"
    context = linux_context(tmp_path, {_DOAS_CONF.lstrip("/"): f"{rule} \\\nc\n"})

    values = [finding.value for finding in DoasRule(context).run()]

    assert values == [f"{rule} c"]


def test_doas_quote_open_at_a_continued_line_spans_the_join(tmp_path: Path) -> None:
    """A quote open at a continued line stays open, so a "#" after the join is kept."""
    text = f'{_DOAS_ECHO_RULE} "a \\\n#b" \\\nc\n'
    context = linux_context(tmp_path, {_DOAS_CONF.lstrip("/"): text})

    values = [finding.value for finding in DoasRule(context).run()]

    assert values == [f'{_DOAS_ECHO_RULE} "a #b" c']


def test_doas_comment_ending_in_a_backslash_joins_no_line(tmp_path: Path) -> None:
    """A comment ends at its own newline, so the rules around it stay apart."""
    commented = f"{_DOAS_OTHER_GRANT} # ticket 4711 \\"
    text = f"# retired \\\n{commented}\n{_DOAS_GRANT}\n"
    context = linux_context(tmp_path, {_DOAS_CONF.lstrip("/"): text})

    values = [finding.value for finding in DoasRule(context).run()]

    assert values == [commented, _DOAS_GRANT]


@pytest.mark.parametrize(
    ("ending", "rules"),
    [
        ("\\\\", [f"{_DOAS_ECHO_RULE} a\\\\", _DOAS_OTHER_GRANT]),
        ("\\\\\\", [f"{_DOAS_ECHO_RULE} a\\\\{_DOAS_OTHER_GRANT}"]),
    ],
    ids=["two-backslashes", "three-backslashes"],
)
def test_doas_line_ending_in_an_odd_run_of_backslashes_joins_the_next(
    tmp_path: Path, ending: str, rules: list[str]
) -> None:
    """A backslash pair stands for one backslash, so an odd run joins the next line."""
    text = f"{_DOAS_ECHO_RULE} a{ending}\n{_DOAS_OTHER_GRANT}\n"
    context = linux_context(tmp_path, {_DOAS_CONF.lstrip("/"): text})

    values = [finding.value for finding in DoasRule(context).run()]

    assert values == rules


def test_doas_backslash_closing_the_file_stays_in_the_row(tmp_path: Path) -> None:
    """A backslash with no newline after it joins nothing and stays in the last rule."""
    text = f"{_DOAS_OTHER_GRANT} \\\n{_DOAS_GRANT} \\"
    context = linux_context(tmp_path, {_DOAS_CONF.lstrip("/"): text})

    values = [finding.value for finding in DoasRule(context).run()]

    assert values == [f"{_DOAS_OTHER_GRANT} {_DOAS_GRANT} \\"]


@pytest.mark.parametrize(
    ("line", "rule"),
    [
        ("permit nopass\xa0eve\n", "permit nopass\xa0eve"),
        (f"{_DOAS_GRANT}\r\n", f"{_DOAS_GRANT}\r"),
        ("\r\n", "\r"),
    ],
    ids=["no-break-space", "carriage-return", "lone-carriage-return"],
)
def test_doas_rule_keeps_whitespace_other_than_spaces_and_tabs(
    tmp_path: Path, line: str, rule: str
) -> None:
    """doas parts words at spaces and tabs, so other whitespace stays in the rule."""
    context = linux_context(tmp_path, {_DOAS_CONF.lstrip("/"): line})

    values = [finding.value for finding in DoasRule(context).run()]

    assert values == [rule]


def test_doas_file_padded_past_the_size_limit_is_recorded_as_lost(
    tmp_path: Path,
) -> None:
    """An oversized doas.conf costs its rules and is named in the ledger."""
    padded = f"{_DOAS_GRANT}\n" + "#" * _READ_LIMIT_BYTES
    context = linux_context(tmp_path, {_DOAS_CONF.lstrip("/"): padded})

    assert DoasRule(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == ("doas_rule", _DOAS_CONF)
    assert f"exceeds {_READ_LIMIT_BYTES} bytes" in failure.error


def test_host_without_a_sudoers_or_doas_policy_yields_no_findings(
    tmp_path: Path,
) -> None:
    """A host without sudoers and doas files yields no findings."""
    context = linux_context(tmp_path, {})

    assert SudoersRule(context).run() == []
    assert DoasRule(context).run() == []
