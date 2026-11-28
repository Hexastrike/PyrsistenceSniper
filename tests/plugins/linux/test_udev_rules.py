"""Tests for the udev rule command check (T1546.017)."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel, Finding
from pyrsistencesniper.plugins.linux.T1546.udev_rules import UdevRuleCommand

from .conftest import linux_context
from .trees import linked_context

_RULES_FILE = "etc/udev/rules.d/99-agent.rules"
_ROW_PATH = f"/{_RULES_FILE}"
_SIZE_LIMIT = 4 << 20
_LAB_MATCH = 'SUBSYSTEM=="net", KERNEL=="lo", '
_UDEV_219_LINE_SIZE = 16384
_UDEV_219_ONLY_RUN = 'RUN+="/opt/implant", WAIT_FOR="/sys/x", '


def _padded(length: int, head: str = "", tail: str = "") -> str:
    """Return a lab rule of length bytes, an ENV value padded between head and tail."""
    opener = f'{_LAB_MATCH}{head}ENV{{PAD}}="'
    closer = f'"{tail}'
    return opener + "a" * (length - len(opener) - len(closer)) + closer


def _rows(tmp_path: Path, rules: str | bytes) -> list[Finding]:
    """Return the rows of one rules file in /etc/udev/rules.d holding the text."""
    context = linux_context(tmp_path, {_RULES_FILE: ""})
    content = rules.encode() if isinstance(rules, str) else rules
    (tmp_path / "image" / _RULES_FILE).write_bytes(content)
    return UdevRuleCommand(context).run()


def test_run_program_and_import_keys_are_rows_labelled_with_their_key(
    tmp_path: Path,
) -> None:
    """Each program a RUN, PROGRAM or IMPORT{program} key starts is one row, as root."""
    rules = """\
ACTION=="add", SUBSYSTEM=="usb", RUN+="/usr/local/bin/usb-agent --add"
ACTION=="add", SUBSYSTEM=="net", RUN{program}+="/opt/agent/net.sh"
KERNEL=="sd*", PROGRAM="/opt/agent/name %k", SYMLINK+="disk/%c"
SUBSYSTEM=="block", IMPORT{program}="/opt/agent/env.sh $devnode"
"""
    findings = _rows(tmp_path, rules)

    assert [(f.path, f.value) for f in findings] == [
        (f"{_ROW_PATH} [RUN]", "/usr/local/bin/usb-agent --add"),
        (f"{_ROW_PATH} [RUN]", "/opt/agent/net.sh"),
        (f"{_ROW_PATH} [PROGRAM]", "/opt/agent/name %k"),
        (f"{_ROW_PATH} [IMPORT]", "/opt/agent/env.sh $devnode"),
    ]
    assert all(f.access_gained is AccessLevel.ROOT for f in findings)


def test_command_stated_many_times_in_a_file_is_one_row(tmp_path: Path) -> None:
    """A rules file that repeats one command for several devices reports it once."""
    rules = "".join(
        f'KERNEL=="sd{letter}", RUN+="/opt/agent/disk.sh"\n' for letter in "abc"
    )

    (finding,) = _rows(tmp_path, rules)

    assert finding.value == "/opt/agent/disk.sh"


def test_program_without_a_directory_resolves_in_the_udev_folders(
    tmp_path: Path,
) -> None:
    """A bare program name stands for its file in /usr/lib/udev or /lib/udev."""
    rules = 'RUN+="vendor-helper --add"\nRUN+="legacy-helper"\n'
    context = linux_context(
        tmp_path, {_RULES_FILE: rules, "lib/udev/legacy-helper": "#!/bin/sh\n"}
    )

    vendor, legacy = UdevRuleCommand(context).run()
    resolved = context.resolve(legacy)

    assert vendor.resolve_target == "/usr/lib/udev/vendor-helper"
    assert legacy.resolve_target == "/lib/udev/legacy-helper"
    assert resolved.exists is True
    assert resolved.sha256 == hashlib.sha256(b"#!/bin/sh\n").hexdigest()


@pytest.mark.parametrize(
    ("program", "command"),
    [
        pytest.param("helpers/agent", "helpers/agent --add", id="subfolder"),
        pytest.param("./agent", "./agent", id="current_folder"),
        pytest.param("agent", "agent --add", id="bare_name"),
    ],
)
def test_relative_program_resolves_to_the_first_udev_folder_holding_it(
    tmp_path: Path, program: str, command: str
) -> None:
    """A relative program found in /lib/udev alone resolves to its file there."""
    context = linux_context(
        tmp_path,
        {
            _RULES_FILE: f'RUN+="{command}"\n',
            "lib/udev/agent": "#!/bin/sh\n",
            "lib/udev/helpers/agent": "#!/bin/sh\n",
        },
    )

    (finding,) = UdevRuleCommand(context).run()

    assert finding.resolve_target == f"/lib/udev/{program}"
    assert context.resolve(finding).exists is True


@pytest.mark.parametrize(
    ("command", "resolve_target"),
    [
        pytest.param(
            "helpers/agent --add", "/usr/lib/udev/helpers/agent", id="subfolder"
        ),
        pytest.param("./agent", "/usr/lib/udev/./agent", id="current_folder"),
        pytest.param(
            "'vendor helper' --add", "/usr/lib/udev/vendor helper", id="quoted_name"
        ),
    ],
)
def test_relative_program_resolves_below_the_udev_folder(
    tmp_path: Path, command: str, resolve_target: str
) -> None:
    """udev runs a program whose path starts without a slash from its own folder."""
    (finding,) = _rows(tmp_path, f'RUN+="{command}"\n')

    assert (finding.value, finding.resolve_target) == (command, resolve_target)


def test_program_climbing_out_of_the_udev_folder_resolves_to_its_file(
    tmp_path: Path,
) -> None:
    """udev joins a relative program to its folder, so a ../ climbs out of it."""
    context = linux_context(
        tmp_path,
        {_RULES_FILE: 'RUN+="../../../tmp/implant"\n', "tmp/implant": "#!/bin/sh\n"},
    )

    (finding,) = UdevRuleCommand(context).run()
    resolved = context.resolve(finding)

    assert finding.resolve_target == "/usr/lib/udev/../../../tmp/implant"
    assert resolved.exists is True
    assert resolved.sha256 == hashlib.sha256(b"#!/bin/sh\n").hexdigest()


def test_folder_named_like_the_program_is_passed_over(tmp_path: Path) -> None:
    """A program stands for a file, so a folder that carries its name is skipped."""
    context = linux_context(
        tmp_path,
        {
            _RULES_FILE: 'RUN+="helper --add"\n',
            "usr/lib/udev/helper/notes": "kept by the vendor\n",
            "lib/udev/helper": "#!/bin/sh\n",
        },
    )

    (finding,) = UdevRuleCommand(context).run()

    assert finding.resolve_target == "/lib/udev/helper"


def test_absolute_program_leaves_the_resolve_target_empty(tmp_path: Path) -> None:
    """A program given with its directory is resolved from the command line itself."""
    (finding,) = _rows(tmp_path, 'RUN+="/opt/agent/run --add"\n')

    assert (finding.command, finding.resolve_target) == (None, "")


def test_command_opening_with_a_substitution_names_no_program(tmp_path: Path) -> None:
    """A value starting with $ or % is filled in per event, so no file is resolved."""
    rules = (
        'RUN+="$env{AGENT} --add"\nPROGRAM="%E{AGENT}"\nRUN+="\'$env{AGENT}\' --add"\n'
    )
    findings = _rows(tmp_path, rules)

    assert [(f.value, f.command, f.resolve_target) for f in findings] == [
        ("$env{AGENT} --add", "", ""),
        ("%E{AGENT}", "", ""),
        ("'$env{AGENT}' --add", "", ""),
    ]


def test_rules_file_in_etc_hides_the_vendor_file_of_the_same_name(
    tmp_path: Path,
) -> None:
    """A file name counts once, from the first directory of udev's search order."""
    context = linux_context(
        tmp_path,
        {
            "etc/udev/rules.d/80-net.rules": 'RUN+="/opt/agent/net.sh"\n',
            "usr/lib/udev/rules.d/80-net.rules": 'RUN+="/usr/lib/udev/net-helper"\n',
            "usr/lib/udev/rules.d/90-disk.rules": 'RUN+="/usr/lib/udev/disk-helper"\n',
        },
    )

    findings = UdevRuleCommand(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/udev/rules.d/80-net.rules [RUN]", "/opt/agent/net.sh"),
        ("/usr/lib/udev/rules.d/90-disk.rules [RUN]", "/usr/lib/udev/disk-helper"),
    ]


def test_rules_file_linked_to_dev_null_hides_the_vendor_file(tmp_path: Path) -> None:
    """A link to /dev/null hides the vendor file of that name and yields no row."""
    context = linked_context(
        tmp_path,
        {
            "usr/lib/udev/rules.d/80-net.rules": 'RUN+="/usr/lib/udev/net-helper"\n',
            "usr/lib/udev/rules.d/90-disk.rules": 'RUN+="/usr/lib/udev/disk-helper"\n',
        },
        {"/etc/udev/rules.d/80-net.rules": "/dev/null"},
    )

    paths = [finding.path for finding in UdevRuleCommand(context).run()]

    assert paths == ["/usr/lib/udev/rules.d/90-disk.rules [RUN]"]


@pytest.mark.parametrize(
    ("rules", "command"),
    [
        pytest.param(
            'ACTION=="add", SUBSYSTEM=="usb", \\\n    RUN+="/opt/agent/usb.sh"\n',
            "/opt/agent/usb.sh",
            id="continued_line",
        ),
        pytest.param(
            '# RUN+="/opt/agent/disabled"\nRUN+="/opt/agent/enabled"\n',
            "/opt/agent/enabled",
            id="comment_line",
        ),
    ],
)
def test_rule_text_is_read_the_way_udev_reads_it(
    tmp_path: Path, rules: str, command: str
) -> None:
    """A backslash joins lines and a comment line is skipped."""
    values = [finding.value for finding in _rows(tmp_path, rules)]

    assert values == [command]


def test_escaped_quote_is_kept_by_udev_252_and_ends_the_value_in_udev_219(
    tmp_path: Path,
) -> None:
    """udev 252 runs the whole quoted command, udev 219 the text before the quote."""
    rules = 'RUN+="/bin/sh -c \\"echo plugged >> /run/agent.log\\""\n'

    values = [finding.value for finding in _rows(tmp_path, rules)]

    assert values == ['/bin/sh -c "echo plugged >> /run/agent.log"', "/bin/sh -c \\"]


@pytest.mark.parametrize(
    "rules",
    [
        pytest.param(
            '# note \\\nRUN+="/opt/implant"\n',
            id="after_a_comment_ending_in_a_backslash",
        ),
        pytest.param(
            'ACTION=="add", RU\\\nN+="/opt/implant"\n', id="key_over_two_lines"
        ),
        pytest.param(
            'ACTION=="add", RUN+\\\n="/opt/implant"\n', id="operator_over_two_lines"
        ),
        pytest.param(
            'KERNEL=="sd*", \\\n# RUN+="/opt/disabled"\nRUN+="/opt/implant"\n',
            id="comment_between_the_lines",
        ),
        pytest.param(
            'ACTION=="add", RU\\\\\n\nN+="/opt/implant"\n',
            id="empty_line_after_two_backslashes",
        ),
        pytest.param(
            'ACTION=="add", RU\\\\\n\\\n\nN+="/opt/implant"\n',
            id="line_of_one_backslash",
        ),
    ],
)
def test_continued_rule_is_joined_the_way_udev_joins_it(
    tmp_path: Path, rules: str
) -> None:
    """udev 252 and later join lines with nothing between, comment lines left out."""
    findings = _rows(tmp_path, rules)

    assert [(f.path, f.value) for f in findings] == [
        (f"{_ROW_PATH} [RUN]", "/opt/implant")
    ]


@pytest.mark.parametrize(
    ("rules", "commands"),
    [
        pytest.param(
            'RUN+="/opt/imp\\\n    lant"\n',
            ["/opt/implant", "/opt/imp    lant"],
            id="indented_line",
        ),
        pytest.param(
            f'{_LAB_MATCH}RUN+="/opt/pyrsq_g06a\\\n   b"\n',
            ["/opt/pyrsq_g06ab", "/opt/pyrsq_g06a   b"],
            id="lab_indented_line",
        ),
        pytest.param(
            f'{_LAB_MATCH}RUN+="/opt/pyrsq_g07a\\\n#b"\n'
            f'{_LAB_MATCH}RUN+="/opt/pyrsq-z-control"\n',
            ["/opt/pyrsq_g07a#b", "/opt/pyrsq-z-control"],
            id="lab_comment_line_before_a_rule",
        ),
        pytest.param(
            f'{_LAB_MATCH}RUN+="/opt/pyrsq_f05a\\\n#b"\n"\n'
            f'{_LAB_MATCH}RUN+="/opt/pyrsq-z-control"\n',
            ["/opt/pyrsq_f05a", "/opt/pyrsq-z-control", "/opt/pyrsq_f05a#b"],
            id="lab_comment_line_before_a_quote",
        ),
    ],
)
def test_continued_value_gives_the_commands_udev_219_and_252_run(
    tmp_path: Path, rules: str, commands: list[str]
) -> None:
    """udev 219 keeps a continued value's indent and comment lines; 252 drops them."""
    values = [finding.value for finding in _rows(tmp_path, rules)]

    assert values == commands


@pytest.mark.parametrize(
    "rules",
    [
        pytest.param(
            'ACTION=="add", RU\\\n\nN+="/opt/implant"\n',
            id="empty_line_after_the_backslash",
        ),
        pytest.param('RUN+="/opt/imp\\\x00\nlant"\n', id="two_line_ends_in_a_row"),
    ],
)
def test_rule_udev_leaves_unfinished_yields_no_row(tmp_path: Path, rules: str) -> None:
    """A continued rule cut short by an empty line or a NUL byte yields no row."""
    assert _rows(tmp_path, rules) == []


@pytest.mark.parametrize(
    "end",
    [
        pytest.param("\\\n", id="after_the_backslash"),
        pytest.param("\\", id="at_the_backslash"),
    ],
)
def test_rule_the_file_ends_inside_is_a_row_as_udev_219_runs_it(
    tmp_path: Path, end: str
) -> None:
    """udev 252 drops a rule the file ends inside, udev 219 runs the keys it read."""
    findings = _rows(tmp_path, f'{_LAB_MATCH}RUN+="/opt/implant"{end}')

    assert [(f.path, f.value) for f in findings] == [
        (f"{_ROW_PATH} [RUN]", "/opt/implant")
    ]


@pytest.mark.parametrize(
    ("rules", "commands"),
    [
        pytest.param(
            _padded(_UDEV_219_LINE_SIZE - 1, tail=" junk") + ', RUN+="/opt/h03"\n',
            ["/opt/h03"],
            id="rest_of_a_line_past_the_buffer",
        ),
        pytest.param(
            _padded(_UDEV_219_LINE_SIZE - 3, head=_UDEV_219_ONLY_RUN) + "\n",
            ["/opt/implant"],
            id="line_that_fits_the_buffer",
        ),
        pytest.param(
            _padded(_UDEV_219_LINE_SIZE - 2, head=_UDEV_219_ONLY_RUN) + "\n",
            [],
            id="line_that_fills_the_buffer",
        ),
        pytest.param(
            _padded(_UDEV_219_LINE_SIZE - 1, head=_UDEV_219_ONLY_RUN, tail="\\z")
            + "\n",
            [],
            id="full_buffer_continued_by_a_lone_newline",
        ),
    ],
)
def test_line_past_the_udev_219_buffer_is_read_in_pieces(
    tmp_path: Path, rules: str, commands: list[str]
) -> None:
    """udev 219 drops a line that fills its buffer and reads the rest as a rule."""
    values = [finding.value for finding in _rows(tmp_path, rules)]

    assert values == commands


@pytest.mark.parametrize(
    ("joined_length", "commands"),
    [
        pytest.param(_UDEV_219_LINE_SIZE - 2, ["/opt/implant"], id="fits_the_buffer"),
        pytest.param(_UDEV_219_LINE_SIZE - 1, [], id="fills_the_buffer"),
    ],
)
def test_joined_line_that_fills_the_udev_219_buffer_is_dropped(
    tmp_path: Path, joined_length: int, commands: list[str]
) -> None:
    """udev 219 drops a rule whose joined lines fill its buffer of 16384 bytes."""
    first = f"{_LAB_MATCH}{_UDEV_219_ONLY_RUN}\\\n"
    second_length = joined_length - len(first) + len("\\\n")
    second = 'ENV{PAD}="' + "a" * (second_length - len('ENV{PAD}=""\n')) + '"\n'

    values = [finding.value for finding in _rows(tmp_path, first + second)]

    assert values == commands


def test_rules_around_an_empty_line_are_both_reported(tmp_path: Path) -> None:
    """An empty line with no rule open before it leaves the rules around it whole."""
    rules = 'RUN+="/opt/agent/first"\n\n   \nRUN+="/opt/agent/second"\n'

    values = [finding.value for finding in _rows(tmp_path, rules)]

    assert values == ["/opt/agent/first", "/opt/agent/second"]


def test_key_after_a_value_that_holds_the_start_of_a_key_is_reported(
    tmp_path: Path,
) -> None:
    """udev reads a rule key by key, so the RUN after such a value still runs."""
    rules = 'ENV{NOTE}="RUN=", RUN+="/opt/implant"\n'

    values = [finding.value for finding in _rows(tmp_path, rules)]

    assert values == ["/opt/implant"]


@pytest.mark.parametrize(
    "first",
    [
        pytest.param("/opt/first RUN=", id="run"),
        pytest.param("/opt/first IMPORT{program}=", id="import"),
        pytest.param("/opt/first PROGRAM==", id="program"),
    ],
)
def test_text_inside_a_value_opens_no_key(tmp_path: Path, first: str) -> None:
    """A value holding the text of a key stays one value, and the next key follows."""
    rules = f'RUN+="{first}", RUN+="/opt/second"\n'

    values = [finding.value for finding in _rows(tmp_path, rules)]

    assert values == [first, "/opt/second"]


def test_backslash_before_a_quote_keeps_the_quote_in_a_plain_value(
    tmp_path: Path,
) -> None:
    """udev 252 keeps a quote after a backslash, and udev 219 ends the value there."""
    rules = 'RUN+="/opt/first\\\\" --x", RUN+="/opt/second"\n'

    values = [finding.value for finding in _rows(tmp_path, rules)]

    assert values == ['/opt/first\\" --x', "/opt/second", "/opt/first\\\\"]


@pytest.mark.parametrize(
    "rest",
    [
        pytest.param('ENV{NOTE}=e"\\q", RUN+="/opt/second"', id="refused_escape"),
        pytest.param('ENV{NOTE}=i"x", RUN+="/opt/second"', id="caseless_assignment"),
        pytest.param('junk RUN+="/opt/second"', id="key_without_an_operator"),
        pytest.param('="x", RUN+="/opt/second"', id="empty_key"),
        pytest.param(
            'ENV{DISK}==i"sda", WAIT_FOR="/sys/x", RUN+="/opt/second"',
            id="caseless_value_in_a_rule_udev_252_drops",
        ),
    ],
)
def test_keys_after_a_pair_udev_fails_to_read_yield_no_row(
    tmp_path: Path, rest: str
) -> None:
    """udev 219 runs the keys before a pair it fails to read and no key after it."""
    rules = f'RUN+="/opt/first", {rest}\n'

    values = [finding.value for finding in _rows(tmp_path, rules)]

    assert values == ["/opt/first"]


@pytest.mark.parametrize(
    "comparison",
    [
        pytest.param('KERNEL==i"SDA"', id="match"),
        pytest.param('ATTR{vendor}!=i"ACME"', id="mismatch"),
        pytest.param('ENV{DISK}==ie"SD\\x41"', id="caseless_then_escaped"),
        pytest.param('ENV{DISK}==ei"SDA"', id="escaped_then_caseless"),
    ],
)
def test_comparison_that_ignores_case_leaves_the_rule_whole(
    tmp_path: Path, comparison: str
) -> None:
    """udev 257 and later take an i before the value of a comparison."""
    rules = f'{comparison}, RUN+="/opt/implant"\n'

    values = [finding.value for finding in _rows(tmp_path, rules)]

    assert values == ["/opt/implant"]


@pytest.mark.parametrize(
    "pair",
    [
        pytest.param('ENV{DISK}=i"sda"', id="assignment"),
        pytest.param('TEST==i"/opt"', id="test_key"),
        pytest.param('PROGRAM==i"/opt/probe"', id="program_key"),
        pytest.param('KERNEL==ii"sda"', id="doubled"),
    ],
)
def test_rule_with_an_i_udev_refuses_yields_no_row(tmp_path: Path, pair: str) -> None:
    """An i udev refuses, and a doubled one, drop the rule with the RUN after it."""
    assert _rows(tmp_path, f'{pair}, RUN+="/opt/implant"\n') == []


@pytest.mark.parametrize("key", ["RUN{}+=", "PROGRAM{}==", "IMPORT{}="])
def test_key_with_empty_braces_yields_no_row(tmp_path: Path, key: str) -> None:
    """Empty braces after RUN, PROGRAM or IMPORT make a key udev refuses: no row."""
    assert _rows(tmp_path, f'{key}"/opt/implant"\n') == []


def test_byte_order_mark_before_a_key_belongs_to_it(tmp_path: Path) -> None:
    """A byte order mark before RUN is part of the key, which udev refuses: no row."""
    assert _rows(tmp_path, '\N{BYTE ORDER MARK}RUN+="/opt/implant"\n') == []


@pytest.mark.parametrize(
    "rules",
    [
        pytest.param('# note\x00RUN+="/opt/implant"\n', id="nul_byte"),
        pytest.param('# note\rRUN+="/opt/implant"\n', id="carriage_return"),
        pytest.param('RUN+="/opt/imp\\\r\nlant"\r\n', id="carriage_return_newline"),
        pytest.param('RUN+="/opt/imp\\\n\x00lant"\n', id="newline_nul_byte"),
        pytest.param('RUN+="/opt/implant"', id="end_of_file"),
    ],
)
def test_line_ends_where_udev_ends_it(tmp_path: Path, rules: str) -> None:
    """A NUL byte or carriage return ends a line; CR LF and LF NUL each end one line."""
    values = [finding.value for finding in _rows(tmp_path, rules)]

    assert values == ["/opt/implant"]


def test_form_feed_stays_inside_the_line(tmp_path: Path) -> None:
    """udev keeps a form feed inside a line, so a value that holds one stays whole."""
    (finding,) = _rows(tmp_path, 'RUN+="/opt/implant \x0c --add"\n')

    assert finding.value == "/opt/implant \x0c --add"


@pytest.mark.parametrize(
    "opener",
    [
        pytest.param("\x0c", id="form_feed"),
        pytest.param("\x0b", id="vertical_tab"),
        pytest.param("\x1c", id="file_separator"),
        pytest.param("\xa0", id="no_break_space"),
        pytest.param("\u0085", id="next_line"),
        pytest.param("\N{LINE SEPARATOR}", id="line_separator"),
        pytest.param(" \t\x0c ", id="form_feed_between_blanks"),
    ],
)
def test_comment_sign_after_a_character_other_than_a_blank_yields_no_row(
    tmp_path: Path, opener: str
) -> None:
    """A line whose # follows a character other than a blank or tab yields no row."""
    assert _rows(tmp_path, f'{opener}# RUN+="/opt/implant"\n') == []


@pytest.mark.parametrize(
    "rule",
    [
        pytest.param('RUN+=\x1c"/opt/implant"', id="file_separator_after"),
        pytest.param('RUN+=\x1e"/opt/implant"', id="record_separator_after"),
        pytest.param('RUN+=\u0085"/opt/implant"', id="next_line_after"),
        pytest.param(
            'RUN+=\N{LINE SEPARATOR}"/opt/implant"', id="line_separator_after"
        ),
    ],
)
def test_value_set_apart_by_other_characters_yields_no_row(
    tmp_path: Path, rule: str
) -> None:
    """A value set apart from its operator by a byte other than C whitespace: no row."""
    assert _rows(tmp_path, rule + "\n") == []


@pytest.mark.parametrize(
    ("tail", "rows"),
    [
        pytest.param(
            'ENV{pyrsq}b!="x", RUN+="/opt/d01"',
            [("RUN", "/opt/d01")],
            id="text_after_the_closing_brace",
        ),
        pytest.param(
            'RUN{program}x+="/opt/d02"',
            [("RUN", "/opt/d02")],
            id="text_after_the_run_attribute",
        ),
        pytest.param(
            'RUN{x+="/opt/d03"', [("RUN", "/opt/d03")], id="run_brace_left_open"
        ),
        pytest.param(
            'IMPORT{program}x="/opt/d05"',
            [("IMPORT", "/opt/d05")],
            id="text_after_the_import_attribute",
        ),
        pytest.param(
            'RUN+="/opt/d06", KERNEL\x0b=="lo"',
            [("RUN", "/opt/d06")],
            id="vertical_tab_before_the_operator",
        ),
        pytest.param(
            'RUN+="/opt/d07", ATTR\x0b{a}=="x"',
            [("RUN", "/opt/d07")],
            id="vertical_tab_before_the_brace",
        ),
        pytest.param(
            'RUN+="/opt/d09"\x0b, RUN+="/opt/d09b"',
            [("RUN", "/opt/d09"), ("RUN", "/opt/d09b")],
            id="vertical_tab_between_pairs",
        ),
        pytest.param(
            'RUN{a="/opt/d16"', [("RUN", "/opt/d16")], id="run_brace_open_at_the_value"
        ),
        pytest.param(
            'RUN{program}+="/opt/d18", RUN{a="/opt/d18b"',
            [("RUN", "/opt/d18"), ("RUN", "/opt/d18b")],
            id="second_run_brace_left_open",
        ),
        pytest.param(
            'RUN+="/opt/e05", KER\x0bNEL=="lo"',
            [("RUN", "/opt/e05")],
            id="vertical_tab_inside_the_key",
        ),
        pytest.param(
            'RUN+="/opt/e06", KERNEL\x0b\x0b == "lo"',
            [("RUN", "/opt/e06")],
            id="vertical_tabs_and_blank_before_the_operator",
        ),
        pytest.param(
            'RUN+="/opt/e07"\x0c,RUN+="/opt/e07b"',
            [("RUN", "/opt/e07"), ("RUN", "/opt/e07b")],
            id="form_feed_between_pairs",
        ),
        pytest.param(
            'RUN+=\x0c"/opt/f04"', [("RUN", "/opt/f04")], id="form_feed_after_operator"
        ),
        pytest.param(
            'ENV{NOTE}="\\", RUN+="/opt/f01"',
            [("RUN", "/opt/f01")],
            id="backslash_before_the_closing_quote",
        ),
        pytest.param(
            'IMPORT="/opt/a", RUN+="/opt/b"',
            [("RUN", "/opt/b")],
            id="import_without_an_attribute",
        ),
        pytest.param(
            'IMPORT{program="/opt/a", RUN+="/opt/b"',
            [("RUN", "/opt/b")],
            id="import_brace_left_open",
        ),
        pytest.param(
            'RUN{bogus}+="/opt/e02x", RUN+="/opt/e02"',
            [("RUN", "/opt/e02")],
            id="run_of_an_unknown_type",
        ),
    ],
)
def test_rule_udev_252_drops_gives_the_rows_udev_219_reads_from_it(
    tmp_path: Path, tail: str, rows: list[tuple[str, str]]
) -> None:
    """udev 219 skips C whitespace and commas and ends a key at whitespace or =."""
    findings = _rows(tmp_path, f"{_LAB_MATCH}{tail}\n")

    assert [(f.path, f.value) for f in findings] == [
        (f"{_ROW_PATH} [{label}]", command) for label, command in rows
    ]


@pytest.mark.parametrize(
    "tail",
    [
        pytest.param(
            'RUN+="/opt/d04", ATTR{a}b=="x", FOOBAR="y"', id="unknown_key_after_braces"
        ),
        pytest.param(
            'RUN+="/opt/a", KERNEL\x0c=="lo", FOOBAR="y"',
            id="unknown_key_after_a_form_feed",
        ),
        pytest.param(
            'RUN{bogus}+="/opt/e01x", SYSCTL{kernel/x}=="y", RUN+="/opt/e01"',
            id="run_of_an_unknown_type",
        ),
        pytest.param(
            'IMPORT{bogus}="x", SYSCTL{kernel/x}=="y", RUN+="/opt/e03"',
            id="import_of_an_unknown_type",
        ),
        pytest.param(
            'TEST{abc}=="/", SYSCTL{kernel/x}=="y", RUN+="/opt/e04"',
            id="test_mode_of_letters",
        ),
    ],
)
def test_rule_udev_219_and_252_drop_for_its_key_yields_no_row(
    tmp_path: Path, tail: str
) -> None:
    """A key or attribute both udev 219 and udev 252 refuse drops the rule: no row."""
    assert _rows(tmp_path, f"{_LAB_MATCH}{tail}\n") == []


@pytest.mark.parametrize(
    ("pair", "kept"),
    [
        pytest.param('TEST{0644}=="/"', True, id="test_mode"),
        pytest.param('TEST{7777}=="/"', True, id="test_highest_mode"),
        pytest.param('TEST{00007777}=="/"', True, id="test_mode_with_leading_zeros"),
        pytest.param('TEST{0}=="/"', True, id="test_mode_zero"),
        pytest.param('TEST{}=="/"', True, id="test_without_a_mode"),
        pytest.param('TEST{ 644}=="/"', True, id="test_mode_after_a_blank"),
        pytest.param('TEST{\x0b644}=="/"', True, id="test_mode_after_a_vertical_tab"),
        pytest.param('TEST{10000}=="/"', False, id="test_mode_out_of_range"),
        pytest.param('TEST{+644}=="/"', False, id="test_mode_with_a_sign"),
        pytest.param('TEST{-0}=="/"', False, id="test_mode_with_a_minus"),
        pytest.param(
            'TEST{ +644}=="/"', False, id="test_mode_with_a_sign_after_a_blank"
        ),
        pytest.param(
            'TEST{\x0b+644}=="/"', True, id="test_mode_with_a_sign_after_a_vt"
        ),
        pytest.param(
            'TEST{\x0b-0}=="/"', True, id="test_mode_zero_with_a_minus_after_a_vt"
        ),
        pytest.param('TEST{ \x0b+1}=="/"', True, id="test_mode_with_a_sign_after_both"),
        pytest.param('TEST{\x0b-1}=="/"', False, id="test_mode_below_zero_after_a_vt"),
        pytest.param(
            'TEST{\x0b-1777777777777777777777}=="/"',
            True,
            id="test_mode_wrapping_to_one",
        ),
        pytest.param(
            'TEST{\x0b-1777777777777777770001}=="/"',
            True,
            id="test_mode_wrapping_to_the_highest_mode",
        ),
        pytest.param(
            'TEST{\x0b-1777777777777777770000}=="/"',
            False,
            id="test_mode_wrapping_past_the_highest_mode",
        ),
        pytest.param(
            'TEST{\x0b-2000000000000000000000}=="/"',
            False,
            id="test_mode_past_the_unsigned_long_range",
        ),
        pytest.param(
            'TEST{\x0b-0001777777777777777777777}=="/"',
            True,
            id="test_mode_wrapping_with_leading_zeros",
        ),
        pytest.param(
            'TEST{\x0b-10000000000000000000000}=="/"',
            False,
            id="test_mode_with_more_digits_than_an_unsigned_long",
        ),
        pytest.param('TEST{644 }=="/"', False, id="test_mode_before_a_blank"),
        pytest.param('TEST{8}=="/"', False, id="test_mode_of_a_decimal_digit"),
        pytest.param('TEST{0x1}=="/"', False, id="test_mode_in_hexadecimal"),
        pytest.param('IMPORT{file}=="/opt/env"', True, id="import_file"),
        pytest.param('IMPORT{db}=="x"', True, id="import_db"),
        pytest.param('IMPORT{cmdline}=="x"', True, id="import_cmdline"),
        pytest.param('IMPORT{parent}=="x"', True, id="import_parent"),
        pytest.param('IMPORT{builtin}=="path_id"', True, id="import_builtin"),
        pytest.param('IMPORT{program}=="path_id"', True, id="import_program"),
        pytest.param('IMPORT{Program}=="x"', False, id="import_type_in_capitals"),
        pytest.param('RUN{builtin}+="path_id"', True, id="run_builtin"),
        pytest.param('RUN{Program}+="/opt/x"', False, id="run_type_in_capitals"),
    ],
)
def test_attribute_udev_252_checks_decides_whether_it_keeps_the_rule(
    tmp_path: Path, pair: str, kept: bool
) -> None:
    """udev 252 keeps a rule with a TEST octal mode or a known RUN or IMPORT type."""
    rule = f'{_LAB_MATCH}{pair}, SYSCTL{{kernel/x}}=="y", RUN+="/opt/implant"\n'

    values = [finding.value for finding in _rows(tmp_path, rule)]

    assert values == (["/opt/implant"] if kept else [])


def test_test_mode_with_a_sign_after_a_vertical_tab_leaves_the_run_a_row(
    tmp_path: Path,
) -> None:
    """udev 252 parses a sign after a vertical tab in a TEST mode and runs the RUN."""
    rule = f'{_LAB_MATCH}TEST{{\x0b+644}}=="/", RUN+="/opt/pyrsq_g05"\n'

    findings = _rows(tmp_path, rule)

    assert [(f.path, f.value) for f in findings] == [
        (f"{_ROW_PATH} [RUN]", "/opt/pyrsq_g05")
    ]


def test_test_mode_wrapping_below_zero_into_range_leaves_the_run_a_row(
    tmp_path: Path,
) -> None:
    """udev 252 wraps a minus mode after a vertical tab into range and runs the RUN."""
    rule = (
        f'{_LAB_MATCH}TEST{{\x0b-1777777777777777777777}}=="/", RUN+="/opt/pyrsq_i01"\n'
    )

    findings = _rows(tmp_path, rule)

    assert [(f.path, f.value) for f in findings] == [
        (f"{_ROW_PATH} [RUN]", "/opt/pyrsq_i01")
    ]


@pytest.mark.parametrize(
    "rule",
    [
        pytest.param('RUN\x0b+="/opt/implant"', id="vertical_tab_before"),
        pytest.param('RUN\x0c+="/opt/implant"', id="form_feed_before"),
        pytest.param('RUN\x1c+="/opt/implant"', id="file_separator_before"),
        pytest.param('RUN\x1d+="/opt/implant"', id="group_separator_before"),
        pytest.param('RUNX+="/opt/implant"', id="letter_after_the_name"),
        pytest.param('RUNNING{program}+="/opt/implant"', id="word_with_an_attribute"),
    ],
)
def test_key_name_opening_with_run_is_a_run_row_as_udev_219_reads_it(
    tmp_path: Path, rule: str
) -> None:
    """udev 219 takes a key whose name opens with RUN for RUN and runs its program."""
    findings = _rows(tmp_path, rule + "\n")

    assert [(f.path, f.value) for f in findings] == [
        (f"{_ROW_PATH} [RUN]", "/opt/implant")
    ]


def test_import_key_name_with_more_letters_runs_its_program_in_udev_219(
    tmp_path: Path,
) -> None:
    """udev 219 takes IMPORTX{program} for IMPORT{program} and runs its program."""
    (finding,) = _rows(tmp_path, 'IMPORTX{program}="/opt/implant"\n')

    assert (finding.path, finding.value) == (f"{_ROW_PATH} [IMPORT]", "/opt/implant")


@pytest.mark.parametrize(
    "rule",
    [
        pytest.param('FOOBAR=="x", RUN+="/opt/implant"', id="unknown_key_before"),
        pytest.param('RUN+="/opt/implant", FOOBAR="x"', id="unknown_key_after"),
        pytest.param('RUN+="/opt/implant", =="x"', id="empty_key_compared"),
        pytest.param('RUN+="/opt/implant", !="x"', id="empty_key_mismatched"),
        pytest.param('RUN+="/opt/implant", +="x"', id="empty_key_appended"),
        pytest.param('RUN+="/opt/implant", :="x"', id="empty_key_final"),
        pytest.param('RUN+="/opt/implant", -="x"', id="empty_key_removed"),
        pytest.param('RUN+="/opt/implant", ACTION{x}=="add"', id="attribute_refused"),
        pytest.param('RUN+="/opt/implant", ENV=="x"', id="attribute_missing"),
        pytest.param(
            'RUNX+="/opt/implant", SYSCTL{kernel/x}=="y"', id="each_known_to_one"
        ),
        pytest.param(
            'SYSCTL{kernel/x}=="y", RUN+="/opt/implant", junk', id="unread_pair"
        ),
        pytest.param('RUN+="/opt/implant", TESTX:="/opt"', id="test_prefix_assigned"),
        pytest.param('RUN+="/opt/implant", RUNX-="/opt/b"', id="run_prefix_removed"),
        pytest.param(
            'RUN+="/opt/implant", TAG{x}-="y"', id="tag_with_an_attribute_removed"
        ),
    ],
)
def test_rule_with_a_key_udev_219_and_252_refuse_yields_no_row(
    tmp_path: Path, rule: str
) -> None:
    """udev 219 and 252 and later drop a rule with a key or attribute they refuse."""
    assert _rows(tmp_path, rule + "\n") == []


@pytest.mark.parametrize(
    "pair",
    [
        pytest.param('WAIT_FOR="/sys/x"', id="known_to_udev_219"),
        pytest.param('SYSCTL{kernel/x}!="y"', id="known_to_udev_252"),
        pytest.param('KERNEL=="lo",', id="known_to_both"),
    ],
)
def test_rule_with_keys_one_udev_release_knows_is_a_row(
    tmp_path: Path, pair: str
) -> None:
    """A rule whose every key udev 219 or udev 252 and later knows runs its RUN."""
    values = [finding.value for finding in _rows(tmp_path, f'RUN+="/opt/a", {pair}\n')]

    assert values == ["/opt/a"]


@pytest.mark.parametrize(
    "attribute",
    [
        pytest.param("a b", id="blank"),
        pytest.param("a\tb", id="tab"),
        pytest.param("a\x0cb", id="form_feed"),
        pytest.param("a=b", id="equals_sign"),
        pytest.param("a+=b", id="two_sign_operator"),
    ],
)
def test_braced_part_where_udev_219_ends_the_key_keeps_the_pairs_before_it(
    tmp_path: Path, attribute: str
) -> None:
    """udev 219 ends a key at a blank or = in braces and runs the RUN before it."""
    rule = f'RUN+="/opt/a", ATTR{{{attribute}}}=="x", FOOBAR="y"\n'

    findings = _rows(tmp_path, rule)

    assert [(f.path, f.value) for f in findings] == [(f"{_ROW_PATH} [RUN]", "/opt/a")]


@pytest.mark.parametrize(
    "pair",
    [
        pytest.param('RUN-="/opt/b"', id="run_removed"),
        pytest.param('KERNEL="lo"', id="kernel_assigned"),
        pytest.param('ACTION="add"', id="action_assigned"),
        pytest.param('PROGRAM-="x"', id="program_removed"),
        pytest.param('IMPORT{program}-="x"', id="import_removed"),
        pytest.param('ATTRS{vendor}+="x"', id="parent_attribute_appended"),
    ],
)
def test_rule_with_an_operator_udev_219_and_252_refuse_yields_no_row(
    tmp_path: Path, pair: str
) -> None:
    """A pair whose key refuses its operator in udev 219 and 252 drops the rule."""
    assert _rows(tmp_path, f'RUN+="/opt/a", {pair}\n') == []


@pytest.mark.parametrize(
    "pair",
    [
        pytest.param('OWNER=="root"', id="owner_compared"),
        pytest.param('GOTO+="x"', id="goto_appended"),
        pytest.param('KERNEL="lo"', id="kernel_assigned"),
    ],
)
def test_escaped_value_beside_an_operator_udev_252_refuses_yields_no_row(
    tmp_path: Path, pair: str
) -> None:
    """udev 219 reads no e value and udev 252 refuses the operator: no row."""
    assert _rows(tmp_path, f'RUN+=e"/opt/a", {pair}\n') == []


@pytest.mark.parametrize(
    "pair",
    [
        pytest.param('LABEL+="x"', id="label_appended"),
        pytest.param('GOTO=="x"', id="goto_compared"),
        pytest.param('OWNER=="root"', id="owner_compared"),
        pytest.param('MODE!="0600"', id="mode_mismatched"),
        pytest.param('SECLABEL{selinux}=="x"', id="security_label_compared"),
        pytest.param('CONST{arch}="x"', id="constant_assigned"),
    ],
)
def test_rule_with_an_operator_udev_252_alone_refuses_is_a_row(
    tmp_path: Path, pair: str
) -> None:
    """udev 219 takes these operators and runs the RUN of a rule udev 252 drops."""
    values = [finding.value for finding in _rows(tmp_path, f'RUN+="/opt/a", {pair}\n')]

    assert values == ["/opt/a"]


@pytest.mark.parametrize(
    "pair",
    [
        pytest.param('TAG-="x"', id="tag_removed"),
        pytest.param('GOTO="x"', id="goto_assigned"),
        pytest.param('SYMLINK=="disk"', id="symlink_compared"),
        pytest.param('SYSCTL{kernel/x}+="y"', id="sysctl_appended"),
    ],
)
def test_rule_with_an_operator_udev_252_takes_is_a_row(
    tmp_path: Path, pair: str
) -> None:
    """udev 252 and later keep a rule whose keys take their operators."""
    values = [finding.value for finding in _rows(tmp_path, f'RUN+=e"/opt/a", {pair}\n')]

    assert values == ["/opt/a"]


def test_blanks_and_tabs_around_an_operator_are_skipped(tmp_path: Path) -> None:
    """Blanks and tabs on either side of an operator leave the key whole."""
    rules = 'RUN \t += \t "/opt/implant"\n'

    values = [finding.value for finding in _rows(tmp_path, rules)]

    assert values == ["/opt/implant"]


@pytest.mark.parametrize(
    ("rule", "label", "command"),
    [
        pytest.param('RUN+=e"/opt/implant"', "RUN", "/opt/implant", id="text"),
        pytest.param(
            'RUN+=e"\\x2fopt\\x2fimplant"', "RUN", "/opt/implant", id="hexadecimal"
        ),
        pytest.param(
            'RUN{program}:=e"\\057opt\\057implant"', "RUN", "/opt/implant", id="octal"
        ),
        pytest.param(
            'PROGRAM==e"/opt/implant\\s%k"', "PROGRAM", "/opt/implant %k", id="letter"
        ),
        pytest.param(
            'IMPORT{program}=e"/opt/caf\\u00e9"',
            "IMPORT",
            "/opt/caf\xe9",
            id="code_point",
        ),
        pytest.param(
            'RUN+=e"/opt/caf\\xc3\\xa9"', "RUN", "/opt/caf\xe9", id="utf8_bytes"
        ),
        pytest.param('RUN+=e"/opt/\\"implant\\""', "RUN", '/opt/"implant"', id="quote"),
        pytest.param(
            'RUN+=e"/opt/implant\\\\sx41"', "RUN", "/opt/implant\\sx41", id="backslash"
        ),
        pytest.param(
            'RUN+=e"/opt/implant\\u005cx41"',
            "RUN",
            "/opt/implant\\x41",
            id="code_point_of_a_backslash",
        ),
    ],
)
def test_value_marked_as_escaped_is_reported_decoded(
    tmp_path: Path, rule: str, label: str, command: str
) -> None:
    """An e before the opening quote makes udev 252 and later decode C-style escapes."""
    findings = _rows(tmp_path, f'ACTION=="add", {rule}\n')

    assert [(f.path, f.value) for f in findings] == [
        (f"{_ROW_PATH} [{label}]", command)
    ]


@pytest.mark.parametrize(
    "value",
    [
        pytest.param('e"/opt/implant\\q"', id="unknown_escape"),
        pytest.param('e"/opt/implant\\x00"', id="nul_byte"),
        pytest.param('e"/opt/implant\\U00110000"', id="past_the_last_code_point"),
        pytest.param('e"/opt/implant\\U0000d800"', id="surrogate_code_point"),
        pytest.param('i"/opt/implant"', id="prefix_for_comparisons"),
        pytest.param('e "/opt/implant"', id="blank_before_the_quote"),
    ],
)
def test_value_udev_refuses_yields_no_row(tmp_path: Path, value: str) -> None:
    """udev drops a rule whose value it refuses, so the key in it yields no row."""
    assert _rows(tmp_path, f'ACTION=="add", RUN+={value}\n') == []


@pytest.mark.parametrize(
    "byte",
    [pytest.param(b"\xff", id="byte_ff"), pytest.param(b"\xc3", id="lead_byte")],
)
def test_backslash_before_an_invalid_utf8_byte_is_refused(
    tmp_path: Path, byte: bytes
) -> None:
    """udev knows no escape for a backslash before such a byte and drops the rule."""
    assert _rows(tmp_path, b'RUN+=e"/opt/implant\\' + byte + b'"\n') == []


@pytest.mark.parametrize(
    "rule",
    [
        pytest.param(b'RUN+="/opt/\xffimplant"', id="plain"),
        pytest.param(b'RUN+=e"/opt/\xffimplant"', id="escaped"),
    ],
)
def test_invalid_utf8_byte_is_reported_as_its_escape(
    tmp_path: Path, rule: bytes
) -> None:
    """An invalid UTF-8 byte stays in the value and shows as its escape in the row."""
    (finding,) = _rows(tmp_path, rule + b"\n")

    assert finding.value == "/opt/\\xffimplant"


@pytest.mark.parametrize(
    ("rule", "label"),
    [
        pytest.param('RUN{builtin}+="kmod load rootkit"', "RUN{builtin}", id="run"),
        pytest.param(
            'IMPORT{builtin}="kmod load rootkit"', "IMPORT{builtin}", id="import"
        ),
        pytest.param(
            'IMPORT{program}=="kmod load rootkit"',
            "IMPORT{builtin}",
            id="import_program",
        ),
        pytest.param(
            'IMPORT{builtin}+="kmod load rootkit"',
            "IMPORT{builtin}",
            id="import_appended",
        ),
        pytest.param(
            'IMPORT{builtin}:="kmod load rootkit"', "IMPORT{builtin}", id="import_final"
        ),
    ],
)
def test_kmod_builtin_given_a_module_name_is_a_row_that_starts_no_program(
    tmp_path: Path, rule: str, label: str
) -> None:
    """The kmod builtin loads the module a key names: one row as root, command empty."""
    (finding,) = _rows(tmp_path, f'ACTION=="add", SUBSYSTEM=="net", {rule}\n')

    assert (finding.path, finding.value) == (
        f"{_ROW_PATH} [{label}]",
        "kmod load rootkit",
    )
    assert (finding.command, finding.resolve_target) == ("", "")
    assert "kmod builtin loads the kernel modules" in finding.description
    assert finding.access_gained is AccessLevel.ROOT


@pytest.mark.parametrize(
    ("rule", "command"),
    [
        pytest.param(
            "RUN{builtin}+=\"kmod 'load' rootkit\"",
            "kmod 'load' rootkit",
            id="single_quotes",
        ),
        pytest.param(
            'RUN{builtin}+="kmod \\"load\\" rootkit"',
            'kmod "load" rootkit',
            id="double_quotes",
        ),
        pytest.param(
            "RUN{builtin}+=\"kmod lo'a'd 'rootkit\"",
            "kmod lo'a'd 'rootkit",
            id="quote_left_open",
        ),
        pytest.param(
            'RUN{builtin}+=e"kmod\\tload\\trootkit"',
            "kmod\tload\trootkit",
            id="tabs",
        ),
        pytest.param(
            'RUN{builtin}+="kmod load $env{DRIVER}"',
            "kmod load $env{DRIVER}",
            id="substituted_name",
        ),
        pytest.param(
            "RUN{builtin}+=\"kmod load '' rootkit\"",
            "kmod load '' rootkit",
            id="empty_word_before_the_name",
        ),
    ],
)
def test_kmod_command_line_is_split_the_way_udev_splits_it(
    tmp_path: Path, rule: str, command: str
) -> None:
    """udev 252 and later split a builtin's line at blanks and tabs, unquoting words."""
    findings = _rows(tmp_path, rule + "\n")

    assert [(f.path, f.value) for f in findings] == [
        (f"{_ROW_PATH} [RUN{{builtin}}]", command)
    ]


@pytest.mark.parametrize("name", ["km", "kmo"])
def test_kmod_named_by_the_start_of_its_name_is_a_row(
    tmp_path: Path, name: str
) -> None:
    """udev 252 and later take the first builtin whose name starts with the word."""
    findings = _rows(tmp_path, f'RUN{{builtin}}+="{name} load rootkit"\n')

    assert [(f.path, f.value, f.command) for f in findings] == [
        (f"{_ROW_PATH} [RUN{{builtin}}]", f"{name} load rootkit", "")
    ]


def test_import_program_naming_kmod_by_the_start_of_its_name_gives_both_rows(
    tmp_path: Path,
) -> None:
    """udev 219 runs a program called km here, and udev 252 the kmod builtin."""
    findings = _rows(tmp_path, 'IMPORT{program}="km load rootkit"\n')

    assert [(f.path, f.command, f.resolve_target) for f in findings] == [
        (f"{_ROW_PATH} [IMPORT]", None, "/usr/lib/udev/km"),
        (f"{_ROW_PATH} [IMPORT{{builtin}}]", "", ""),
    ]
    assert {finding.value for finding in findings} == {"km load rootkit"}


@pytest.mark.parametrize("name", ["net_driver", "dissect_image", "factory_reset"])
def test_import_program_naming_a_builtin_udev_219_lacks_is_a_row(
    tmp_path: Path, name: str
) -> None:
    """A builtin added after udev 219 is a program file to the releases that lack it."""
    (finding,) = _rows(tmp_path, f'IMPORT{{program}}="{name} --probe"\n')

    assert (finding.path, finding.value, finding.resolve_target) == (
        f"{_ROW_PATH} [IMPORT]",
        f"{name} --probe",
        f"/usr/lib/udev/{name}",
    )


@pytest.mark.parametrize(
    "command",
    [
        pytest.param("kmod $env{ACTION} rootkit", id="action"),
        pytest.param("kmod $env{COMMAND}", id="action_and_name"),
        pytest.param("kmod lo%E{REST}", id="end_of_the_action"),
    ],
)
def test_kmod_action_filled_in_from_the_event_is_a_row(
    tmp_path: Path, command: str
) -> None:
    """udev fills in a substitution before it splits the line, so it can give load."""
    findings = _rows(tmp_path, f'RUN{{builtin}}+="{command}"\n')

    assert [(f.path, f.value, f.command) for f in findings] == [
        (f"{_ROW_PATH} [RUN{{builtin}}]", command, "")
    ]


def test_builtin_name_with_a_form_feed_after_it_is_a_program(tmp_path: Path) -> None:
    """A form feed belongs to the word before it, so path_id with one names a file."""
    (finding,) = _rows(tmp_path, 'IMPORT{program}="path_id\x0cimplant"\n')

    assert (finding.path, finding.value) == (
        f"{_ROW_PATH} [IMPORT]",
        "path_id\x0cimplant",
    )
    assert finding.resolve_target == "/usr/lib/udev/path_id\x0cimplant"


@pytest.mark.parametrize(
    ("command", "program"),
    [
        pytest.param("\x0ckmod load rootkit", "\x0ckmod", id="form_feed_before_kmod"),
        pytest.param("\x0bpath_id", "\x0bpath_id", id="vertical_tab_before_path_id"),
    ],
)
def test_builtin_name_after_a_form_feed_or_vertical_tab_is_a_program(
    tmp_path: Path, command: str, program: str
) -> None:
    """A form feed or vertical tab before a builtin name makes the value name a file."""
    (finding,) = _rows(tmp_path, f'IMPORT{{program}}="{command}"\n')

    assert (finding.path, finding.value) == (f"{_ROW_PATH} [IMPORT]", command)
    assert finding.resolve_target == f"/usr/lib/udev/{program}"


@pytest.mark.parametrize(
    "rule",
    [
        pytest.param('RUN{builtin}+="kmod unload rootkit"', id="other_action"),
        pytest.param('RUN{builtin}+="hwdb load rootkit"', id="other_builtin"),
        pytest.param('RUN{builtin}+="k load rootkit"', id="keyboard_builtin"),
        pytest.param('RUN{builtin}+="kmodule load rootkit"', id="longer_name"),
        pytest.param('RUN{builtin}-="kmod load rootkit"', id="taken_off_the_list"),
        pytest.param('IMPORT{db}="kmod load rootkit"', id="database_import"),
        pytest.param('IMPORT{db}="ID_SERIAL"', id="database_import_of_a_name"),
        pytest.param('RUN{builtin}+="kmod load"', id="load_without_a_name"),
        pytest.param('IMPORT{builtin}="usb_id"', id="other_builtin_imported"),
        pytest.param('IMPORT{program}="path_id %p"', id="builtin_as_a_program"),
        pytest.param("RUN{builtin}+=\"kmod 'load rootkit'\"", id="one_quoted_word"),
        pytest.param("RUN{builtin}+=\"'kmod' load rootkit\"", id="quoted_builtin"),
        pytest.param("RUN{builtin}+=e\"kmod load '' \\x22\\x22\"", id="empty_names"),
        pytest.param('RUN{builtin}+="kmod load \'"', id="open_quote_alone"),
        pytest.param('RUN{builtin}+="kmod"', id="builtin_alone"),
        pytest.param(
            'RUN{builtin}+="\x0ckmod load rootkit"', id="form_feed_before_the_builtin"
        ),
    ],
)
def test_builtin_key_that_loads_no_named_module_yields_no_row(
    tmp_path: Path, rule: str
) -> None:
    """A row takes the kmod builtin as written, its load action and a module name."""
    assert _rows(tmp_path, rule + "\n") == []


def test_kmod_line_udev_219_ends_at_an_escaped_quote_loads_the_word_before_it(
    tmp_path: Path,
) -> None:
    """udev 219 ends the value at the escaped quote and loads a module named \\."""
    findings = _rows(tmp_path, 'RUN{builtin}+="kmod load \'\' \\"\\""\n')

    assert [(f.path, f.value) for f in findings] == [
        (f"{_ROW_PATH} [RUN{{builtin}}]", "kmod load '' \\")
    ]


def test_rules_file_named_with_a_leading_dot_is_skipped(tmp_path: Path) -> None:
    """udev lists no name that starts with a dot, so such a rules file yields no row."""
    context = linux_context(
        tmp_path, {"etc/udev/rules.d/.99-agent.rules": 'RUN+="/opt/implant"\n'}
    )

    assert UdevRuleCommand(context).run() == []


def test_file_without_the_rules_suffix_is_skipped(tmp_path: Path) -> None:
    """udev reads names ending in .rules, so a backup copy beside them yields no row."""
    context = linux_context(
        tmp_path,
        {
            "etc/udev/rules.d/99-agent.rules.bak": 'RUN+="/opt/agent/old.sh"\n',
            "etc/udev/rules.d/README": 'RUN+="/opt/agent/example.sh"\n',
        },
    )

    assert UdevRuleCommand(context).run() == []


def test_rules_file_past_the_size_limit_is_recorded_as_lost(tmp_path: Path) -> None:
    """A rules file padded past the limit yields no row and is named in the ledger."""
    padded = 'RUN+="/opt/implant"\n' + "#" * _SIZE_LIMIT

    assert _rows(tmp_path, padded) == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == ("udev_rule_command", _ROW_PATH)
    assert f"exceeds {_SIZE_LIMIT} bytes" in failure.error


def test_host_without_rules_files_yields_no_findings(tmp_path: Path) -> None:
    """A host without udev rules yields no findings."""
    assert UdevRuleCommand(linux_context(tmp_path, {})).run() == []


@pytest.mark.parametrize(
    "rule",
    [
        pytest.param('RUN-="/opt/agent/removed"', id="run_removed"),
        pytest.param('PROGRAM-="/opt/agent/removed"', id="program_removed"),
        pytest.param('IMPORT{program}-="/opt/agent/removed"', id="import_removed"),
    ],
)
def test_key_written_with_the_remove_operator_yields_no_row(
    tmp_path: Path, rule: str
) -> None:
    """udev refuses -= on RUN, PROGRAM and IMPORT, so such a key yields no row."""
    assert _rows(tmp_path, rule + "\n") == []


@pytest.mark.parametrize(
    ("rule", "label", "command"),
    [
        pytest.param(
            'RUN=="/opt/agent/compared"', "RUN", "/opt/agent/compared", id="match"
        ),
        pytest.param(
            'RUN!="/opt/agent/compared"', "RUN", "/opt/agent/compared", id="mismatch"
        ),
        pytest.param(
            'RUN{program}=="/opt/agent/compared"',
            "RUN",
            "/opt/agent/compared",
            id="program_type",
        ),
        pytest.param(
            'RUN{builtin}=="kmod load rootkit"',
            "RUN{builtin}",
            "kmod load rootkit",
            id="builtin_type",
        ),
    ],
)
def test_run_written_as_a_comparison_is_a_row_as_udev_219_queues_it(
    tmp_path: Path, rule: str, label: str, command: str
) -> None:
    """udev 219 queues the command of a RUN written with == or != as it queues +=."""
    findings = _rows(tmp_path, rule + "\n")

    assert [(f.path, f.value) for f in findings] == [
        (f"{_ROW_PATH} [{label}]", command)
    ]


@pytest.mark.parametrize(
    ("rule", "label"),
    [
        pytest.param(
            'PROGRAM+="/opt/agent/appended"', "PROGRAM", id="program_appended"
        ),
        pytest.param('PROGRAM:="/opt/agent/appended"', "PROGRAM", id="program_final"),
        pytest.param(
            'IMPORT{program}+="/opt/agent/appended"', "IMPORT", id="import_appended"
        ),
        pytest.param(
            'IMPORT{program}:="/opt/agent/appended"', "IMPORT", id="import_final"
        ),
    ],
)
def test_program_and_import_written_as_an_assignment_run_their_program(
    tmp_path: Path, rule: str, label: str
) -> None:
    """PROGRAM and IMPORT{program} written as an assignment run their program too."""
    findings = _rows(tmp_path, rule + "\n")

    assert [(f.path, f.value) for f in findings] == [
        (f"{_ROW_PATH} [{label}]", "/opt/agent/appended")
    ]


def test_program_run_to_match_on_its_result_is_a_row(tmp_path: Path) -> None:
    """PROGRAM and IMPORT{program} written with a comparison still run their program."""
    rules = (
        'PROGRAM=="/opt/agent/probe %k", NAME="x"\n'
        'PROGRAM!="/opt/agent/absent %k", NAME="y"\n'
        'IMPORT{program}=="/opt/agent/env.sh"\n'
    )

    values = [finding.value for finding in _rows(tmp_path, rules)]

    assert values == [
        "/opt/agent/probe %k",
        "/opt/agent/absent %k",
        "/opt/agent/env.sh",
    ]
