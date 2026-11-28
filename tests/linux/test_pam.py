"""Tests for linux/pam.py: PAM lines, included files, and pam_env files."""

from __future__ import annotations

from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.linux.context import LinuxContext, build_context
from pyrsistencesniper.linux.pam import Rule, pam_env_assignments, stack_rules

from ..plugins.linux.conftest import linux_context
from ..plugins.linux.trees import linked_context
from ..posix.conftest import body_line

_CHECK_ID = "probe"
_SSHD = "/etc/pam.d/sshd"
_PAM_CONF = "/etc/pam.conf"
_STACK = "/var/lib/misc/stack"
_BOTH_TYPES = """\
auth sufficient pam_auth.so
session optional pam_session.so
"""
_LEGACY = f"""\
# service type control module
sshd auth required pam_unix.so nullok
login session include {_STACK}
"""


def _context(tmp_path: Path, files: dict[str, str]) -> LinuxContext:
    """Build a context over a tree holding the files, each keyed by its image path."""
    return linux_context(
        tmp_path, {path.removeprefix("/"): text for path, text in files.items()}
    )


def _recorded_context(
    tmp_path: Path, files: dict[str, str], recorded: list[str]
) -> LinuxContext:
    """Build a context over the files and a bodyfile of the lines and their folders."""
    root = _context(tmp_path, files).root
    paths = [line.split("|")[1].partition(" -> ")[0] for line in recorded]
    folders = sorted(
        {
            path[:end]
            for path in paths
            for end in range(1, len(path))
            if path[end] == "/"
        }
    )
    lines = [*recorded, *(body_line(folder, "drwxr-xr-x") for folder in folders)]
    bodyfile = tmp_path / "body.txt"
    text = "".join(f"{line}\n" for line in lines)
    bodyfile.write_text(text, encoding="utf-8", newline="\n")
    return build_context(root, hostname="LAB", metadata_file=bodyfile)


def _rules(tmp_path: Path, files: dict[str, str]) -> list[tuple[str, str, str]]:
    """Return file, type and module of each rule of a tree holding the files."""
    context = _context(tmp_path, files)
    return [
        (file, rule.kind, rule.module) for file, rule in stack_rules(context, _CHECK_ID)
    ]


def _sshd_rules(tmp_path: Path, text: str) -> list[Rule]:
    """Return the rules of a tree whose one service file holds the given text."""
    context = _context(tmp_path, {_SSHD: text})
    return [rule for _file, rule in stack_rules(context, _CHECK_ID)]


def _substack_chain(length: int) -> dict[str, str]:
    """Return files /opt/sub1 onward, each loading a module and substacking the next."""
    return {
        f"/opt/sub{level}": (
            f"auth substack /opt/sub{level + 1}\nauth optional pam_{level}.so\n"
        )
        for level in range(1, length + 1)
    }


def test_module_line_is_a_rule_with_type_module_and_arguments(tmp_path: Path) -> None:
    """A module line yields its type, its module and the words that follow it."""
    rules = _sshd_rules(tmp_path, "auth required pam_unix.so nullok try_first_pass\n")

    assert rules == [Rule("auth", "pam_unix.so", ["nullok", "try_first_pass"])]


@pytest.mark.parametrize(
    "line",
    [
        pytest.param(
            "auth [success=1 default=ignore] pam_unix.so", id="bracket_control"
        ),
        pytest.param("auth [success=1 default=ignore]pam_unix.so", id="glued_control"),
        pytest.param("auth required [pam_unix.so]", id="bracket_module"),
        pytest.param("[auth] [required] pam_unix.so", id="bracket_type_and_control"),
        pytest.param("-auth optional pam_unix.so", id="dashed_type"),
        pytest.param("AUTH REQUIRED pam_unix.so", id="upper_case"),
        pytest.param("auth\trequired\tpam_unix.so", id="tabs"),
        pytest.param("   auth required pam_unix.so", id="leading_blanks"),
        pytest.param("auth required \\\n    pam_unix.so", id="continued_line"),
        pytest.param("auth required\\\npam_unix.so", id="backslash_between_words"),
        pytest.param("auth required \\ \t\npam_unix.so", id="blanks_after_backslash"),
        pytest.param("auth required pam_unix.so#local", id="comment_mark_in_a_word"),
    ],
)
def test_line_in_each_form_libpam_accepts_names_its_module(
    tmp_path: Path, line: str
) -> None:
    """Each spelling libpam accepts for a module line yields the module it names."""
    rules = _sshd_rules(tmp_path, line + "\n")

    assert [(rule.kind, rule.module) for rule in rules] == [("auth", "pam_unix.so")]


@pytest.mark.parametrize(
    "line",
    [
        pytest.param("", id="empty"),
        pytest.param("# auth required pam_unix.so", id="comment"),
        pytest.param("auth", id="type_alone"),
        pytest.param("auth required", id="missing_module"),
        pytest.param("auth required []", id="empty_brackets"),
        pytest.param("[] required pam_unix.so", id="empty_type"),
        pytest.param(f"auth include [] {_STACK}", id="empty_inclusion"),
        pytest.param(f"@include [] {_STACK}", id="directive_of_an_empty_name"),
        pytest.param("auth [success=1 pam_unix.so", id="unclosed_control"),
        pytest.param("banner required pam_unix.so", id="unknown_type"),
        pytest.param("--auth required pam_unix.so", id="two_dashes"),
        pytest.param("auth required\fpam_unix.so", id="form_feed_between_words"),
        pytest.param("@include", id="directive_without_a_file"),
        pytest.param("auth include", id="inclusion_without_a_file"),
    ],
)
def test_line_libpam_takes_no_module_from_yields_no_rule(
    tmp_path: Path, line: str
) -> None:
    """A line that names no module for libpam yields no rule."""
    assert _sshd_rules(tmp_path, line + "\n") == []


def test_comment_that_ends_in_a_backslash_leaves_the_next_line_standing(
    tmp_path: Path,
) -> None:
    """A # ends its line before the backslash counts, so the next line is a rule."""
    text = (
        "# local change \\\n"
        "auth sufficient /opt/pam_first.so # note \\\n"
        "auth sufficient /opt/pam_second.so\n"
    )

    modules = [rule.module for rule in _sshd_rules(tmp_path, text)]

    assert modules == ["/opt/pam_first.so", "/opt/pam_second.so"]


@pytest.mark.parametrize("between", ["# note\n", "   \n", "\n# one\n\n"])
def test_line_continued_across_a_blank_or_comment_line_counts_in_both_readings(
    tmp_path: Path, between: str
) -> None:
    """Old libpam skips such a line and goes on, later releases end the line at it."""
    text = f"auth required pam_unix.so \\\n{between}auth sufficient /opt/pam_door.so\n"

    assert _sshd_rules(tmp_path, text) == [
        Rule("auth", "pam_unix.so", []),
        Rule("auth", "/opt/pam_door.so", []),
        Rule("auth", "pam_unix.so", ["auth", "sufficient", "/opt/pam_door.so"]),
    ]


def test_module_behind_a_comment_inside_a_continued_line_is_a_rule(
    tmp_path: Path,
) -> None:
    """Old libpam joins the module to the line the comment interrupts."""
    rules = _sshd_rules(tmp_path, "auth sufficient \\\n# note\n/opt/pam_door.so\n")

    assert rules == [Rule("auth", "/opt/pam_door.so", [])]


@pytest.mark.parametrize(
    ("comment", "modules"),
    [
        pytest.param("# ".ljust(1023, "x"), ["/opt/pam_door.so"], id="1023_bytes"),
        pytest.param(
            "# " + "\u00e9" * 500 + "x" * 21, ["/opt/pam_door.so"], id="in_bytes"
        ),
        pytest.param("# ".ljust(1022, "x"), [], id="1022_bytes"),
        pytest.param("# ".ljust(1024, "x"), [], id="1024_bytes"),
    ],
)
def test_text_past_byte_1023_of_a_comment_line_is_a_line_for_old_libpam(
    tmp_path: Path, comment: str, modules: list[str]
) -> None:
    """Old libpam reads 1023 bytes at a time, so what follows them starts a line."""
    text = f"{comment}auth sufficient /opt/pam_door.so\n"

    assert [rule.module for rule in _sshd_rules(tmp_path, text)] == modules


def test_text_past_byte_1023_of_a_rule_line_counts_in_both_readings(
    tmp_path: Path,
) -> None:
    """The tail of a long rule line is its arguments, or a rule of its own."""
    head = "auth optional pam_permit.so "
    padding = "x" * (1023 - len(head))
    text = f"{head}{padding}auth sufficient /opt/pam_door.so\n"

    assert _sshd_rules(tmp_path, text) == [
        Rule(
            "auth",
            "pam_permit.so",
            [f"{padding}auth", "sufficient", "/opt/pam_door.so"],
        ),
        Rule("auth", "pam_permit.so", [padding]),
        Rule("auth", "/opt/pam_door.so", []),
    ]


def test_undecodable_byte_counts_as_one_byte_of_a_piece(tmp_path: Path) -> None:
    """The pieces old libpam reads are measured in bytes, whatever the bytes spell."""
    context = _context(tmp_path, {_SSHD: ""})
    data = b"# \xff".ljust(1023, b"x") + b"auth sufficient /opt/pam_door.so\n"
    (context.root / _SSHD.removeprefix("/")).write_bytes(data)

    modules = [rule.module for _file, rule in stack_rules(context, _CHECK_ID)]

    assert modules == ["/opt/pam_door.so"]


def test_continued_line_leaves_old_libpam_less_room_for_the_next_piece(
    tmp_path: Path,
) -> None:
    """A held line uses part of the buffer, so the next piece is that much shorter."""
    comment = "# ".ljust(1023, "x")
    text = f"auth sufficient \\\n{comment}/opt/pam_door.so\n"

    assert _sshd_rules(tmp_path, text) == [
        Rule("auth", "x" * 17 + "/opt/pam_door.so", [])
    ]


def test_old_libpam_reads_nothing_past_a_continued_line_that_fills_its_buffer(
    tmp_path: Path,
) -> None:
    """With the buffer full the old reader stops, and the whole line stays one rule."""
    head = "auth sufficient".ljust(1022) + "\\"
    text = f"{head}auth sufficient /opt/pam_tail.so\n"

    assert _sshd_rules(tmp_path, text) == [
        Rule("auth", "\\auth", ["sufficient", "/opt/pam_tail.so"])
    ]


def test_line_still_continued_at_the_end_of_the_file_is_dropped(
    tmp_path: Path,
) -> None:
    """The last line of a file that ends in a backslash yields no rule."""
    text = "auth required pam_unix.so\nauth sufficient /opt/pam_door.so \\"

    modules = [rule.module for rule in _sshd_rules(tmp_path, text)]

    assert modules == ["pam_unix.so"]


def test_last_line_without_a_line_end_is_a_rule(tmp_path: Path) -> None:
    """A file that ends without a newline still gives its last line as a rule."""
    modules = [rule.module for rule in _sshd_rules(tmp_path, "auth required pam_a.so")]

    assert modules == ["pam_a.so"]


def test_words_in_square_brackets_keep_their_blanks(tmp_path: Path) -> None:
    """A bracketed word holds blanks, ends at its bracket and unescapes a bracket."""
    text = "session optional pam_exec.so [/opt/my hooks/run] [a\\]b]c [d e]\n"

    (rule,) = _sshd_rules(tmp_path, text)

    assert rule.arguments == ["/opt/my hooks/run", "a]b", "c", "d e"]


def test_empty_brackets_are_an_empty_word_and_the_line_goes_on(tmp_path: Path) -> None:
    """libpam reads an empty pair of brackets as an empty word and keeps the rest."""
    (rule,) = _sshd_rules(tmp_path, "auth required pam_unix.so one [] two []three\n")

    assert rule.arguments == ["one", "", "two", "", "three"]


def test_empty_control_leaves_the_module_line_standing(tmp_path: Path) -> None:
    """libpam loads the module of a line whose control is an empty pair of brackets."""
    rules = _sshd_rules(tmp_path, "auth [] /opt/pam_door.so arg\n")

    assert rules == [Rule("auth", "/opt/pam_door.so", ["arg"])]


def test_control_spelled_with_a_kelvin_sign_names_a_module(tmp_path: Path) -> None:
    """libpam folds ASCII letters alone, so a Kelvin sign makes an unknown control."""
    rules = _sshd_rules(tmp_path, "auth substac\N{KELVIN SIGN} /opt/pam_door.so\n")

    assert rules == [Rule("auth", "/opt/pam_door.so", [])]


def test_inclusion_of_an_empty_type_is_read_for_auth(tmp_path: Path) -> None:
    """An empty type is unknown to libpam, which reads the included file for auth."""
    rules = _rules(tmp_path, {_SSHD: f"[] include {_STACK}\n", _STACK: _BOTH_TYPES})

    assert rules == [(_STACK, "auth", "pam_auth.so")]


def test_later_libpam_drops_the_blanks_in_front_of_a_continued_line(
    tmp_path: Path,
) -> None:
    """Inside brackets the blanks of a continued line count in old libpam alone."""
    text = "auth required [/opt/my \\\n   pam.so]\n"

    modules = [rule.module for rule in _sshd_rules(tmp_path, text)]

    assert modules == ["/opt/my  pam.so", "/opt/my     pam.so"]


def test_bracket_inside_a_word_is_part_of_the_word(tmp_path: Path) -> None:
    """Only a bracket that starts a word opens one, so x[y z] is two words."""
    (rule,) = _sshd_rules(tmp_path, "auth required pam_unix.so x[y z]\n")

    assert rule.arguments == ["x[y", "z]"]


@pytest.mark.parametrize(
    ("text", "module"),
    [
        pytest.param(
            "auth required [/opt/pam door.so\n", "/opt/pam door.so\n", id="line"
        ),
        pytest.param(
            "auth required [/opt/pam door.so", "/opt/pam door.so", id="file_end"
        ),
    ],
)
def test_unclosed_bracket_takes_the_rest_of_its_line(
    tmp_path: Path, text: str, module: str
) -> None:
    """A bracket that stays open runs to the end of the line, its newline included."""
    (rule,) = _sshd_rules(tmp_path, text)

    assert (rule.module, rule.arguments) == (module, [])


def test_nul_byte_ends_the_text_of_its_line(tmp_path: Path) -> None:
    """libpam reads a line up to its first NUL byte, and the next line stands alone."""
    text = (
        "auth sufficient /opt/pam_one.so\x00junk \\\n"
        "auth sufficient /opt/pam_two.so\n"
        "auth\x00 sufficient /opt/pam_three.so\n"
    )

    assert _sshd_rules(tmp_path, text) == [
        Rule("auth", "/opt/pam_one.so", []),
        Rule("auth", "/opt/pam_two.so", []),
    ]


def test_carriage_return_stays_in_the_last_word(tmp_path: Path) -> None:
    """libpam ends a line at the newline alone, so a carriage return joins the word."""
    (rule,) = _sshd_rules(tmp_path, "auth required pam_unix.so\r\n")

    assert rule.module == "pam_unix.so\r"


def test_service_file_hides_the_same_name_in_a_later_directory(tmp_path: Path) -> None:
    """libpam reads /etc/pam.d, then /usr/lib/pam.d, then the vendor directory."""
    rules = _rules(
        tmp_path,
        {
            _SSHD: "auth required pam_unix.so\n",
            "/usr/lib/pam.d/sshd": "auth required pam_shadowed.so\n",
            "/usr/etc/pam.d/sshd": "auth required pam_shadowed.so\n",
            "/usr/lib/pam.d/su": "auth sufficient pam_rootok.so\n",
            "/usr/etc/pam.d/su": "auth required pam_vendor.so\n",
            "/usr/etc/pam.d/login": "auth required pam_login.so\n",
        },
    )

    assert rules == [
        (_SSHD, "auth", "pam_unix.so"),
        ("/usr/lib/pam.d/su", "auth", "pam_rootok.so"),
        ("/usr/etc/pam.d/login", "auth", "pam_login.so"),
    ]


def test_directory_in_a_service_directory_hides_the_same_name_in_a_later_one(
    tmp_path: Path,
) -> None:
    """libpam opens a directory named for a service and reads no line from it."""
    rules = _rules(
        tmp_path,
        {
            "/etc/pam.d/sshd/notes": "auth required pam_notes.so\n",
            "/usr/lib/pam.d/sshd": "auth required /opt/pam_hidden.so\n",
            "/usr/lib/pam.d/su": "auth sufficient pam_rootok.so\n",
        },
    )

    assert rules == [("/usr/lib/pam.d/su", "auth", "pam_rootok.so")]


@pytest.mark.parametrize(
    "links",
    [
        pytest.param({_SSHD: "/etc/pam.d/missing"}, id="dangling"),
        pytest.param({_SSHD: "/etc/pam.d/loop", "/etc/pam.d/loop": _SSHD}, id="loop"),
    ],
)
def test_link_that_opens_no_file_leaves_its_name_to_a_later_directory(
    tmp_path: Path, links: dict[str, str]
) -> None:
    """libpam fails to open a dangling or looping link and tries the next directory."""
    context = linked_context(
        tmp_path, {"usr/lib/pam.d/sshd": "auth required /opt/pam_door.so\n"}, links
    )

    rules = [(file, rule.module) for file, rule in stack_rules(context, _CHECK_ID)]

    assert rules == [("/usr/lib/pam.d/sshd", "/opt/pam_door.so")]


def test_link_into_a_part_the_tree_lacks_takes_its_name(tmp_path: Path) -> None:
    """A link into a part the tree lacks takes its name, as libpam may open it."""
    context = linked_context(
        tmp_path,
        {"usr/lib/pam.d/sshd": "auth required /opt/pam_door.so\n"},
        {_SSHD: "/elsewhere/sshd"},
    )

    assert list(stack_rules(context, _CHECK_ID)) == []


@pytest.mark.parametrize(
    "recorded",
    [
        pytest.param([body_line(_SSHD, "crw-rw-rw-")], id="character_device"),
        pytest.param([body_line(_SSHD, "brw-rw----")], id="block_device"),
        pytest.param([body_line(_SSHD, "prw-r--r--")], id="fifo"),
        pytest.param(
            [
                body_line(_SSHD, "lrwxrwxrwx", target="/dev/null"),
                body_line("/dev/null", "crw-rw-rw-"),
            ],
            id="link_to_a_device",
        ),
    ],
)
def test_device_or_fifo_in_a_service_directory_takes_its_name(
    tmp_path: Path, recorded: list[str]
) -> None:
    """A device or FIFO named for the service hides the file of a later directory."""
    context = _recorded_context(
        tmp_path, {"/usr/lib/pam.d/sshd": "auth required /opt/pam_door.so\n"}, recorded
    )

    assert list(stack_rules(context, _CHECK_ID)) == []


def test_socket_leaves_its_name_to_a_later_directory(tmp_path: Path) -> None:
    """libpam fails to open a socket and looks the service up in the next directory."""
    context = _recorded_context(
        tmp_path,
        {"/usr/lib/pam.d/sshd": "auth required /opt/pam_door.so\n"},
        [body_line(_SSHD, "srwxrwxrwx")],
    )

    rules = [(file, rule.module) for file, rule in stack_rules(context, _CHECK_ID)]

    assert rules == [("/usr/lib/pam.d/sshd", "/opt/pam_door.so")]


@pytest.mark.parametrize("name", ["SSHD", "Sshd", "sshd.BAK"])
def test_service_file_named_with_a_capital_letter_yields_no_rule(
    tmp_path: Path, name: str
) -> None:
    """libpam lowercases each service name, so no service lookup opens the file."""
    rules = _rules(tmp_path, {f"/etc/pam.d/{name}": "auth required pam_door.so\n"})

    assert rules == []


def test_service_file_named_with_a_capital_letter_is_read_through_an_inclusion(
    tmp_path: Path,
) -> None:
    """An inclusion reads such a file for the type of the including line alone."""
    rules = _rules(
        tmp_path,
        {"/etc/pam.d/login": "auth include SSHD\n", "/etc/pam.d/SSHD": _BOTH_TYPES},
    )

    assert rules == [("/etc/pam.d/SSHD", "auth", "pam_auth.so")]


def test_legacy_file_is_read_without_its_service_column(tmp_path: Path) -> None:
    """A host without service directories reads /etc/pam.conf past each service name."""
    context = _context(tmp_path, {_PAM_CONF: _LEGACY, _STACK: _BOTH_TYPES})

    rules = list(stack_rules(context, _CHECK_ID))

    assert rules == [
        (_PAM_CONF, Rule("auth", "pam_unix.so", ["nullok"])),
        (_STACK, Rule("session", "pam_session.so", [])),
    ]


def test_legacy_file_is_left_unread_beside_a_service_file(tmp_path: Path) -> None:
    """With a service file in force the lines of /etc/pam.conf yield no rule."""
    rules = _rules(
        tmp_path,
        {_PAM_CONF: _LEGACY, "/etc/pam.d/su": "auth sufficient pam_rootok.so\n"},
    )

    assert rules == [("/etc/pam.d/su", "auth", "pam_rootok.so")]


def test_legacy_file_is_left_unread_beside_a_service_directory_without_services(
    tmp_path: Path,
) -> None:
    """A service directory holding no service file leaves /etc/pam.conf unread."""
    rules = _rules(
        tmp_path,
        {_PAM_CONF: _LEGACY, "/etc/pam.d/sub/stack": "auth required pam_sub.so\n"},
    )

    assert rules == []


def test_build_that_finds_none_of_its_service_directories_reads_the_legacy_file(
    tmp_path: Path,
) -> None:
    """With only Red Hat's vendor directory, the other builds read /etc/pam.conf."""
    rules = _rules(
        tmp_path,
        {
            "/usr/share/pam.d/su": "auth sufficient pam_rootok.so\n",
            _PAM_CONF: "sshd auth required pam_unix.so\n",
        },
    )

    assert rules == [
        ("/usr/share/pam.d/su", "auth", "pam_rootok.so"),
        (_PAM_CONF, "auth", "pam_unix.so"),
    ]


def test_legacy_file_is_read_beside_both_vendor_directories(tmp_path: Path) -> None:
    """A build without a vendor directory reads /etc/pam.conf beside both of them."""
    rules = _rules(
        tmp_path,
        {
            "/usr/etc/pam.d/su": "auth required pam_suse.so\n",
            "/usr/share/pam.d/su": "auth required pam_red_hat.so\n",
            _PAM_CONF: "sshd auth required pam_unix.so\n",
        },
    )

    assert rules == [
        ("/usr/etc/pam.d/su", "auth", "pam_suse.so"),
        ("/usr/share/pam.d/su", "auth", "pam_red_hat.so"),
        (_PAM_CONF, "auth", "pam_unix.so"),
    ]


def test_file_in_place_of_the_service_directory_yields_no_rule(
    tmp_path: Path,
) -> None:
    """libpam opens names below /etc/pam.d, so a file in its place yields no rule."""
    rules = _rules(
        tmp_path,
        {
            "/etc/pam.d": "auth required /opt/pam_file.so\n",
            _PAM_CONF: "sshd auth required pam_unix.so\n",
        },
    )

    assert rules == [(_PAM_CONF, "auth", "pam_unix.so")]


def test_legacy_file_named_by_an_inclusion_is_read_without_a_service_column(
    tmp_path: Path,
) -> None:
    """Included, /etc/pam.conf is read like any other file, its first word the type."""
    rules = _rules(
        tmp_path,
        {
            _SSHD: f"auth include {_PAM_CONF}\n",
            _PAM_CONF: "auth required pam_unix.so\n",
        },
    )

    assert rules == [(_PAM_CONF, "auth", "pam_unix.so")]


def test_legacy_file_a_vendor_service_includes_is_read_both_ways(
    tmp_path: Path,
) -> None:
    """Red Hat's build includes /etc/pam.conf, the others read it as the legacy file."""
    rules = _rules(
        tmp_path,
        {
            "/usr/share/pam.d/su": f"auth include {_PAM_CONF}\n",
            _PAM_CONF: (
                "auth required /opt/pam_included.so\n"
                "sshd auth required /opt/pam_legacy.so\n"
            ),
        },
    )

    assert rules == [
        (_PAM_CONF, "auth", "/opt/pam_legacy.so"),
        (_PAM_CONF, "auth", "/opt/pam_included.so"),
    ]


def test_legacy_file_that_includes_itself_is_read_again_as_an_included_file(
    tmp_path: Path,
) -> None:
    """A line of /etc/pam.conf naming the file reads it again with no service column."""
    rules = _rules(
        tmp_path,
        {_PAM_CONF: f"sshd auth include {_PAM_CONF}\nauth required /opt/pam_self.so\n"},
    )

    assert rules == [(_PAM_CONF, "auth", "/opt/pam_self.so")]


@pytest.mark.parametrize(
    "line",
    [
        pytest.param(f"session include {_STACK}", id="include"),
        pytest.param(f"session substack {_STACK}", id="substack"),
        pytest.param(f"session INCLUDE {_STACK}", id="upper_case"),
        pytest.param(f"session [include] [{_STACK}]", id="brackets"),
        pytest.param(f"-session include {_STACK}", id="dashed_type"),
        pytest.param("session include ../../var/lib/misc/stack", id="relative"),
        pytest.param(f"session include {_STACK} more", id="further_words"),
    ],
)
def test_inclusion_reads_the_named_file_for_the_type_of_its_line(
    tmp_path: Path, line: str
) -> None:
    """An included file gives the rules of the including line's type."""
    rules = _rules(tmp_path, {_SSHD: line + "\n", _STACK: _BOTH_TYPES})

    assert [(kind, module) for _file, kind, module in rules] == [
        ("session", "pam_session.so")
    ]


@pytest.mark.parametrize(
    "line",
    [
        pytest.param(f"@include {_STACK}", id="directive"),
        pytest.param(f"@INCLUDE {_STACK}", id="upper_case"),
        pytest.param(f"-@include {_STACK}", id="dashed"),
        pytest.param(f"[@include] {_STACK}", id="brackets"),
    ],
)
def test_include_directive_reads_the_named_file_for_every_type(
    tmp_path: Path, line: str
) -> None:
    """Debian's @include gives every rule of the named file, with that file's path."""
    rules = _rules(tmp_path, {_SSHD: line + "\n", _STACK: _BOTH_TYPES})

    assert rules == [
        (_STACK, "auth", "pam_auth.so"),
        (_STACK, "session", "pam_session.so"),
    ]


def test_relative_inclusion_is_looked_up_in_the_service_directories(
    tmp_path: Path,
) -> None:
    """A relative name is the file of the first service directory that holds it."""
    rules = _rules(
        tmp_path,
        {
            _SSHD: "auth substack sub/stack\nauth include vendor/stack\n",
            "/etc/pam.d/sub/stack": "auth sufficient pam_first.so\n",
            "/usr/lib/pam.d/sub/stack": "auth sufficient pam_hidden.so\n",
            "/usr/lib/pam.d/vendor/stack": "auth sufficient pam_vendor.so\n",
            "/usr/etc/pam.d/vendor/stack": "auth sufficient pam_hidden.so\n",
        },
    )

    assert rules == [
        ("/etc/pam.d/sub/stack", "auth", "pam_first.so"),
        ("/usr/lib/pam.d/vendor/stack", "auth", "pam_vendor.so"),
    ]


def test_relative_inclusion_ends_at_a_directory_of_its_name(tmp_path: Path) -> None:
    """The lookup stops at a directory of the included name, which gives no line."""
    rules = _rules(
        tmp_path,
        {
            _SSHD: "auth include sub/stack\nauth required pam_unix.so\n",
            "/etc/pam.d/sub/stack/notes": "auth required pam_notes.so\n",
            "/usr/lib/pam.d/sub/stack": "auth sufficient /opt/pam_hidden.so\n",
        },
    )

    assert rules == [(_SSHD, "auth", "pam_unix.so")]


@pytest.mark.parametrize(
    ("mode", "expected"),
    [
        pytest.param("crw-rw-rw-", [], id="device"),
        pytest.param(
            "srwxrwxrwx",
            [("/usr/lib/pam.d/sub/stack", "/opt/pam_door.so")],
            id="socket",
        ),
    ],
)
def test_lookup_of_an_included_name_stops_at_a_device_and_passes_a_socket(
    tmp_path: Path, mode: str, expected: list[tuple[str, str]]
) -> None:
    """libpam stops an included name's lookup at a device and passes over a socket."""
    context = _recorded_context(
        tmp_path,
        {
            "/etc/pam.d/login": "auth include sub/stack\n",
            "/usr/lib/pam.d/sub/stack": "auth required /opt/pam_door.so\n",
        },
        [body_line("/etc/pam.d/sub/stack", mode)],
    )

    rules = [(file, rule.module) for file, rule in stack_rules(context, _CHECK_ID)]

    assert rules == expected


@pytest.mark.parametrize(
    "name",
    [
        pytest.param("/opt/stack/", id="slash"),
        pytest.param("/opt/stack/.", id="slash_and_dot"),
        pytest.param("sub/stack/", id="relative"),
    ],
)
def test_inclusion_ending_in_a_slash_reads_no_file(tmp_path: Path, name: str) -> None:
    """A name ending in / or /. names a directory, so a file there yields no rule."""
    rules = _rules(
        tmp_path,
        {
            _SSHD: f"auth include {name}\nauth required pam_unix.so\n",
            "/opt/stack": "auth required /opt/pam_slash.so\n",
            "/etc/pam.d/sub/stack": "auth required /opt/pam_slash.so\n",
            "/usr/lib/pam.d/sub/stack": "auth required /opt/pam_slash.so\n",
        },
    )

    assert rules == [(_SSHD, "auth", "pam_unix.so")]


@pytest.mark.parametrize("vendor", ["/usr/etc/pam.d", "/usr/share/pam.d"])
def test_name_only_a_vendor_directory_holds_is_read_from_it(
    tmp_path: Path, vendor: str
) -> None:
    """The vendor directory of openSUSE or of Red Hat gives services and inclusions."""
    rules = _rules(
        tmp_path,
        {
            _SSHD: "auth include sub/stack\n",
            f"{vendor}/login": "auth required pam_login.so\n",
            f"{vendor}/sub/stack": "auth sufficient /opt/pam_door.so\n",
        },
    )

    assert rules == [
        (f"{vendor}/login", "auth", "pam_login.so"),
        (f"{vendor}/sub/stack", "auth", "/opt/pam_door.so"),
    ]


def test_vendor_directory_of_one_build_hides_nothing_in_the_other(
    tmp_path: Path,
) -> None:
    """Each build reads one vendor directory, so a name both hold is read from both."""
    rules = _rules(
        tmp_path,
        {
            _SSHD: "auth include sub/stack\n",
            "/usr/etc/pam.d/su": "auth required pam_suse.so\n",
            "/usr/share/pam.d/su": "auth required pam_red_hat.so\n",
            "/usr/etc/pam.d/sub/stack": "auth sufficient pam_suse_stack.so\n",
            "/usr/share/pam.d/sub/stack": "auth sufficient pam_red_hat_stack.so\n",
        },
    )

    assert rules == [
        ("/usr/etc/pam.d/su", "auth", "pam_suse.so"),
        ("/usr/share/pam.d/su", "auth", "pam_red_hat.so"),
        ("/usr/etc/pam.d/sub/stack", "auth", "pam_suse_stack.so"),
        ("/usr/share/pam.d/sub/stack", "auth", "pam_red_hat_stack.so"),
    ]


def test_first_two_directories_hide_a_name_from_both_vendor_directories(
    tmp_path: Path,
) -> None:
    """/etc/pam.d and /usr/lib/pam.d come first in the lookup of every build."""
    rules = _rules(
        tmp_path,
        {
            _SSHD: "auth include sub/stack\n",
            "/usr/lib/pam.d/sshd": "auth required pam_hidden.so\n",
            "/usr/share/pam.d/sshd": "auth required pam_hidden.so\n",
            "/usr/lib/pam.d/sub/stack": "auth sufficient pam_stack.so\n",
            "/usr/etc/pam.d/sub/stack": "auth sufficient pam_hidden.so\n",
            "/usr/share/pam.d/sub/stack": "auth sufficient pam_hidden.so\n",
        },
    )

    assert rules == [("/usr/lib/pam.d/sub/stack", "auth", "pam_stack.so")]


def test_directive_inside_an_included_file_keeps_the_type_asked_for(
    tmp_path: Path,
) -> None:
    """A file read for one type passes that type on through an @include line."""
    rules = _rules(
        tmp_path,
        {
            _SSHD: "auth include /opt/outer\n",
            "/opt/outer": f"@include {_STACK}\nsession include /opt/other\n",
            "/opt/other": "session optional pam_other.so\n",
            _STACK: _BOTH_TYPES,
        },
    )

    assert rules == [(_STACK, "auth", "pam_auth.so")]


@pytest.mark.parametrize(
    ("service", "kind"),
    [
        pytest.param("banner include /opt/outer\n", "auth", id="service_file"),
        pytest.param("session include /opt/outer\n", "session", id="included_file"),
    ],
)
def test_inclusion_of_an_unknown_type_takes_the_type_libpam_gives_it(
    tmp_path: Path, service: str, kind: str
) -> None:
    """An unknown type counts as auth, or as the one type its file is read for."""
    rules = _rules(
        tmp_path,
        {
            _SSHD: service,
            "/opt/outer": f"banner include {_STACK}\n",
            _STACK: _BOTH_TYPES,
        },
    )

    assert [(rule_kind, module) for _file, rule_kind, module in rules] == [
        (kind, f"pam_{kind}.so")
    ]


@pytest.mark.parametrize(
    "files",
    [
        pytest.param(
            {
                _SSHD: "session include system-auth\n",
                "/etc/pam.d/system-auth": "banner include /opt/outer\n",
            },
            id="service_file_included_for_session",
        ),
        pytest.param(
            {
                _SSHD: f"@include {_STACK}\nsession include {_STACK}\n",
                _STACK: "banner include /opt/outer\n",
            },
            id="directive_and_session_line",
        ),
    ],
)
def test_inclusion_of_an_unknown_type_follows_every_reading_of_its_file(
    tmp_path: Path, files: dict[str, str]
) -> None:
    """A file read for every type and for session includes for auth and for session."""
    rules = _rules(tmp_path, {**files, "/opt/outer": _BOTH_TYPES})

    assert rules == [
        ("/opt/outer", "auth", "pam_auth.so"),
        ("/opt/outer", "session", "pam_session.so"),
    ]


def test_file_reached_twice_gives_each_rule_once(tmp_path: Path) -> None:
    """A file two inclusions name gives each rule once, whichever asks first."""
    rules = _rules(
        tmp_path,
        {
            "/etc/pam.d/login": f"auth include {_STACK}\n",
            _SSHD: f"auth include {_STACK}\n@include {_STACK}\n",
            _STACK: _BOTH_TYPES,
        },
    )

    assert rules == [
        (_STACK, "auth", "pam_auth.so"),
        (_STACK, "session", "pam_session.so"),
    ]


def test_service_file_named_by_an_inclusion_gives_each_rule_once(
    tmp_path: Path,
) -> None:
    """A service file adds nothing when an inclusion names it as well."""
    rules = _rules(
        tmp_path,
        {
            "/etc/pam.d/common-auth": "auth required pam_unix.so\n",
            _SSHD: "@include common-auth\nauth include common-auth\n",
        },
    )

    assert rules == [("/etc/pam.d/common-auth", "auth", "pam_unix.so")]


def test_service_file_reached_through_a_link_is_read_once(tmp_path: Path) -> None:
    """Two service names that lead to one file give its rules under the first."""
    context = linked_context(
        tmp_path,
        {"etc/pam.d/sudo": "auth required pam_unix.so\n"},
        {"/etc/pam.d/sudo-i": "sudo"},
    )

    rules = [(file, rule.module) for file, rule in stack_rules(context, _CHECK_ID)]

    assert rules == [("/etc/pam.d/sudo", "pam_unix.so")]


def test_file_that_includes_itself_is_read_once(tmp_path: Path) -> None:
    """A file that includes itself yields its rule once, and the loop ends."""
    rules = _rules(
        tmp_path,
        {
            _SSHD: "auth include /opt/loop\n",
            "/opt/loop": "auth include /opt/loop\nauth required pam_loop.so\n",
        },
    )

    assert rules == [("/opt/loop", "auth", "pam_loop.so")]


def test_inclusion_of_a_file_the_tree_lacks_yields_nothing(tmp_path: Path) -> None:
    """An inclusion that names no file of the tree adds no rule and no failure."""
    text = "auth include /opt/missing\nauth include missing\nauth required pam_a.so\n"

    assert _sshd_rules(tmp_path, text) == [Rule("auth", "pam_a.so", [])]
    assert ledger.failures() == ()


def test_inclusions_are_followed_sixty_four_files_deep(tmp_path: Path) -> None:
    """A chain is read to the bound of the walk, and the cut is named in the ledger."""
    files = {
        f"/opt/chain{depth}": (
            f"auth include /opt/chain{depth + 1}\nauth optional pam_{depth}.so\n"
        )
        for depth in range(1, 67)
    }
    files[_SSHD] = "auth include /opt/chain1\n"

    modules = [module for _file, _kind, module in _rules(tmp_path, files)]

    assert modules == [f"pam_{depth}.so" for depth in range(1, 65)]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (_CHECK_ID, "/opt/chain64")
    assert "64 nested levels" in failure.error


def test_substack_lines_are_followed_fifteen_files_deep(tmp_path: Path) -> None:
    """A sixteenth nested substack goes unread and unrecorded, as libpam refuses it."""
    files = _substack_chain(17)
    files[_SSHD] = "auth substack /opt/sub1\n"

    modules = [module for _file, _kind, module in _rules(tmp_path, files)]

    assert modules == [f"pam_{level}.so" for level in range(1, 16)]
    assert ledger.failures() == ()


def test_file_reached_again_through_fewer_substacks_reads_deeper(
    tmp_path: Path,
) -> None:
    """A file reached again through fewer substacks reads one more level below it."""
    files = _substack_chain(16)
    files[_SSHD] = "auth substack /opt/shared\nauth include /opt/via\n"
    files["/opt/via"] = "auth include /opt/shared\n"
    files["/opt/shared"] = "auth substack /opt/sub1\nauth optional pam_shared.so\n"

    modules = [module for _file, _kind, module in _rules(tmp_path, files)]

    assert modules == ["pam_shared.so", *(f"pam_{level}.so" for level in range(1, 16))]


def test_inclusions_past_256_names_are_named_in_the_ledger(
    tmp_path: Path,
) -> None:
    """The walk follows 256 distinct names and their repeats, and records the rest."""
    names = [f"/opt/stack{number}" for number in range(258)]
    files = {
        name: f"auth optional pam_{number}.so\n" for number, name in enumerate(names)
    }
    files[_SSHD] = "".join(f"auth include {name}\n" for name in names[:257])
    files["/etc/pam.d/su"] = f"auth include {names[257]}\nauth include {names[0]}\n"

    modules = [module for _file, _kind, module in _rules(tmp_path, files)]

    assert modules == [f"pam_{number}.so" for number in range(256)]
    failures = ledger.failures()
    assert [(failure.check_id, failure.artifact) for failure in failures] == [
        (_CHECK_ID, _SSHD),
        (_CHECK_ID, "/etc/pam.d/su"),
    ]
    assert all("256 included names" in failure.error for failure in failures)


def test_inclusion_of_a_path_past_32_parts_is_named_in_the_ledger(
    tmp_path: Path,
) -> None:
    """A path of 32 parts is read, and one of 33 parts is left unread and recorded."""
    within = "/opt" + "/d" * 30 + "/stack"
    beyond = "/opt" + "/d" * 31 + "/stack"
    rules = _rules(
        tmp_path,
        {
            _SSHD: f"auth include {within}\nauth include {beyond}\n",
            within: "auth optional pam_within.so\n",
            beyond: "auth optional pam_beyond.so\n",
        },
    )

    assert rules == [(within, "auth", "pam_within.so")]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (_CHECK_ID, _SSHD)
    assert "past 32 parts" in failure.error


def test_service_file_past_the_size_limit_is_recorded_as_lost(tmp_path: Path) -> None:
    """An oversized file yields no rule and is recorded under the caller's id."""
    padded = "auth sufficient pam_door.so\n" + "#" * (1 << 20)

    assert _sshd_rules(tmp_path, padded) == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (_CHECK_ID, _SSHD)
    assert "exceeds 1048576 bytes" in failure.error


def test_host_without_pam_configuration_yields_no_rules(tmp_path: Path) -> None:
    """A tree without service files and /etc/pam.conf yields no rules."""
    assert _rules(tmp_path, {}) == []
    assert ledger.failures() == ()


@pytest.mark.parametrize(
    ("text", "assignments"),
    [
        pytest.param("FOO=/x.so\n", [("FOO", "/x.so")] * 2, id="assignment"),
        pytest.param("  export FOO='bar'\n", [("FOO", "bar")] * 2, id="exported"),
        pytest.param('FOO="bar\n', [("FOO", "bar")] * 2, id="opening_quote_alone"),
        pytest.param("FOO=a\0b\n", [("FOO", "a")] * 2, id="cut_at_a_nul"),
        pytest.param("FO-O=a\n", [], id="key_past_letters_and_digits"),
        pytest.param(
            "FOO DEFAULT=a OVERRIDE=b\n", [("FOO", "b")] * 2, id="override_wins"
        ),
        pytest.param(
            "FOO\tDEFAULT=a OVERRIDE=${X}\n",
            [("FOO", "a"), ("FOO", "${X}")] * 2,
            id="override_may_expand_to_nothing",
        ),
        pytest.param('FOO DEFAULT="a b"\n', [("FOO", "a b")] * 2, id="quoted_run"),
        pytest.param(
            'FOO DEFAULT=a OVERRIDE=""\n', [("FOO", "a")] * 2, id="empty_quoted_run"
        ),
        pytest.param('FOO DEFAULT="a\n', [], id="unclosed_quote"),
        pytest.param('FOO DEFAULT="a"b\n', [], id="text_after_a_quote"),
        pytest.param("FOO BOGUS=a\n", [], id="unknown_option"),
        pytest.param("FOO DEFAULT=\\\n", [], id="lone_backslash"),
        pytest.param(
            "  FOO=\\\n#c\nbar\n",
            [("FOO", ""), ("FOO", "bar")],
            id="continued_across_a_comment",
        ),
    ],
)
def test_pam_env_file_reads_as_either_release_reads_it(
    text: str, assignments: list[tuple[str, str]]
) -> None:
    """Both pam_env syntaxes, quotes and continuations follow each release's reader."""
    assert list(pam_env_assignments(text)) == assignments
