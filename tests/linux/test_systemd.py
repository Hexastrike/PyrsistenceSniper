"""Tests for linux/systemd.py: units, search order, drop-ins, environment files."""

from __future__ import annotations

from pathlib import Path

import pytest
from pyrsistencesniper.linux.systemd import (
    SYSTEM_UNIT_DIRECTORIES,
    Directive,
    command_of,
    drop_in_folders,
    environment_assignments,
    is_hidden_or_backup,
    parse_unit,
    runs_privileged,
    template_of,
    unquoted_words,
)
from pyrsistencesniper.linux.units import UnitLoader
from pyrsistencesniper.posix.bodyfile import Bodyfile
from pyrsistencesniper.posix.filesystem import PosixImage
from pyrsistencesniper.posix.shell import parse_command

from ..plugins.linux.trees import linked_context
from ..posix.conftest import body_line, make_bodyfile, make_tree

_IMAGE_ROOT = "image"
_VENDOR = "usr/lib/systemd/system"
_USR_LOCAL = "usr/local/lib/systemd/system"
_LOCAL = "etc/systemd/system"
_GENERATED_LATE = "run/systemd/generator.late"
_DROP_IN = "[Service]\nExecStartPost=/opt/hook\n"
_UNIT_PATH = "/etc/demo.service"
_LINK = "lrwxrwxrwx"
_DIRECTORY = "drwxr-xr-x"
_TIMERS_WANTS = "timers.target.wants"
_TIMER = "[Timer]\nOnCalendar=daily\n"
_CONTINUED_QUOTED_PROGRAM = (
    '[Service]\nExecStart="/nonexistent/my \\\n    tool" --now\n'
)


def _service(command: str) -> str:
    """Return a minimal service unit running one command."""
    return f"[Service]\nExecStart={command}\n"


def _search(root: Path, bodyfile: Bodyfile | None = None) -> UnitLoader:
    """Return the system unit search of a tree, reading a missing file as empty."""
    image = PosixImage(root, bodyfile)
    return UnitLoader(
        image,
        SYSTEM_UNIT_DIRECTORIES,
        lambda path, limit: image.read_text(path, limit) or "",
    )


def _linked_search(root: Path, links: dict[str, str]) -> UnitLoader:
    """Return the system unit search of a tree whose links a bodyfile records."""
    lines = [body_line(path, _LINK, target=target) for path, target in links.items()]
    return _search(root, make_bodyfile(root.parent, lines))


def _loaded(search: UnitLoader, unit_file: str) -> list[Directive]:
    """Return the settings of a unit file and its drop-ins, none if a header fails."""
    if search.header_refused(unit_file):
        return []
    sources = search.sources(unit_file, unit_file.rpartition("/")[2])
    return [
        setting for settings in search.folded(sources, list) for setting in settings
    ]


def _settings(text: str) -> list[tuple[str, str, str]]:
    """Return the section, key and value of each setting a unit file text states."""
    return [
        (setting.section, setting.key, setting.value)
        for setting in parse_unit(text, _UNIT_PATH)
    ]


def test_unit_settings_keep_section_and_join_continuations() -> None:
    """A final backslash becomes a space before the next line; comments are skipped."""
    text = """\
# comment
[Unit]
Description=Demo

[Service]
ExecStart=/usr/bin/demo --one \\
    --two
; another comment
Environment=A=1
"""

    assert parse_unit(text, _UNIT_PATH) == [
        Directive(_UNIT_PATH, "Unit", "Description", "Demo"),
        Directive(
            _UNIT_PATH, "Service", "ExecStart", f"/usr/bin/demo --one{' ' * 6}--two"
        ),
        Directive(_UNIT_PATH, "Service", "Environment", "A=1"),
    ]


@pytest.mark.parametrize(
    ("text", "settings"),
    [
        pytest.param(
            "[Service]\nExecStart=/opt/run \\\n# a note\n  --now\n",
            [("Service", "ExecStart", f"/opt/run{' ' * 4}--now")],
            id="comment_line_inside_the_value",
        ),
        pytest.param(
            "[Service]\n# a note \\\nExecStart=/opt/run\n",
            [("Service", "ExecStart", "/opt/run")],
            id="comment_ending_in_a_backslash",
        ),
        pytest.param(
            "[Service]\nEnvironment=A=1\\\\\nExecStart=/opt/run\n",
            [
                ("Service", "Environment", "A=1\\\\"),
                ("Service", "ExecStart", "/opt/run"),
            ],
            id="escaped_backslash",
        ),
        pytest.param(
            "[Service]\nEnvironment=A=1 \\  \nExecStart=/opt/run\n",
            [
                ("Service", "Environment", "A=1 \\"),
                ("Service", "ExecStart", "/opt/run"),
            ],
            id="backslash_before_blanks",
        ),
        pytest.param(
            "[Service]\nExecStart=/opt/run \\\n\n--now\n",
            [("Service", "ExecStart", "/opt/run")],
            id="empty_line",
        ),
        pytest.param(
            "[Service]\nExecStart=/opt/run \\",
            [("Service", "ExecStart", "/opt/run")],
            id="end_of_file",
        ),
    ],
)
def test_continued_value_ends_where_systemd_ends_it(
    text: str, settings: list[tuple[str, str, str]]
) -> None:
    """An odd run of trailing backslashes continues a value past comment lines."""
    assert _settings(text) == settings


@pytest.mark.parametrize(
    ("text", "settings"),
    [
        pytest.param(
            "[Service]\nEnvironment=A=1\x00ExecStart=/opt/run\n",
            [("Service", "Environment", "A=1"), ("Service", "ExecStart", "/opt/run")],
            id="nul_byte",
        ),
        pytest.param(
            "[Service]\nEnvironment=A=1\fExecStart=/opt/run\n",
            [("Service", "Environment", "A=1\fExecStart=/opt/run")],
            id="form_feed",
        ),
        pytest.param(
            "[Service]\r\nExecStart=/opt/run \\\n\r--now\r",
            [("Service", "ExecStart", f"/opt/run{' ' * 2}--now")],
            id="line_feed_then_carriage_return",
        ),
    ],
)
def test_lines_end_at_line_feeds_carriage_returns_and_nul_bytes(
    text: str, settings: list[tuple[str, str, str]]
) -> None:
    """A NUL byte ends a line, a form feed stays in it, and LF then CR ends one line."""
    assert _settings(text) == settings


@pytest.mark.parametrize(
    ("text", "settings"),
    [
        pytest.param(
            "\N{BYTE ORDER MARK}[Service]\nExecStart=/opt/run\n",
            [("Service", "ExecStart", "/opt/run")],
            id="first_line",
        ),
        pytest.param(
            "[Unit]\nDescription=Demo\n\N{BYTE ORDER MARK}[Service]\n"
            "ExecStart=/opt/run\n",
            [("Unit", "Description", "Demo"), ("Service", "ExecStart", "/opt/run")],
            id="later_line",
        ),
        pytest.param(
            "\N{BYTE ORDER MARK}[Unit]\n\N{BYTE ORDER MARK}[Service]\n"
            "ExecStart=/opt/run\n",
            [("Unit", "ExecStart", "/opt/run")],
            id="second_mark",
        ),
    ],
)
def test_first_byte_order_mark_opening_a_line_is_skipped(
    text: str, settings: list[tuple[str, str, str]]
) -> None:
    """systemd skips the first byte order mark opening a line and keeps later ones."""
    assert _settings(text) == settings


def test_section_name_and_key_keep_their_inner_characters() -> None:
    """Blanks inside the brackets and a vertical tab or no-break space before = stay."""
    text = (
        "[ Service ]\nExecStart=/opt/run\n[Service]\nExecStart\v=/opt/run\n"
        "ExecStart\N{NO-BREAK SPACE}=/opt/run\n"
    )

    assert _settings(text) == [
        (" Service ", "ExecStart", "/opt/run"),
        ("Service", "ExecStart\v", "/opt/run"),
        ("Service", "ExecStart\N{NO-BREAK SPACE}", "/opt/run"),
    ]


def test_setting_ahead_of_every_section_is_skipped() -> None:
    """systemd ignores an assignment that comes before the first section header."""
    text = "ExecStart=/opt/early\n[Service]\nExecStart=/opt/run\n"

    assert _settings(text) == [("Service", "ExecStart", "/opt/run")]


def test_unclosed_section_header_ends_the_settings() -> None:
    """systemd stops reading a file at a section header missing its closing bracket."""
    text = "[Unit]\nDescription=Demo\n[Foo\n[Service]\nExecStart=/opt/run\n"

    assert _settings(text) == [("Unit", "Description", "Demo")]


@pytest.mark.parametrize(
    "header",
    [
        pytest.param('[Fo"o]', id="double_quote"),
        pytest.param("[Fo'o]", id="single_quote"),
        pytest.param("[Fo\\o]", id="backslash"),
        pytest.param("[Fo\x01o]", id="control_character"),
        pytest.param("[Fo\to]", id="tab"),
        pytest.param("[Fo\x7fo]", id="delete"),
    ],
)
def test_section_header_with_a_character_systemd_refuses_ends_the_settings(
    header: str,
) -> None:
    """A section name with a quote, a backslash or a control character ends the file."""
    text = f"[Service]\nExecStart=/opt/run\n{header}\n[Service]\nExecStop=/opt/stop\n"

    assert _settings(text) == [("Service", "ExecStart", "/opt/run")]


@pytest.mark.parametrize(
    ("setting", "command"),
    [
        ("/usr/bin/demo --run", "/usr/bin/demo --run"),
        ("-/usr/bin/demo --run", "/usr/bin/demo --run"),
        ("!!/usr/bin/demo", "/usr/bin/demo"),
        ("@/usr/bin/demo fake-name --run", "/usr/bin/demo --run"),
        ("-@/usr/bin/demo fake-name", "/usr/bin/demo"),
        ("-", ""),
    ],
)
def test_exec_prefixes_are_left_out_of_the_command(setting: str, command: str) -> None:
    """systemd's prefix characters and the argv[0] word of '@' are left out."""
    assert command_of(setting) == command


@pytest.mark.parametrize(
    ("setting", "command"),
    [
        ('"-/usr/bin/demo" --run', "/usr/bin/demo --run"),
        ("'+/usr/bin/demo'", "/usr/bin/demo"),
        ('-"+/usr/bin/demo"', "/usr/bin/demo"),
        ('"@/usr/bin/demo" fake-name --run', "/usr/bin/demo --run"),
    ],
)
def test_prefix_inside_quotes_is_left_out_of_the_command(
    setting: str, command: str
) -> None:
    """systemd reads the prefixes off the unquoted first word, inside quotes too."""
    assert command_of(setting) == command


@pytest.mark.parametrize(
    ("setting", "command"),
    [
        ("+!/usr/bin/demo", "!/usr/bin/demo"),
        ("!!+/usr/bin/demo", "+/usr/bin/demo"),
        ("!!!/usr/bin/demo", "!/usr/bin/demo"),
        ("--/usr/bin/demo", "-/usr/bin/demo"),
        ("@@/usr/bin/demo name", "@/usr/bin/demo"),
        ("-@:|/usr/bin/demo name", "/usr/bin/demo name"),
    ],
)
def test_prefix_past_its_limit_stays_in_the_program(setting: str, command: str) -> None:
    """Each prefix counts once, ! twice, and + and ! exclude each other."""
    assert command_of(setting) == command


@pytest.mark.parametrize(
    ("setting", "command"),
    [
        ('" /usr/bin/x"', '" /usr/bin/x"'),
        ('"-" /usr/bin/x', ""),
        ("- /usr/bin/x", ""),
    ],
)
def test_blank_ends_the_prefixes_of_a_command(setting: str, command: str) -> None:
    """A quoted blank stays in the program, and an unquoted one leaves it empty."""
    assert command_of(setting) == command


@pytest.mark.parametrize(
    ("setting", "command"),
    [
        pytest.param(
            '@"/nonexistent/u 14" name --x',
            '"/nonexistent/u 14" --x',
            id="quoted_program",
        ),
        pytest.param("/nonexistent/\\x65vil", "/nonexistent/evil", id="hex_escape"),
        pytest.param("/nonexistent/\\145vil3", "/nonexistent/evil3", id="octal_escape"),
        pytest.param(
            "/opt/run '\\x41\\tB'", '/opt/run "A\tB"', id="escapes_inside_quotes"
        ),
        pytest.param(
            "/opt/\\xc3\\xa9",
            "/opt/\N{LATIN SMALL LETTER E WITH ACUTE}",
            id="bytes_of_one_letter",
        ),
        pytest.param(
            "/opt/run \\u00e9 \\U0001F600 \\uD800",
            "/opt/run \N{LATIN SMALL LETTER E WITH ACUTE} "
            "\N{GRINNING FACE} \udced\udca0\udc80",
            id="unicode_escapes",
        ),
        pytest.param(
            "/opt/run \\q \\x00 \\000 \\u0000 \\400",
            "/opt/run '\\q' '\\x00' '\\000' '\\u0000' '\\400'",
            id="refused_escapes",
        ),
        pytest.param(
            "/opt/run \\U00110000 \\U0000D800 \\U0000FDD0 \\U0001FFFE",
            "/opt/run '\\U00110000' '\\U0000D800' '\\U0000FDD0' '\\U0001FFFE'",
            id="refused_code_points",
        ),
        pytest.param('/opt/run a"b c"d', '/opt/run "ab cd"', id="quotes_inside_a_word"),
        pytest.param("  /opt/run\t --now  ", "/opt/run --now", id="blanks"),
    ],
)
def test_exec_words_follow_systemd_quotes_and_escapes(
    setting: str, command: str
) -> None:
    """Quotes keep blanks in a word, and the C escapes systemd accepts are resolved."""
    assert command_of(setting) == command


@pytest.mark.parametrize(
    ("setting", "command"),
    [
        pytest.param(
            "/bin/sh -c 'echo \"hi\"'", "/bin/sh -c 'echo \"hi\"'", id="double_quote"
        ),
        pytest.param(
            "/bin/sh -c \"echo 'hi'\"", "/bin/sh -c \"echo 'hi'\"", id="single_quote"
        ),
        pytest.param(
            '/bin/sh -c "it\'s \\"x\\" a\\\\b"',
            '/bin/sh -c "it\'s \\"x\\" a\\\\b"',
            id="both_quotes_and_a_backslash",
        ),
        pytest.param("/bin/sh -c 'echo hi'", '/bin/sh -c "echo hi"', id="plain_text"),
        pytest.param(
            "/opt/run \"a;b\" '' '#c'", '/opt/run "a;b" "" "#c"', id="shell_syntax"
        ),
        pytest.param(
            "/opt/run $MAINPID ${OPTIONS}",
            "/opt/run $MAINPID ${OPTIONS}",
            id="variables",
        ),
    ],
)
def test_words_are_quoted_so_the_shell_reads_them_back(
    setting: str, command: str
) -> None:
    """A word with shell syntax is quoted, in single quotes where that saves escapes."""
    assert command_of(setting) == command


@pytest.mark.parametrize(
    ("setting", "command"),
    [
        ("/opt/a ; -/opt/b", "/opt/a ; /opt/b"),
        ("/opt/a ; ; @/opt/b name", "/opt/a ; /opt/b"),
        ("/opt/a ;", "/opt/a"),
        ('";" /opt/b', "/opt/b"),
    ],
)
def test_bare_semicolon_ends_a_command(setting: str, command: str) -> None:
    """A bare ; ends a command, and a first word of ; alone is skipped."""
    assert command_of(setting) == command


@pytest.mark.parametrize(
    ("setting", "command"),
    [
        ("/opt/a \\; /opt/b", '/opt/a ";" /opt/b'),
        ('/opt/a ";" /opt/b', '/opt/a ";" /opt/b'),
        ("/opt/a ;b", '/opt/a ";b"'),
    ],
)
def test_escaped_quoted_or_joined_semicolon_is_an_argument(
    setting: str, command: str
) -> None:
    """An escaped, quoted or joined ; after the program is one of its arguments."""
    assert command_of(setting) == command


@pytest.mark.parametrize(
    ("setting", "command"),
    [
        ("/opt/a ; - ; /opt/c", "/opt/a"),
        ("/opt/a ; -@/opt/b", "/opt/a"),
        ("@/opt/a", ""),
        ('/opt/a ; /opt/b "open', "/opt/a"),
        ('"/opt/a', ""),
    ],
)
def test_reading_ends_at_a_command_systemd_refuses(setting: str, command: str) -> None:
    """A command without a program, argv[0] or closing quote ends the commands read."""
    assert command_of(setting) == command


def test_shell_prefix_keeps_the_word_after_the_program() -> None:
    """A | prefix keeps the word after the program, which @ alone takes for argv[0]."""
    assert command_of("@|/opt/run name --now") == "/opt/run name --now"


@pytest.mark.parametrize(
    ("setting", "program"),
    [
        pytest.param('@"/opt/my tool" name --x', "/opt/my tool", id="quoted_program"),
        pytest.param("/opt/\\x65vil --now", "/opt/evil", id="escape"),
        pytest.param("/opt/my\\stool '#now'", "/opt/my tool", id="escaped_blank"),
    ],
)
def test_shell_reading_of_the_command_names_the_program_systemd_runs(
    setting: str, program: str
) -> None:
    """The shell parser gets the program systemd runs from the quoted words."""
    assert parse_command(command_of(setting)).target == program


@pytest.mark.parametrize(
    ("text", "command"),
    [
        pytest.param(
            _CONTINUED_QUOTED_PROGRAM,
            f'"/nonexistent/my{" " * 6}tool" --now',
            id="quoted_program",
        ),
        pytest.param(
            "[Service]\nExecStart=/bin/sh -c 'echo a \\\n  b'\n",
            f'/bin/sh -c "echo a{" " * 4}b"',
            id="quoted_argument",
        ),
        pytest.param(
            "[Service]\nExecStart=/opt/run --one \\\n    --two\n",
            "/opt/run --one --two",
            id="unquoted_words",
        ),
    ],
)
def test_quoted_word_across_a_continuation_keeps_its_blanks(
    text: str, command: str
) -> None:
    """A quoted word keeps a continuation's blanks; unquoted words get one space."""
    settings = parse_unit(text, _UNIT_PATH)

    assert [command_of(setting.value) for setting in settings] == [command]


def test_program_quoted_across_a_continuation_is_the_one_systemd_runs() -> None:
    """The resolver gets the program with every blank systemd keeps in its quotes."""
    (setting,) = parse_unit(_CONTINUED_QUOTED_PROGRAM, _UNIT_PATH)

    program = parse_command(command_of(setting.value)).target

    assert program == f"/nonexistent/my{' ' * 6}tool"


def test_earlier_directory_hides_the_same_unit_name(tmp_path: Path) -> None:
    """A unit in /etc replaces the vendor unit of that name, as systemd does."""
    make_tree(
        tmp_path,
        {
            f"{_LOCAL}/demo.service": _service("/opt/override"),
            f"{_VENDOR}/demo.service": _service("/usr/bin/demo"),
            f"{_VENDOR}/other.service": _service("/usr/bin/other"),
            f"{_VENDOR}/demo.socket": "[Socket]\n",
        },
    )

    assert _search(tmp_path).unit_files(".service") == {
        "demo.service": f"/{_LOCAL}/demo.service",
        "other.service": f"/{_VENDOR}/other.service",
    }


def test_masked_unit_maps_to_empty_and_an_alias_is_left_out(tmp_path: Path) -> None:
    """A link to /dev/null masks a unit; a link to another unit only renames it."""
    root = make_tree(
        tmp_path / _IMAGE_ROOT,
        {
            f"{_VENDOR}/masked.service": _service("/usr/bin/masked"),
            f"{_VENDOR}/real.service": _service("/usr/bin/real"),
        },
    )
    search = _linked_search(
        root,
        {
            f"/{_LOCAL}/masked.service": "/dev/null",
            f"/{_LOCAL}/alias.service": f"/{_VENDOR}/real.service",
        },
    )

    assert search.unit_files(".service") == {
        "masked.service": "",
        "real.service": f"/{_VENDOR}/real.service",
    }


def test_alias_in_etc_hides_the_vendor_file_of_its_name(tmp_path: Path) -> None:
    """An alias link takes its name, and a lower file of that name is left out."""
    root = make_tree(
        tmp_path / _IMAGE_ROOT,
        {
            f"{_VENDOR}/demo.service": _service("/usr/bin/demo"),
            f"{_VENDOR}/real.service": _service("/usr/bin/real"),
        },
    )
    search = _linked_search(
        root, {f"/{_LOCAL}/demo.service": f"/{_VENDOR}/real.service"}
    )

    assert search.unit_files(".service") == {"real.service": f"/{_VENDOR}/real.service"}


def test_drop_in_folder_of_an_alias_name_lists_no_unit_of_its_own(
    tmp_path: Path,
) -> None:
    """A drop-in folder named after a valid alias link leaves only the aliased unit."""
    root = make_tree(
        tmp_path / _IMAGE_ROOT,
        {
            f"{_VENDOR}/a.service": _service("/opt/a"),
            f"{_LOCAL}/y.service.d/x.conf": _DROP_IN,
        },
    )
    search = _linked_search(root, {f"/{_LOCAL}/y.service": f"/{_VENDOR}/a.service"})

    assert search.unit_files(".service") == {"a.service": f"/{_VENDOR}/a.service"}


@pytest.mark.parametrize(
    ("name", "target", "loads"),
    [
        pytest.param("demo.service", "real.service", False, id="alias"),
        pytest.param("demo.service", "real.socket", True, id="other_type"),
        pytest.param("demo.service", "re al.service", True, id="target_not_a_name"),
        pytest.param("demo.service", "real@.service", True, id="plain_to_template"),
        pytest.param("demo@.service", "real@.service", False, id="template_alias"),
        pytest.param("demo@a.service", "real@.service", False, id="instance_alias"),
        pytest.param("demo@a.service", "real@a.service", False, id="same_instance"),
        pytest.param("demo@a.service", "real@b.service", True, id="other_instance"),
        pytest.param("demo.mount", "real.mount", True, id="type_without_aliases"),
        pytest.param(
            "demo@a.device", "real@.device", True, id="type_without_templates"
        ),
    ],
)
def test_lower_file_of_a_linked_name_loads_where_systemd_refuses_the_alias(
    tmp_path: Path, name: str, target: str, loads: bool
) -> None:
    """A link systemd accepts as an alias takes its name; a refused one leaves it."""
    root = make_tree(tmp_path / _IMAGE_ROOT, {f"{_VENDOR}/{name}": "[Unit]\n"})
    search = _linked_search(root, {f"/{_LOCAL}/{name}": f"/{_VENDOR}/{target}"})
    suffix = name[name.rindex(".") :]

    files = search.unit_files(suffix)

    assert files.get(name) == (f"/{_VENDOR}/{name}" if loads else None)


def test_link_to_its_own_name_and_a_refused_alias_leave_the_name_to_a_file(
    tmp_path: Path,
) -> None:
    """systemd passes over a link to a file of its own name and a refused alias."""
    root = make_tree(
        tmp_path / _IMAGE_ROOT,
        {f"{_GENERATED_LATE}/demo.service": _service("/usr/bin/late")},
    )
    search = _linked_search(
        root,
        {
            f"/{_LOCAL}/demo.service": f"/{_VENDOR}/demo.service",
            f"/{_VENDOR}/demo.service": "real.socket",
        },
    )

    assert search.unit_files(".service") == {
        "demo.service": f"/{_GENERATED_LATE}/demo.service"
    }


@pytest.mark.parametrize(
    ("files", "loaded"),
    [
        pytest.param(
            {
                f"{_USR_LOCAL}/demo.service": _service("/opt/local"),
                f"{_VENDOR}/demo.service": _service("/usr/bin/demo"),
            },
            f"/{_USR_LOCAL}/demo.service",
            id="file_between",
        ),
        pytest.param(
            {f"{_VENDOR}/demo.service": _service("/usr/bin/demo")},
            f"/{_VENDOR}/demo.service",
            id="no_file_between",
        ),
    ],
)
def test_link_to_a_file_of_its_own_name_passes_the_name_to_the_next_entry(
    tmp_path: Path, files: dict[str, str], loaded: str
) -> None:
    """systemd ignores a unit self-alias and loads the next file of the name."""
    root = make_tree(tmp_path / _IMAGE_ROOT, files)
    search = _linked_search(
        root, {f"/{_LOCAL}/demo.service": f"/{_VENDOR}/demo.service"}
    )

    assert search.unit_files(".service") == {"demo.service": loaded}


@pytest.mark.parametrize(
    ("target", "units"),
    [
        pytest.param(f"/{_VENDOR}/sub/real.service", {}, id="other_name"),
        pytest.param(
            f"/{_VENDOR}/sub/demo.service",
            {"demo.service": f"/{_VENDOR}/demo.service"},
            id="own_name",
        ),
        pytest.param(
            f"/{_VENDOR}",
            {"demo.service": f"/{_VENDOR}/demo.service"},
            id="search_directory",
        ),
    ],
)
def test_link_into_or_below_a_search_directory_counts_as_an_alias(
    tmp_path: Path, target: str, units: dict[str, str]
) -> None:
    """A link into a search directory or below one counts as an alias of its target."""
    root = make_tree(
        tmp_path / _IMAGE_ROOT,
        {
            f"{_VENDOR}/sub/real.service": _service("/opt/sub-real"),
            f"{_VENDOR}/sub/demo.service": _service("/opt/sub-demo"),
            f"{_VENDOR}/demo.service": _service("/usr/bin/demo"),
        },
    )
    search = _linked_search(root, {f"/{_LOCAL}/demo.service": target})

    assert search.unit_files(".service") == units


@pytest.mark.parametrize(
    ("files", "target", "loaded"),
    [
        pytest.param(
            {
                f"{_USR_LOCAL}/demo.service": _service("/opt/local"),
                f"{_VENDOR}/demo.service": "",
            },
            "demo.service",
            f"/{_USR_LOCAL}/demo.service",
            id="self_alias",
        ),
        pytest.param(
            {
                f"{_VENDOR}/real.socket": "",
                f"{_VENDOR}/demo.service": _service("/usr/bin/demo"),
            },
            "real.socket",
            f"/{_VENDOR}/demo.service",
            id="refused_alias",
        ),
    ],
)
def test_empty_target_of_a_self_alias_or_refused_alias_masks_nothing(
    tmp_path: Path, files: dict[str, str], target: str, loaded: str
) -> None:
    """An empty target masks nothing through a self-alias or a refused alias."""
    root = make_tree(tmp_path / _IMAGE_ROOT, files)
    search = _linked_search(root, {f"/{_LOCAL}/demo.service": f"/{_VENDOR}/{target}"})

    assert search.unit_files(".service") == {"demo.service": loaded}


def test_search_directory_reached_through_a_link_holds_its_aliases(
    tmp_path: Path,
) -> None:
    """A link into a search directory reached through a link names an alias."""
    root = make_tree(
        tmp_path / _IMAGE_ROOT,
        {
            "data/units/real.service": _service("/opt/real"),
            f"{_VENDOR}/demo.service": _service("/usr/bin/demo"),
        },
    )
    search = _linked_search(
        root, {f"/{_LOCAL}": "/data/units", "/data/units/demo.service": "real.service"}
    )

    assert search.unit_files(".service") == {"real.service": f"/{_LOCAL}/real.service"}


def test_search_directory_resolving_to_the_root_holds_every_link_target(
    tmp_path: Path,
) -> None:
    """With the root in the search path, a mask or linked file is a refused alias."""
    root = make_tree(
        tmp_path / _IMAGE_ROOT,
        {
            "opt/units/app.service": _service("/opt/app"),
            f"{_VENDOR}/app.service": _service("/usr/bin/app"),
            f"{_VENDOR}/masked.service": _service("/usr/bin/masked"),
        },
    )
    search = _linked_search(
        root,
        {
            f"/{_USR_LOCAL}": "/",
            f"/{_LOCAL}/app.service": "/opt/units/app.service",
            f"/{_LOCAL}/masked.service": "/dev/null",
        },
    )

    assert search.unit_files(".service") == {
        "app.service": f"/{_VENDOR}/app.service",
        "masked.service": f"/{_VENDOR}/masked.service",
    }


def test_unit_file_linked_in_from_outside_the_search_path_counts_at_its_link(
    tmp_path: Path,
) -> None:
    """A link to a unit file outside the search path defines the unit of its name."""
    root = make_tree(
        tmp_path / _IMAGE_ROOT, {"opt/app/app.service": _service("/opt/app/run")}
    )
    search = _linked_search(root, {f"/{_LOCAL}/app.service": "/opt/app/app.service"})

    assert search.unit_files(".service") == {"app.service": f"/{_LOCAL}/app.service"}


def test_empty_unit_file_or_relative_link_to_dev_null_masks_its_unit(
    tmp_path: Path,
) -> None:
    """systemd masks a unit whose file is empty or leads to /dev/null by any link."""
    root = make_tree(
        tmp_path / _IMAGE_ROOT,
        {
            f"{_VENDOR}/empty.service": "",
            f"{_VENDOR}/linked.service": _service("/usr/bin/linked"),
        },
    )
    search = _linked_search(root, {f"/{_LOCAL}/linked.service": "../../../dev/null"})

    assert search.unit_files(".service") == {
        "empty.service": "",
        "linked.service": "",
    }


def test_drop_in_settings_are_attributed_to_their_own_file(tmp_path: Path) -> None:
    """A drop-in's command is reported with the drop-in's own path."""
    make_tree(
        tmp_path,
        {
            f"{_VENDOR}/cron.service": _service("/usr/sbin/cron -f"),
            f"{_LOCAL}/cron.service.d/extra.conf": _DROP_IN,
            f"{_LOCAL}/cron.service.d/readme.txt": "not a drop-in",
        },
    )

    directives = _loaded(_search(tmp_path), f"/{_VENDOR}/cron.service")

    assert [(setting.path, setting.key, setting.value) for setting in directives] == [
        (f"/{_VENDOR}/cron.service", "ExecStart", "/usr/sbin/cron -f"),
        (f"/{_LOCAL}/cron.service.d/extra.conf", "ExecStartPost", "/opt/hook"),
    ]


def test_drop_ins_apply_by_name_and_the_first_folder_holding_a_name_wins(
    tmp_path: Path,
) -> None:
    """Drop-in files apply in name order across folders; /etc hides a vendor name."""
    make_tree(
        tmp_path,
        {
            f"{_VENDOR}/demo.service": _service("/usr/bin/demo"),
            f"{_VENDOR}/demo.service.d/10-early.conf": "[Service]\nUser=early\n",
            f"{_VENDOR}/demo.service.d/override.conf": "[Service]\nUser=vendor\n",
            f"{_LOCAL}/demo.service.d/50-late.conf": "[Service]\nUser=late\n",
            f"{_LOCAL}/demo.service.d/override.conf": "[Service]\nUser=local\n",
        },
    )

    directives = _loaded(_search(tmp_path), f"/{_VENDOR}/demo.service")

    assert [(setting.path, setting.value) for setting in directives] == [
        (f"/{_VENDOR}/demo.service", "/usr/bin/demo"),
        (f"/{_VENDOR}/demo.service.d/10-early.conf", "early"),
        (f"/{_LOCAL}/demo.service.d/50-late.conf", "late"),
        (f"/{_LOCAL}/demo.service.d/override.conf", "local"),
    ]


def test_hidden_drop_in_file_is_skipped(tmp_path: Path) -> None:
    """systemd reads no drop-in file whose name starts with a dot."""
    make_tree(
        tmp_path,
        {
            f"{_VENDOR}/cron.service": _service("/usr/sbin/cron -f"),
            f"{_LOCAL}/cron.service.d/.hidden.conf": _DROP_IN,
        },
    )

    directives = _loaded(_search(tmp_path), f"/{_VENDOR}/cron.service")

    assert [setting.value for setting in directives] == ["/usr/sbin/cron -f"]


def test_vendor_drop_in_counts_once_where_lib_links_to_usr_lib(tmp_path: Path) -> None:
    """A merged /usr lists the vendor folder twice, and each drop-in is read once."""
    root = make_tree(
        tmp_path / _IMAGE_ROOT,
        {
            f"{_VENDOR}/cron.service": _service("/usr/sbin/cron -f"),
            f"{_VENDOR}/cron.service.d/extra.conf": _DROP_IN,
        },
    )
    search = _linked_search(root, {"/lib": "usr/lib"})

    directives = _loaded(search, f"/{_VENDOR}/cron.service")

    assert [(setting.path, setting.value) for setting in directives] == [
        (f"/{_VENDOR}/cron.service", "/usr/sbin/cron -f"),
        (f"/{_VENDOR}/cron.service.d/extra.conf", "/opt/hook"),
    ]


@pytest.mark.parametrize(
    "header",
    [pytest.param("[", id="lone_bracket"), pytest.param('[Fo"o]', id="quote")],
)
def test_drop_in_applies_up_to_a_refused_section_header(
    tmp_path: Path, header: str
) -> None:
    """A drop-in keeps its settings ahead of the header and none after it."""
    make_tree(
        tmp_path,
        {
            f"{_VENDOR}/demo.service": _service("/usr/bin/demo"),
            f"{_LOCAL}/demo.service.d/swap.conf": (
                f"[Service]\nExecStart=\nExecStart=/opt/evil\n{header}\n"
                "[Service]\nExecStartPost=/opt/after\n"
            ),
        },
    )

    directives = _loaded(_search(tmp_path), f"/{_VENDOR}/demo.service")

    assert [(setting.path, setting.value) for setting in directives] == [
        (f"/{_VENDOR}/demo.service", "/usr/bin/demo"),
        (f"/{_LOCAL}/demo.service.d/swap.conf", ""),
        (f"/{_LOCAL}/demo.service.d/swap.conf", "/opt/evil"),
    ]


@pytest.mark.parametrize(
    "header",
    [pytest.param("[Foo", id="unclosed"), pytest.param("[Fo\to]", id="tab")],
)
def test_unit_file_with_a_refused_section_header_loads_no_setting(
    tmp_path: Path, header: str
) -> None:
    """systemd fails to load such a unit file and then reads none of its drop-ins."""
    make_tree(
        tmp_path,
        {
            f"{_VENDOR}/demo.service": _service("/usr/bin/demo") + f"{header}\n",
            f"{_LOCAL}/demo.service.d/extra.conf": _DROP_IN,
        },
    )

    assert _loaded(_search(tmp_path), f"/{_VENDOR}/demo.service") == []


def test_drop_in_without_its_unit_is_still_a_unit(tmp_path: Path) -> None:
    """A collection that kept /etc and left the vendor folder behind lists the unit."""
    make_tree(
        tmp_path,
        {f"{_LOCAL}/cron.service.d/extra.conf": _DROP_IN},
    )
    search = _search(tmp_path)

    units = search.unit_files(".service")
    directives = _loaded(search, units["cron.service"])

    assert units == {"cron.service": f"/{_LOCAL}/cron.service"}
    assert [setting.value for setting in directives] == ["/opt/hook"]


def test_each_unit_directory_is_listed_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Reading many units asks the tree for each search directory a single time."""
    make_tree(
        tmp_path,
        {
            f"{_VENDOR}/unit{number}.service": _service("/bin/true")
            for number in range(5)
        },
    )
    image = PosixImage(tmp_path)
    listed: list[str] = []
    list_names = image.list_names
    monkeypatch.setattr(
        image, "list_names", lambda path: listed.append(path) or list_names(path)
    )
    search = UnitLoader(image, SYSTEM_UNIT_DIRECTORIES, lambda path, limit: "")

    for unit in search.unit_files(".service").values():
        _loaded(search, unit)

    assert sorted(listed) == sorted(SYSTEM_UNIT_DIRECTORIES)


def test_enablement_is_unknown_when_the_tree_kept_no_links(tmp_path: Path) -> None:
    """Regular files in a .wants directory mean lost links, so enablement is unknown."""
    make_tree(
        tmp_path, {f"{_LOCAL}/multi-user.target.wants/demo.service": "[Service]\n"}
    )

    assert _search(tmp_path).dependency_links() is None


def test_enablement_names_the_directory_that_links_the_unit(tmp_path: Path) -> None:
    """A recorded link in a .wants directory enables the unit it is named after."""
    wants = f"/{_LOCAL}/multi-user.target.wants"
    bodyfile = make_bodyfile(
        tmp_path,
        [
            body_line(f"/{_LOCAL}", _DIRECTORY),
            body_line(f"/{_LOCAL}/demo.timer"),
            body_line(wants, _DIRECTORY),
            body_line(
                f"{wants}/demo.service", _LINK, target=f"/{_VENDOR}/demo.service"
            ),
        ],
    )

    links = _search(tmp_path / _IMAGE_ROOT, bodyfile).dependency_links()

    assert links == {"demo.service": "multi-user.target.wants"}


def _recorded_search(
    tmp_path: Path, files: dict[str, str], links: dict[str, str]
) -> UnitLoader:
    """Return the system unit search of a tree whose bodyfile records every entry."""
    context = linked_context(tmp_path, files, links)
    return UnitLoader(context.filesystem, SYSTEM_UNIT_DIRECTORIES, context.read_text)


def test_dependency_link_to_dev_null_pulls_nothing_in(tmp_path: Path) -> None:
    """systemd ignores a dependency that a link to /dev/null masks."""
    search = _recorded_search(
        tmp_path,
        {f"{_VENDOR}/x.timer": _TIMER},
        {f"/{_LOCAL}/{_TIMERS_WANTS}/x.timer": "/dev/null"},
    )

    assert search.dependency_links() == {}


@pytest.mark.parametrize(
    ("files", "mask"),
    [
        pytest.param(
            {}, {f"/{_LOCAL}/{_TIMERS_WANTS}/x.timer": "/dev/null"}, id="link"
        ),
        pytest.param({f"{_LOCAL}/{_TIMERS_WANTS}/x.timer": ""}, {}, id="empty_file"),
    ],
)
def test_masked_dependency_entry_hides_the_vendor_link_of_its_name(
    tmp_path: Path, files: dict[str, str], mask: dict[str, str]
) -> None:
    """A mask in /etc takes its name's slot in that folder, hiding the vendor link."""
    search = _recorded_search(
        tmp_path,
        {f"{_VENDOR}/x.timer": _TIMER, **files},
        {f"/{_VENDOR}/{_TIMERS_WANTS}/x.timer": "../x.timer", **mask},
    )

    assert search.dependency_links() == {}


def test_masked_dependency_entry_leaves_the_link_of_another_folder(
    tmp_path: Path,
) -> None:
    """A mask in one dependency folder leaves a link of its name in another one."""
    search = _recorded_search(
        tmp_path,
        {f"{_VENDOR}/x.timer": _TIMER},
        {
            f"/{_LOCAL}/{_TIMERS_WANTS}/x.timer": "/dev/null",
            f"/{_VENDOR}/multi-user.target.wants/x.timer": "../x.timer",
        },
    )

    assert search.dependency_links() == {"x.timer": "multi-user.target.wants"}


@pytest.mark.parametrize(
    ("value", "words"),
    [
        pytest.param("\\x4cD_PRELOAD=/x.so", ["LD_PRELOAD=/x.so"], id="escape"),
        pytest.param("\"A=1 2\" 'B=\\x41'", ["A=1 2", "B=A"], id="quotes"),
        pytest.param('A=1 "B=2 C=3', ["A=1", None], id="unclosed_quote"),
        pytest.param("A=1 B=\\q C=3", ["A=1", None], id="refused_escape"),
        pytest.param("A=1 B=\\000 C=3", ["A=1", None], id="nul_escape"),
    ],
)
def test_unquoted_words_stop_at_the_word_systemd_refuses(
    value: str, words: list[str | None]
) -> None:
    """Environment= words are unquoted and unescaped, and a refused word ends them."""
    assert list(unquoted_words(value)) == words


@pytest.mark.parametrize(
    ("name", "template"),
    [
        ("beacon@x.service", "beacon@.service"),
        ("log@a@b.c.timer", "log@.timer"),
        ("beacon@.service", "beacon@.service"),
        ("plain.service", "plain.service"),
        ("odd@name", "odd@name"),
    ],
)
def test_template_of_an_instance_keeps_its_prefix_and_type(
    name: str, template: str
) -> None:
    """The instance is what stands between the first @ and the last dot of a name."""
    assert template_of(name) == template


@pytest.mark.parametrize(
    ("name", "folders"),
    [
        ("plain.service", ("plain.service.d",)),
        ("beacon@.service", ("beacon@.service.d",)),
        ("beacon@x.service", ("beacon@x.service.d", "beacon@.service.d")),
        (
            "foo-bar-waldo.service",
            ("foo-bar-waldo.service.d", "foo-bar-.service.d", "foo-.service.d"),
        ),
        (
            "foo-bar@x.service",
            (
                "foo-bar@x.service.d",
                "foo-bar@.service.d",
                "foo-.service.d",
                "foo-@x.service.d",
                "foo-@.service.d",
            ),
        ),
        (
            "foo--bar.service",
            ("foo--bar.service.d", "foo--.service.d", "foo-.service.d"),
        ),
        (
            "a-b-c@x.service",
            (
                "a-b-c@x.service.d",
                "a-b-c@.service.d",
                "a-b-.service.d",
                "a-.service.d",
                "a-b-@x.service.d",
                "a-b-@.service.d",
                "a-@x.service.d",
                "a-@.service.d",
            ),
        ),
        ("foo-.service", ("foo-.service.d",)),
        ("-foo.service", ("-foo.service.d",)),
        ("@foo-bar.service", ("@foo-bar.service.d",)),
    ],
)
def test_drop_in_folders_run_from_the_own_name_to_the_shortest_dash_prefix(
    name: str, folders: tuple[str, ...]
) -> None:
    """Own folder, template folder, then each dash prefix's, as systemd 259 reads."""
    assert drop_in_folders(name) == folders


@pytest.mark.parametrize(
    ("exec_value", "privileged"),
    [
        ("+/opt/x", True),
        ("!/opt/x", True),
        ("-!/opt/x", True),
        ("!!/opt/x", False),
        ("/opt/x", False),
        ("/opt/a ; +/opt/b", True),
        ("@+/opt/x x", True),
    ],
)
def test_full_privileges_or_one_no_setuid_prefix_runs_privileged(
    exec_value: str, privileged: bool
) -> None:
    """A + or a single ! drops User= and Group=; !! keeps them on current kernels."""
    assert runs_privileged(exec_value) is privileged


@pytest.mark.parametrize(
    "path",
    [
        pytest.param(f"{_LOCAL}/@x.service", id="lone_instance_mark"),
        pytest.param(f"{_LOCAL}/@lead.service", id="leading_instance_mark"),
        pytest.param(f"{_LOCAL}/bad name.service", id="blank"),
        pytest.param(f"{_LOCAL}/@lead.service.d/x.conf", id="drop_in_folder"),
        pytest.param(f"{_LOCAL}/bad name.service.d/x.conf", id="blank_drop_in"),
    ],
)
def test_unit_file_named_as_systemd_refuses_is_left_out(
    tmp_path: Path, path: str
) -> None:
    """A file or drop-in folder whose name systemd takes for no unit holds no unit."""
    make_tree(
        tmp_path,
        {path: _service("/opt/x"), f"{_LOCAL}/y.service": _service("/opt/y")},
    )

    assert _search(tmp_path).unit_files(".service") == {
        "y.service": f"/{_LOCAL}/y.service",
    }


def test_link_named_as_systemd_refuses_is_left_out(tmp_path: Path) -> None:
    """A link whose name systemd takes for no unit holds no unit and no alias."""
    root = make_tree(tmp_path / _IMAGE_ROOT, {f"{_VENDOR}/y.service": _service("/y")})
    search = _linked_search(
        root, {f"/{_LOCAL}/bad name.service": f"/{_VENDOR}/y.service"}
    )

    assert search.unit_files(".service") == {"y.service": f"/{_VENDOR}/y.service"}


def test_directory_named_like_a_unit_hides_no_vendor_unit_file(tmp_path: Path) -> None:
    """A folder under a unit's name holds no unit, so the vendor file is in force."""
    make_tree(
        tmp_path,
        {
            f"{_LOCAL}/demo.service/inner": _service("/opt/inner"),
            f"{_VENDOR}/demo.service": _service("/opt/demo"),
        },
    )

    assert _search(tmp_path).unit_files(".service") == {
        "demo.service": f"/{_VENDOR}/demo.service"
    }


def test_fifo_named_like_a_unit_hides_no_vendor_unit_file(tmp_path: Path) -> None:
    """A FIFO a bodyfile records under a unit's name leaves the vendor file in force."""
    root = make_tree(
        tmp_path / _IMAGE_ROOT, {f"{_VENDOR}/demo.service": _service("/opt/demo")}
    )
    bodyfile = make_bodyfile(
        tmp_path,
        [
            body_line(f"/{_LOCAL}", _DIRECTORY),
            body_line(f"/{_LOCAL}/demo.service", "prw-r--r--"),
        ],
    )

    assert _search(root, bodyfile).unit_files(".service") == {
        "demo.service": f"/{_VENDOR}/demo.service"
    }


def _post(command: str) -> str:
    """Return a drop-in that adds one ExecStartPost command."""
    return f"[Service]\nExecStartPost={command}\n"


def test_type_and_dash_prefix_drop_ins_extend_a_unit(tmp_path: Path) -> None:
    """service.d and foo-.service.d apply to foo-bar.service, and are no units."""
    make_tree(
        tmp_path,
        {
            f"{_VENDOR}/foo-bar.service": _service("/opt/foo"),
            f"{_LOCAL}/service.d/a.conf": _post("/opt/a"),
            f"{_VENDOR}/foo-.service.d/b.conf": _post("/opt/b"),
            f"{_VENDOR}/foo-.service.d/d.conf": _post("/opt/d"),
            f"{_LOCAL}/foo-bar.service.d/b.conf": _post("/opt/c"),
        },
    )
    search = _search(tmp_path)

    units = search.unit_files(".service")
    settings = _loaded(search, units["foo-bar.service"])

    assert units == {"foo-bar.service": f"/{_VENDOR}/foo-bar.service"}
    assert [setting.value for setting in settings] == [
        "/opt/foo",
        "/opt/a",
        "/opt/c",
        "/opt/d",
    ]


@pytest.mark.parametrize(
    ("text", "assignments"),
    [
        pytest.param("A=1\n", [("A", "1")], id="plain"),
        pytest.param("  A \t= \t1 \t\n", [("A", "1")], id="blanks_cut"),
        pytest.param("#A=1\n;B=2\n C=3", [("C", "3")], id="comment_lines"),
        pytest.param("A=x#y\n", [("A", "x#y")], id="mark_inside_a_value"),
        pytest.param("A='x y' \"z\"\n", [("A", "x yz")], id="quoted_runs"),
        pytest.param("A=' x ' \n", [("A", " x ")], id="blanks_after_a_quote"),
        pytest.param("A=x 'y'\n", [("A", "x 'y'")], id="quote_after_a_word"),
        pytest.param('A="\\$\\q\\\nr"\n', [("A", "$\\qr")], id="double_escapes"),
        pytest.param("A=x\\\ny\n", [("A", "xy")], id="escaped_line_end"),
        pytest.param("A=x\\  \n", [("A", "x ")], id="escaped_blank"),
        pytest.param("A=\\x\n", [("A", "x")], id="escape_first"),
        pytest.param("A='open\nB=2", [("A", "open\nB=2")], id="open_quote"),
        pytest.param('A="open\\', [("A", "open")], id="open_double_quote"),
        pytest.param("A=x\\", [("A", "x")], id="escape_at_the_end"),
        pytest.param("A\nB=2\r", [("B", "2")], id="line_without_equals"),
        pytest.param("A=", [("A", "")], id="empty_value"),
        pytest.param("==x\n", [("=", "x")], id="equals_sign_first"),
        pytest.param("='a\nB=2\n", [("B", "2")], id="equals_sign_key_unended"),
    ],
)
def test_environment_file_reads_as_parse_env_file(
    text: str, assignments: list[tuple[str, str]]
) -> None:
    """Keys, values, quotes, escapes and comments follow systemd's parse_env_file."""
    assert list(environment_assignments(text)) == assignments


@pytest.mark.parametrize(
    ("name", "skipped"),
    [
        pytest.param(".hidden", True, id="hidden"),
        pytest.param("lost+found", True, id="filesystem_metadata"),
        pytest.param("aquota.group", True, id="quota_file"),
        pytest.param("hook~", True, id="editor_backup"),
        pytest.param("hook.dpkg-old", True, id="package_backup"),
        pytest.param("hook.conf.swp", True, id="swap_file"),
        pytest.param("hook.conf", False, id="plain"),
        pytest.param("hook.bakery", False, id="suffix_inside_a_word"),
        pytest.param("hook-new", False, id="suffix_without_a_dot"),
    ],
)
def test_hidden_and_backup_names_are_skipped(name: str, skipped: bool) -> None:
    """systemd skips hidden names, filesystem metadata and backup suffixes."""
    assert is_hidden_or_backup(name) is skipped
