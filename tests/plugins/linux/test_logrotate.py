"""Tests for the logrotate script check (T1546)."""

from __future__ import annotations

import sys
import time
import tracemalloc
from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.linux.context import LinuxContext
from pyrsistencesniper.plugins.linux.T1546 import logrotate
from pyrsistencesniper.plugins.linux.T1546.logrotate import LogrotateScript

from .conftest import linux_context
from .trees import linked_context

_KEYWORDS = ("postrotate", "prerotate", "firstaction", "lastaction", "preremove")
_ONE_LINE_SCRIPT = "/var/log/x.log {\n  postrotate endscript\n}\n"
_LONG_BLANK_RUN = 100_000
_LONG_SPEC_OPENING_RUN = 1_000_000
_TIME_LIMIT_SECONDS = 5.0
_MEMORY_LIMIT_BYTES = 16 << 20
_MAX_FILE_BYTES = 1 << 20
_PATH_MAX = 4096
_LOGROTATE_MAX_INCLUDE_DEPTH = 16
_ACCOUNTS = {
    "etc/passwd": "root:x:0:0::/root:/bin/sh\n",
    "etc/group": "broken\nroot:x:0:\nbad:x:zz:\n",
}


def _stanza(command: str) -> str:
    """Return a log stanza whose postrotate script runs the given command."""
    return f"/var/log/app.log {{\n  postrotate\n    {command}\n  endscript\n}}\n"


def _named(names: tuple[str, ...]) -> dict[str, str]:
    """Return files of /etc/logrotate.d whose script runs a command named like them."""
    return {f"etc/logrotate.d/{name}": _stanza(f"/opt/{name}") for name in names}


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


def _with_main_bytes(
    tmp_path: Path, config: bytes, files: dict[str, str]
) -> LinuxContext:
    """Build a tree whose /etc/logrotate.conf holds the given bytes as they are."""
    context = linux_context(tmp_path, files)
    (tmp_path / "image" / "etc" / "logrotate.conf").write_bytes(config)
    return context


def test_script_lines_are_rows_labelled_with_their_keyword(tmp_path: Path) -> None:
    """Each line between a script keyword and endscript is a row under that keyword."""
    config = (
        "/var/log/app.log {\n"
        "    firstaction\n"
        "        /opt/first\n"
        "    endscript\n"
        "    prerotate\n"
        "        /opt/pre\n"
        "    endscript\n"
        "    postrotate\n"
        "        /opt/post\n"
        "    endscript\n"
        "    lastaction\n"
        "        /opt/last\n"
        "    endscript\n"
        "    preremove\n"
        "        /opt/remove\n"
        "    endscript\n"
        "}\n"
    )
    context = linux_context(tmp_path, {"etc/logrotate.conf": config})

    findings = LogrotateScript(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/logrotate.conf [firstaction]", "/opt/first"),
        ("/etc/logrotate.conf [prerotate]", "/opt/pre"),
        ("/etc/logrotate.conf [postrotate]", "/opt/post"),
        ("/etc/logrotate.conf [lastaction]", "/opt/last"),
        ("/etc/logrotate.conf [preremove]", "/opt/remove"),
    ]
    assert all(f.access_gained is AccessLevel.ROOT for f in findings)


def test_shell_structure_words_and_comments_yield_nothing(tmp_path: Path) -> None:
    """Words such as then, fi and done run nothing, and a comment line is skipped."""
    config = (
        "/var/log/app.log {\n"
        "    postrotate\n"
        "        # reload every instance\n"
        "        for unit in a b\n"
        "        do\n"
        "            if [ -x /opt/implant ]\n"
        "            then\n"
        '                /opt/implant "$unit"\n'
        "            else\n"
        "                /opt/fallback\n"
        "            fi\n"
        "        done\n"
        "    endscript\n"
        "}\n"
    )
    context = linux_context(tmp_path, {"etc/logrotate.conf": config})

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == [
        "for unit in a b",
        "if [ -x /opt/implant ]",
        '/opt/implant "$unit"',
        "/opt/fallback",
    ]


def test_text_outside_a_script_yields_nothing(tmp_path: Path) -> None:
    """A stanza that holds settings and no script yields no finding."""
    config = "/var/log/app.log {\n    weekly\n    rotate 4\n    compress\n}\n"
    context = linux_context(tmp_path, {"etc/logrotate.conf": config})

    assert LogrotateScript(context).run() == []


def test_include_line_is_followed_to_a_directory_and_a_file(tmp_path: Path) -> None:
    """An include line of the main file names a directory or a file that is read."""
    context = linux_context(
        tmp_path,
        {
            "etc/logrotate.conf": (
                "weekly\ninclude /opt/rotate.d\ninclude /srv/app/rotate.conf\n"
            ),
            "opt/rotate.d/planted": _stanza("/opt/from-directory"),
            "srv/app/rotate.conf": _stanza("/opt/from-file"),
        },
    )

    findings = LogrotateScript(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/rotate.d/planted [postrotate]", "/opt/from-directory"),
        ("/srv/app/rotate.conf [postrotate]", "/opt/from-file"),
    ]


def test_default_directory_is_read_without_the_main_file(tmp_path: Path) -> None:
    """A tree that lacks /etc/logrotate.conf still has /etc/logrotate.d read."""
    context = linux_context(
        tmp_path, {"etc/logrotate.d/nginx": _stanza("/opt/implant")}
    )

    findings = LogrotateScript(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/logrotate.d/nginx [postrotate]", "/opt/implant")
    ]


def test_default_directory_is_left_out_when_another_is_included(tmp_path: Path) -> None:
    """A main file that includes another directory leaves /etc/logrotate.d unread."""
    context = linux_context(
        tmp_path,
        {
            "etc/logrotate.conf": "include /opt/rotate.d\n",
            "etc/logrotate.d/unlisted": _stanza("/opt/unlisted"),
        },
    )

    assert LogrotateScript(context).run() == []


def test_names_with_a_skipped_ending_are_left_out(tmp_path: Path) -> None:
    """logrotate skips package and editor leftovers such as .dpkg-old and ~ names."""
    context = linux_context(
        tmp_path,
        {
            "etc/logrotate.d/apt": _stanza("/opt/kept"),
            "etc/logrotate.d/apt.dpkg-old": _stanza("/opt/old"),
            "etc/logrotate.d/apt~": _stanza("/opt/backup"),
        },
    )

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/kept"]


def test_file_padded_past_the_size_limit_is_recorded_as_lost(tmp_path: Path) -> None:
    """A file padded past the limit yields no finding and is named in the ledger."""
    padded = _stanza("/opt/implant") + "#" * _MAX_FILE_BYTES
    context = linux_context(tmp_path, {"etc/logrotate.d/nginx": padded})

    assert LogrotateScript(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "logrotate_script",
        "/etc/logrotate.d/nginx",
    )
    assert f"exceeds {_MAX_FILE_BYTES} bytes" in failure.error


def test_host_without_logrotate_yields_no_findings(tmp_path: Path) -> None:
    """A host without logrotate configuration yields no findings."""
    assert LogrotateScript(linux_context(tmp_path, {})).run() == []


def test_include_inside_an_included_file_is_followed(tmp_path: Path) -> None:
    """An included file may include further ones, and their scripts are reported too."""
    context = linux_context(
        tmp_path,
        {
            "etc/logrotate.conf": "include /etc/logrotate.d\n",
            "etc/logrotate.d/nested": "include /opt/more\n" + _stanza("/opt/first"),
            "opt/more/hidden": _stanza("/opt/second"),
        },
    )

    findings = LogrotateScript(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/logrotate.d/nested [postrotate]", "/opt/first"),
        ("/opt/more/hidden [postrotate]", "/opt/second"),
    ]


def test_files_that_include_each_other_give_each_line_one_row(tmp_path: Path) -> None:
    """Two files that include each other are read down the nesting, each line once."""
    context = linux_context(
        tmp_path,
        {
            "etc/logrotate.conf": "include /opt/a.conf\n" + _stanza("/opt/main"),
            "opt/a.conf": "include /etc/logrotate.conf\n" + _stanza("/opt/a"),
        },
    )

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/main", "/opt/a"]


def test_main_file_without_an_include_leaves_the_directory_unread(
    tmp_path: Path,
) -> None:
    """logrotate reads /etc/logrotate.d only where the main file includes it."""
    context = linux_context(
        tmp_path,
        {
            "etc/logrotate.conf": _stanza("/opt/main"),
            "etc/logrotate.d/unlisted": _stanza("/opt/unlisted"),
        },
    )

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/main"]


@pytest.mark.parametrize(
    "config",
    [
        pytest.param("include rotate.d\n", id="alone"),
        pytest.param(
            "include /etc/logrotate.d\ninclude rotate.d\n", id="behind_a_listing"
        ),
    ],
)
def test_include_with_a_relative_path_is_left_unread(
    tmp_path: Path, config: str
) -> None:
    """A relative include path of the main file, read from no listing, is unread."""
    context = linux_context(
        tmp_path,
        {
            "etc/logrotate.conf": config,
            "etc/logrotate.d/rotate.d/planted": _stanza("/opt/relative"),
            "rotate.d/planted": _stanza("/opt/relative"),
        },
    )

    assert LogrotateScript(context).run() == []


def test_relative_include_in_a_listed_file_is_read_from_its_directory(
    tmp_path: Path,
) -> None:
    """logrotate reads a directory's files from within it, so a taboo name is read."""
    context = linux_context(
        tmp_path,
        {
            "etc/logrotate.conf": "include /etc/logrotate.d\n",
            "etc/logrotate.d/a": "include b.disabled\n",
            "etc/logrotate.d/b.disabled": _stanza("/opt/hidden"),
        },
    )

    findings = LogrotateScript(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/logrotate.d/b.disabled [postrotate]", "/opt/hidden")
    ]


@pytest.mark.parametrize(
    ("includes", "planted"),
    [
        pytest.param(
            {"etc/logrotate.d/a": "include ../hidden.conf\n"},
            "etc/hidden.conf",
            id="parent_directory",
        ),
        pytest.param(
            {"etc/logrotate.d/a": "include sub\n"},
            "etc/logrotate.d/sub/x",
            id="directory_below",
        ),
        pytest.param(
            {
                "etc/logrotate.d/a": "include /opt/f.conf\n",
                "opt/f.conf": "include g.disabled\n",
                "opt/g.disabled": _stanza("/opt/outside"),
            },
            "etc/logrotate.d/g.disabled",
            id="file_included_by_full_path",
        ),
        pytest.param(
            {
                "etc/logrotate.d/a": "include /opt/e\ninclude z.disabled\n",
                "opt/e/x": "",
                "opt/e/z.disabled": _stanza("/opt/outside"),
            },
            "etc/logrotate.d/z.disabled",
            id="directory_left_again",
        ),
    ],
)
def test_relative_include_opens_from_the_directory_last_listed(
    tmp_path: Path, includes: dict[str, str], planted: str
) -> None:
    """A full path keeps the listed directory, and an inner listing gives it back."""
    files = {
        "etc/logrotate.conf": "include /etc/logrotate.d\n",
        **includes,
        planted: _stanza("/opt/hidden"),
    }
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/hidden"]


def test_includes_are_followed_to_logrotate_nesting_depth(tmp_path: Path) -> None:
    """A chain of includes is read down to a fixed depth and left alone below it."""
    files = {
        f"opt/chain/{depth}": f"include /opt/chain/{depth + 1}\n"
        + _stanza(f"/opt/level{depth}")
        for depth in range(1, _LOGROTATE_MAX_INCLUDE_DEPTH + 3)
    }
    files["etc/logrotate.conf"] = "include /opt/chain/1\n"
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == [
        f"/opt/level{depth}" for depth in range(1, _LOGROTATE_MAX_INCLUDE_DEPTH + 1)
    ]


def test_file_read_again_at_a_shallower_depth_follows_its_include(
    tmp_path: Path,
) -> None:
    """A file first met at the deepest nesting is read again where included higher."""
    files = {
        f"opt/chain/{depth}": f"include /opt/chain/{depth + 1}\n"
        for depth in range(1, _LOGROTATE_MAX_INCLUDE_DEPTH - 1)
    }
    files[f"opt/chain/{_LOGROTATE_MAX_INCLUDE_DEPTH - 1}"] = "include /opt/x.conf\n"
    files["opt/x.conf"] = "include /opt/evil.conf\n"
    files["opt/evil.conf"] = _stanza("/opt/evil")
    files["etc/logrotate.conf"] = "include /opt/chain/1\ninclude /opt/x.conf\n"
    context = linux_context(tmp_path, files)

    findings = LogrotateScript(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/evil.conf [postrotate]", "/opt/evil")
    ]


@pytest.mark.parametrize(
    "opening",
    [
        pytest.param("/var/log/app.log {\n  postrotate # reload\n", id="comment"),
        pytest.param("/var/log/app.log { postrotate\n", id="behind_the_brace"),
        pytest.param("/var/log/app.log {postrotate\n", id="against_the_brace"),
        pytest.param(
            "/var/log/app.log\n{\n  sharedscripts postrotate\n", id="behind_a_flag"
        ),
        pytest.param(
            "/var/log/app.log {\n  missingok compress=postrotate\n", id="two_flags"
        ),
    ],
)
def test_script_keyword_is_read_wherever_a_directive_may_start(
    tmp_path: Path, opening: str
) -> None:
    """A script opens at a line start, behind the opening brace or behind a flag."""
    config = opening + "    /opt/implant\n  endscript\n}\n"
    context = linux_context(tmp_path, {"etc/logrotate.conf": config})

    findings = LogrotateScript(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/logrotate.conf [postrotate]", "/opt/implant")
    ]


def test_text_behind_the_keyword_on_its_line_is_script_text(tmp_path: Path) -> None:
    """What follows a script keyword on its own line is the first script line."""
    config = (
        "/var/log/app.log {\n  postrotate /opt/first\n    /opt/second\n  endscript\n}\n"
    )
    context = linux_context(tmp_path, {"etc/logrotate.conf": config})

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/first", "/opt/second"]


@pytest.mark.parametrize(
    "ending",
    [
        pytest.param("  endscript # done\n  rotate 4\n  weekly\n}\n", id="comment"),
        pytest.param("  endscript }\n", id="closing_brace"),
        pytest.param("  endscript2\n  rotate 4\n}\n", id="digit"),
        pytest.param("\tendscript;rotate 4\n}\n", id="directive"),
    ],
)
def test_script_ends_at_endscript_whatever_follows_it(
    tmp_path: Path, ending: str
) -> None:
    """The text behind the word endscript and the lines below are settings again."""
    config = (
        "/var/log/app.log {\n  postrotate\n    /opt/implant\n"
        + ending
        + "/var/log/b.log {\n  rotate 7\n}\n"
    )
    context = linux_context(tmp_path, {"etc/logrotate.conf": config})

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/implant"]


def test_line_that_starts_with_another_word_stays_in_the_script(tmp_path: Path) -> None:
    """A script runs on until a line whose first word is endscript and nothing more."""
    config = (
        "/var/log/app.log {\n  postrotate\n    endscripts\n    x endscript\n"
        "    /endscript\n  endscript\n}\n"
    )
    context = linux_context(tmp_path, {"etc/logrotate.conf": config})

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["endscripts", "x endscript", "/endscript"]


def test_script_without_an_endscript_yields_nothing(tmp_path: Path) -> None:
    """logrotate refuses a script left open, and the scripts above it stay in force."""
    config = _stanza("/opt/kept") + "/var/log/b.log {\n  postrotate\n    /opt/open\n}\n"
    context = linux_context(tmp_path, {"etc/logrotate.conf": config})

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/kept"]


@pytest.mark.parametrize(
    "block",
    [
        pytest.param("  mail postrotate\n", id="keyword_as_the_argument_of_a_word"),
        pytest.param("    /usr/bin/true\n", id="path_at_a_line_start"),
    ],
)
def test_block_without_a_script_leaves_the_lines_below_read(
    tmp_path: Path, block: str
) -> None:
    """A block that opens no script ends at its brace, and the include below counts."""
    config = "/var/log/app.log {\n" + block + "}\ninclude /opt/rotate.d\n"
    context = linux_context(
        tmp_path,
        {
            "etc/logrotate.conf": config,
            "opt/rotate.d/planted": _stanza("/opt/planted"),
        },
    )

    findings = LogrotateScript(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/rotate.d/planted [postrotate]", "/opt/planted")
    ]


def test_include_inside_a_script_is_a_script_line(tmp_path: Path) -> None:
    """An include line between a script keyword and endscript is shell text."""
    context = linux_context(
        tmp_path,
        {
            "etc/logrotate.conf": _stanza("include /opt/rotate.d"),
            "opt/rotate.d/planted": _stanza("/opt/planted"),
        },
    )

    findings = LogrotateScript(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/logrotate.conf [postrotate]", "include /opt/rotate.d")
    ]


@pytest.mark.parametrize(
    "line",
    [
        pytest.param("include = /opt/rotate.d", id="equals_sign_between_blanks"),
        pytest.param("include=/opt/rotate.d", id="equals_sign"),
        pytest.param("include\t/opt/rotate.d \t", id="tab_and_trailing_blanks"),
        pytest.param("include /opt/rotate.d\r", id="carriage_return"),
        pytest.param("missingok include /opt/rotate.d", id="behind_a_flag"),
    ],
)
def test_include_line_is_followed_in_each_spelling_logrotate_reads(
    tmp_path: Path, line: str
) -> None:
    """An equals sign, blanks around the path and a flag in front keep an include."""
    context = linux_context(
        tmp_path,
        {
            "etc/logrotate.conf": line + "\n",
            "opt/rotate.d/planted": _stanza("/opt/planted"),
        },
    )

    findings = LogrotateScript(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/rotate.d/planted [postrotate]", "/opt/planted")
    ]


def test_include_under_the_home_prefix_is_read_from_the_superuser_home(
    tmp_path: Path,
) -> None:
    """From 3.18 on ~/ in an include line stands for the passwd home of user ID 0."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": "admin:x:0:0::/srv/admin:/bin/sh\n",
            "etc/logrotate.conf": "include ~/rotate.d\n",
            "srv/admin/rotate.d/planted": _stanza("/opt/planted"),
        },
    )

    findings = LogrotateScript(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/srv/admin/rotate.d/planted [postrotate]", "/opt/planted")
    ]


@pytest.mark.parametrize(
    ("accounts", "line", "planted"),
    [
        pytest.param(
            "root:x:0:0::/root:/bin/sh\n",
            "include ~rotate.d",
            "root/rotate.d/planted",
            id="no_slash",
        ),
        pytest.param(
            "alice:x:1000:1000::/home/alice:/bin/sh\n",
            "include ~/rotate.d",
            "home/alice/rotate.d/planted",
            id="no_superuser",
        ),
    ],
)
def test_home_prefix_without_a_home_to_stand_for_is_left_unread(
    tmp_path: Path, accounts: str, line: str, planted: str
) -> None:
    """A ~ without a slash, or ~/ on a host without user ID 0, names no home."""
    context = linux_context(
        tmp_path,
        {
            "etc/passwd": accounts,
            "etc/logrotate.conf": line + "\n",
            planted: _stanza("/opt/planted"),
        },
    )

    assert LogrotateScript(context).run() == []


@pytest.mark.parametrize("line", [b"include /opt/a\x00b", b"include /opt/a\x00"])
def test_include_path_ends_at_its_first_nul_byte(tmp_path: Path, line: bytes) -> None:
    """logrotate copies the argument as a C string, which ends at a NUL byte."""
    context = _with_main_bytes(tmp_path, line + b"\n", {"opt/a": _stanza("/opt/a")})

    findings = LogrotateScript(context).run()

    assert [(f.path, f.value) for f in findings] == [("/opt/a [postrotate]", "/opt/a")]


def test_taboo_ending_ends_at_its_first_nul_byte(tmp_path: Path) -> None:
    """A tabooext argument cut at a NUL byte skips the names of the ending before it."""
    config = b"tabooext .x\x00y\ninclude /etc/logrotate.d\n"
    context = _with_main_bytes(tmp_path, config, _named(("k.x", "k~")))

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/k~"]


def test_include_path_empty_before_its_nul_byte_is_left_unread(tmp_path: Path) -> None:
    """An include argument that a NUL byte leaves empty names nothing to read."""
    context = linux_context(
        tmp_path,
        {
            "etc/logrotate.conf": "include /etc/logrotate.d\n",
            "etc/logrotate.d/a": "include \x00a\ninclude b.disabled\n",
            "etc/logrotate.d/b.disabled": _stanza("/opt/after"),
        },
    )

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/after"]


@pytest.mark.skipif(
    sys.platform == "darwin", reason="APFS takes file names in UTF-8 alone"
)
def test_include_path_with_an_undecodable_byte_is_followed(tmp_path: Path) -> None:
    """logrotate opens an include path as it is, a byte UTF-8 leaves undecoded too."""
    context = _with_main_bytes(
        tmp_path,
        b"include /opt/\xff.d\n",
        {"opt/\udcff.d/planted": _stanza("/opt/planted")},
    )

    findings = LogrotateScript(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/\udcff.d/planted [postrotate]", "/opt/planted")
    ]


def test_hidden_name_with_a_skipped_ending_is_read(tmp_path: Path) -> None:
    """A skipped ending leaves out visible names, and a name behind a period is read."""
    context = linux_context(tmp_path, _named((".apt.disabled", ".cache~", "apt~")))

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/.apt.disabled", "/opt/.cache~"]


@pytest.mark.parametrize(
    "name",
    [
        "apt.bak",
        "apt.dpkg-bak",
        "apt.dpkg-del",
        "apt.dpkg-tmp",
        "apt.new",
        "apt.old",
        "apt.orig",
    ],
)
def test_ending_that_only_some_releases_skip_is_read(tmp_path: Path, name: str) -> None:
    """A name that an older or a newer logrotate release reads gets its rows."""
    context = linux_context(tmp_path, _named((name,)))

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == [f"/opt/{name}"]


def test_default_pattern_with_a_wildcard_skips_its_names(tmp_path: Path) -> None:
    """The default pattern for .rhn-cfg-tmp- names skips them whatever they end in."""
    context = linux_context(tmp_path, _named(("apt", "apt.rhn-cfg-tmp-1")))

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/apt"]


def test_tabooext_line_replaces_the_skipped_endings(tmp_path: Path) -> None:
    """After a tabooext line its endings are skipped and the default ones are read."""
    config = "tabooext .nothing\ninclude /etc/logrotate.d\n"
    names = ("apt.disabled", "apt.nothing", "apt~")
    context = linux_context(tmp_path, {"etc/logrotate.conf": config, **_named(names)})

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/apt.disabled", "/opt/apt~"]


def test_tabooext_line_with_a_plus_sign_adds_endings(tmp_path: Path) -> None:
    """A plus sign in front keeps the list, and commas or blanks part what is added."""
    config = "tabooext + .conf, .old\ninclude /etc/logrotate.d\n"
    names = ("apt", "apt.conf", "apt.old", "apt~")
    context = linux_context(tmp_path, {"etc/logrotate.conf": config, **_named(names)})

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/apt"]


def test_taboopat_line_names_whole_patterns(tmp_path: Path) -> None:
    """A pattern covers the whole name, and 3.8 reads a name it alone skips."""
    config = "taboopat + .cache* a?t ?hidden\ninclude /etc/logrotate.d\n"
    names = (".cache~", ".hidden", "apt", "apt-get")
    context = linux_context(tmp_path, {"etc/logrotate.conf": config, **_named(names)})

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/.hidden", "/opt/apt", "/opt/apt-get"]


def test_include_line_reads_by_the_list_in_force_when_it_is_reached(
    tmp_path: Path,
) -> None:
    """A list changed below an include, or by a file it reads, counts for later ones."""
    context = linux_context(
        tmp_path,
        {
            "etc/logrotate.conf": "include /opt/first\ninclude /opt/second\n",
            "opt/first/aa-list": "tabooext .nothing\n",
            "opt/first/apt~": _stanza("/opt/first"),
            "opt/second/apt~": _stanza("/opt/second"),
        },
    )

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/second"]


def test_taboo_line_of_a_file_read_again_sets_the_list_again(tmp_path: Path) -> None:
    """A directory included twice is read twice, its taboo line applied each time."""
    context = linux_context(
        tmp_path,
        {
            "etc/logrotate.conf": (
                "include /opt/d\ntabooext .other\ninclude /opt/d\ninclude /opt/e\n"
            ),
            "opt/d/list": "tabooext .bad\n",
            "opt/e/x.bad": _stanza("/opt/bad"),
            "opt/e/x.other": _stanza("/opt/other"),
        },
    )

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/other"]


@pytest.mark.parametrize(
    "lines",
    [
        pytest.param("/var/log/app.log {\n  tabooext .nothing\n}\n", id="in_a_block"),
        pytest.param("tabooext\n", id="without_an_argument"),
        pytest.param("tabooext = \t\n", id="equals_sign_alone"),
    ],
)
def test_taboo_line_logrotate_refuses_changes_nothing(
    tmp_path: Path, lines: str
) -> None:
    """A taboo line inside a block or without an argument leaves the list as it is."""
    config = lines + "include /etc/logrotate.d\n"
    context = linux_context(
        tmp_path, {"etc/logrotate.conf": config, **_named(("apt~",))}
    )

    assert LogrotateScript(context).run() == []


def test_carriage_return_alone_behind_a_taboo_word_empties_the_list(
    tmp_path: Path,
) -> None:
    """logrotate takes a lone carriage return for an empty list of endings."""
    config = "tabooext\r\ninclude /etc/logrotate.d\r\n"
    context = linux_context(
        tmp_path, {"etc/logrotate.conf": config, **_named(("apt~",))}
    )

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/apt~"]


@pytest.mark.parametrize("pattern", ["[ab]*", "\\apt"])
def test_pattern_with_a_bracket_or_a_backslash_is_left_out(
    tmp_path: Path, pattern: str
) -> None:
    """A pattern the check leaves out skips no name, so the file is read."""
    config = f"taboopat + {pattern}\ninclude /etc/logrotate.d\n"
    context = linux_context(
        tmp_path, {"etc/logrotate.conf": config, **_named(("apt",))}
    )

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/apt"]


def test_taboo_list_is_cut_at_its_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Patterns past the cap are dropped, and the names they would skip are read."""
    monkeypatch.setattr(logrotate, "_MAX_TABOO_PATTERNS", 2)
    config = "tabooext .one .two .three\ninclude /etc/logrotate.d\n"
    names = ("apt.one", "apt.three", "apt.two")
    context = linux_context(tmp_path, {"etc/logrotate.conf": config, **_named(names)})

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/apt.three"]


def test_file_included_under_several_spellings_has_its_rows_once(
    tmp_path: Path,
) -> None:
    """Spellings of one path with extra slashes and parent steps name one file."""
    config = "include /opt/a.conf\ninclude /opt/x/../a.conf\ninclude /opt//a.conf\n"
    context = linux_context(
        tmp_path, {"etc/logrotate.conf": config, "opt/a.conf": _stanza("/opt/a")}
    )

    findings = LogrotateScript(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/a.conf [postrotate]", "/opt/a")
    ]


def test_include_path_longer_than_the_kernel_takes_is_looked_up_nowhere(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An include past the length limit of a path names nothing in any tree."""
    long_path = "/opt" + "/a" * 2100
    config = f"include {long_path}\n" + _stanza("/opt/main")
    context = linux_context(tmp_path, {"etc/logrotate.conf": config})
    resolved = _recorded(monkeypatch, context, "real_path")

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/main"]
    assert long_path not in resolved


@pytest.mark.parametrize(
    ("length", "looked_up"),
    [
        pytest.param(_PATH_MAX - 1, True, id="one_byte_short"),
        pytest.param(_PATH_MAX, False, id="path_max"),
    ],
)
def test_include_path_is_looked_up_below_path_max_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, length: int, looked_up: bool
) -> None:
    """The kernel counts the closing NUL in PATH_MAX, so 4095 bytes are the most."""
    path = "/opt/" + "a" * (length - len("/opt/"))
    context = linux_context(tmp_path, {"etc/logrotate.conf": f"include {path}\n"})
    resolved = _recorded(monkeypatch, context, "real_path")

    assert LogrotateScript(context).run() == []
    assert (path in resolved) is looked_up


def test_directory_included_again_is_listed_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A directory named by a second include line is passed over unlisted."""
    config = (
        "include /opt/rotate.d\ninclude /opt/rotate.d/\ninclude /opt/x/../rotate.d\n"
    )
    context = linux_context(
        tmp_path,
        {
            "etc/logrotate.conf": config,
            "opt/rotate.d/planted": _stanza("/opt/planted"),
        },
    )
    listed = _recorded(monkeypatch, context, "list_names")

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/planted"]
    assert listed == ["/opt/rotate.d"]


def test_directory_reached_through_a_link_is_read_once(tmp_path: Path) -> None:
    """A link and the directory it points to are one directory to the include lines."""
    context = linked_context(
        tmp_path,
        {
            "etc/logrotate.conf": "include /opt/rotate.d\ninclude /etc/alt.d\n",
            "opt/rotate.d/planted": _stanza("/opt/planted"),
        },
        {"/etc/alt.d": "/opt/rotate.d"},
    )

    findings = LogrotateScript(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/rotate.d/planted [postrotate]", "/opt/planted")
    ]


def test_files_past_the_cap_are_recorded_as_lost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The files and directories one scan looks up are capped, and the cut recorded."""
    monkeypatch.setattr(logrotate, "_MAX_LOOKUPS", 3)
    config = "include /etc/logrotate.d\n"
    names = ("a", "b", "c")
    context = linux_context(tmp_path, {"etc/logrotate.conf": config, **_named(names)})

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/a"]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "logrotate_script",
        "/etc/logrotate.conf",
    )
    assert "left unread" in failure.error


def test_include_line_past_the_cap_is_recorded_as_lost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An include line met once the cap is spent is left unread and recorded."""
    monkeypatch.setattr(logrotate, "_MAX_LOOKUPS", 2)
    files = {
        "etc/logrotate.conf": "include /opt/a.conf\ninclude /opt/b.conf\n",
        "opt/a.conf": _stanza("/opt/a"),
        "opt/b.conf": _stanza("/opt/b"),
    }
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/a"]
    (failure,) = ledger.failures()
    assert "left unread" in failure.error


def test_include_and_taboo_lines_past_their_cap_are_recorded_as_lost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The include and taboo lines a scan acts on are capped, and the cut recorded."""
    monkeypatch.setattr(logrotate, "_MAX_DIRECTIVES_ACTED_ON", 2)
    files = {
        "etc/logrotate.conf": "tabooext .a\ntabooext .b\ninclude /opt/rotate.d\n",
        "opt/rotate.d/planted": _stanza("/opt/planted"),
    }
    context = linux_context(tmp_path, files)

    assert LogrotateScript(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "logrotate_script",
        "/etc/logrotate.conf",
    )
    assert "include and taboo lines were acted on" in failure.error


def test_file_that_includes_itself_thousands_of_times_is_read_in_time(
    tmp_path: Path,
) -> None:
    """Each nesting level reads such a file once, and the lines past the cap are cut."""
    config = "include /etc/logrotate.conf\n" * 2000 + _stanza("/opt/main")
    context = linux_context(tmp_path, {"etc/logrotate.conf": config})

    started = time.perf_counter()
    values = [finding.value for finding in LogrotateScript(context).run()]

    assert time.perf_counter() - started < _TIME_LIMIT_SECONDS
    assert values == ["/opt/main"]
    (failure,) = ledger.failures()
    assert "include and taboo lines were acted on" in failure.error


def test_file_included_before_its_directory_is_read_once(tmp_path: Path) -> None:
    """A listing passes over a file an earlier include line read under the same list."""
    config = "include /etc/logrotate.d/app\ninclude /etc/logrotate.d\n"
    context = linux_context(
        tmp_path, {"etc/logrotate.conf": config, **_named(("app", "other"))}
    )

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/app", "/opt/other"]


def test_name_only_a_taboopat_line_skips_is_read(tmp_path: Path) -> None:
    """3.8 reads the names a taboopat line skips, and 3.18 the ones it keeps."""
    config = "taboopat *.conf\ninclude /etc/logrotate.d\n"
    names = ("x.conf", "x.disabled", "x~")
    context = linux_context(tmp_path, {"etc/logrotate.conf": config, **_named(names)})

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/x.conf", "/opt/x.disabled", "/opt/x~"]


def test_repeated_include_lines_leave_the_cap_to_new_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A directory named again under the same list costs no lookup of the cap."""
    monkeypatch.setattr(logrotate, "_MAX_LOOKUPS", 5)
    config = "include /etc/logrotate.d\n" * 6 + "include /opt/evil.d\n"
    files = {
        "etc/logrotate.conf": config,
        "opt/evil.d/x": _stanza("/opt/evil"),
        **_named(("apt",)),
    }
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/apt", "/opt/evil"]
    assert ledger.failures() == ()


@pytest.mark.parametrize(
    ("lines", "values"),
    [
        pytest.param(
            "  postrotate\n    /opt/kept\n  endscript\xe9prerotate",
            ["/opt/kept", "/opt/included"],
            id="behind_endscript",
        ),
        pytest.param(
            "  copytruncate\xe9prerotate", ["/opt/included"], id="behind_a_flag"
        ),
    ],
)
def test_two_byte_character_behind_a_word_passes_its_line_over(
    tmp_path: Path, lines: str, values: list[str]
) -> None:
    """logrotate steps over the first byte, and the second one starts no directive."""
    config = f"/var/log/a.log {{\n{lines}\n}}\ninclude /opt/inc\n"
    files = {"etc/logrotate.conf": config, "opt/inc/p": _stanza("/opt/included")}
    context = linux_context(tmp_path, files)

    assert [finding.value for finding in LogrotateScript(context).run()] == values


def test_byte_behind_a_script_keyword_starts_the_script(tmp_path: Path) -> None:
    """3.8 looks for endscript one byte behind the keyword, in a character of two."""
    config = (
        "/var/log/a.log {\n  postrotate\xe9endscript\n    /opt/run\n  endscript\n}\n"
    )
    context = linux_context(tmp_path, {"etc/logrotate.conf": config})

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["\xe9endscript", "/opt/run"]


def test_undecodable_byte_behind_a_flag_is_stepped_over(tmp_path: Path) -> None:
    """3.8 steps over a byte UTF-8 leaves undecoded, and the keyword behind it opens."""
    config = (
        b"/var/log/a.log {\n  compress\xc3postrotate\n    /opt/run\n  endscript\n}\n"
    )
    context = _with_main_bytes(tmp_path, config, {})

    findings = LogrotateScript(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/logrotate.conf [postrotate]", "/opt/run")
    ]


def test_written_escape_behind_a_flag_is_text_of_its_own(tmp_path: Path) -> None:
    """A backslash and three letters behind a flag are four bytes and open no script."""
    config = (
        "/var/log/a.log {\n  compress\\xc3postrotate\n    /opt/run\n  endscript\n}\n"
    )
    context = linux_context(tmp_path, {"etc/logrotate.conf": config})

    assert LogrotateScript(context).run() == []


@pytest.mark.parametrize(
    "line",
    [
        pytest.param("  ifempty,postrotate", id="flag_joined_by_a_comma"),
        pytest.param("  norenamecopy prerotate", id="flag_3_8_lacks"),
    ],
)
def test_script_some_releases_open_leaves_the_include_below_read(
    tmp_path: Path, line: str
) -> None:
    """A release that passes over the open script reads the include below it."""
    config = f"/var/log/a.log {{\n{line}\n}}\ninclude /opt/inc\n"
    files = {"etc/logrotate.conf": config, "opt/inc/p": _stanza("/opt/included")}
    context = linux_context(tmp_path, files)

    findings = LogrotateScript(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/inc/p [postrotate]", "/opt/included")
    ]


@pytest.mark.parametrize("flag", ["allowhardlink", "norenamecopy"])
def test_script_behind_a_flag_some_releases_lack_is_read_both_ways(
    tmp_path: Path, flag: str
) -> None:
    """The lines of such a script are rows, and the include among them is followed."""
    config = (
        f"/var/log/a.log {{\n  {flag} prerotate\n    /opt/pre\n}}\n"
        "include /opt/inc\n  endscript\n}\n"
    )
    files = {"etc/logrotate.conf": config, "opt/inc/p": _stanza("/opt/included")}
    context = linux_context(tmp_path, files)

    findings = LogrotateScript(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/inc/p [postrotate]", "/opt/included"),
        ("/etc/logrotate.conf [prerotate]", "/opt/pre"),
        ("/etc/logrotate.conf [prerotate]", "include /opt/inc"),
    ]


def test_include_only_3_18_reaches_is_read_by_its_rules(tmp_path: Path) -> None:
    """3.18 skips the line of a flag 3.21 added and reads a hidden name 3.8 skips."""
    config = (
        "/var/log/a.log {\n  allowhardlink prerotate\n}\ninclude /etc/logrotate.d\n"
    )
    context = linux_context(
        tmp_path, {"etc/logrotate.conf": config, **_named((".app~",))}
    )

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/.app~"]


@pytest.mark.parametrize(
    "line",
    [
        pytest.param("compress,x", id="glued_word"),
        pytest.param(";x", id="stray_character"),
    ],
)
def test_malformed_line_outside_a_block_ends_the_file_from_3_18_on(
    tmp_path: Path, line: str
) -> None:
    """3.18 and later stop reading the file there, so only 3.8 reads on."""
    config = f"{line}\ninclude /etc/logrotate.d\n"
    context = linux_context(
        tmp_path, {"etc/logrotate.conf": config, **_named(("app", ".app~"))}
    )

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/app"]


def test_closing_brace_outside_a_block_ends_the_file(tmp_path: Path) -> None:
    """Every release stops reading a file at a closing brace that no block opened."""
    config = _stanza("/opt/before") + "}\n" + _stanza("/opt/after")
    context = linux_context(tmp_path, {"etc/logrotate.conf": config})

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/before"]


@pytest.mark.parametrize(
    "stray",
    [
        pytest.param(";x}", id="semicolon"),
        pytest.param("{ }", id="opening_brace"),
        pytest.param("5 }", id="digit"),
        pytest.param("\x0bx}", id="vertical_tab"),
    ],
)
def test_stray_character_in_a_block_refuses_it_from_3_18_on(
    tmp_path: Path, stray: str
) -> None:
    """From 3.18 on such a line refuses its block, ended by a brace two bytes on."""
    config = f"/var/log/a.log {{\n  {stray}\n" + _stanza("/opt/behind")
    context = linux_context(tmp_path, {"etc/logrotate.conf": config})

    findings = LogrotateScript(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/etc/logrotate.conf [postrotate]", "/opt/behind")
    ]


@pytest.mark.parametrize(
    "refusal",
    [
        pytest.param("  ifempty,x", id="word_joined_to_a_comma"),
        pytest.param("  tabooext .x", id="taboo_line"),
        pytest.param("  /usr/bin/true", id="log_name"),
    ],
)
def test_text_behind_the_brace_of_a_refused_block_is_read(
    tmp_path: Path, refusal: str
) -> None:
    """logrotate reads on right behind the brace that ends a block it refused."""
    config = f"/var/log/a.log {{\n{refusal}\n}}include /opt/rotate.d\n"
    files = {
        "etc/logrotate.conf": config,
        "opt/rotate.d/planted": _stanza("/opt/planted"),
    }
    context = linux_context(tmp_path, files)

    findings = LogrotateScript(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/rotate.d/planted [postrotate]", "/opt/planted")
    ]


@pytest.mark.parametrize(
    "refusal",
    [
        pytest.param("  /opt/name", id="log_name"),
        pytest.param("  tabooext .x", id="taboo_line"),
    ],
)
def test_refused_block_closed_by_its_brace_runs_none_of_its_scripts(
    tmp_path: Path, refusal: str
) -> None:
    """A block refused below a script is dropped whole once its brace is reached."""
    config = (
        f"/var/log/a.log {{\n  postrotate\n    /opt/dropped\n  endscript\n{refusal}\n"
        "}\ninclude /opt/rotate.d\n"
    )
    files = {
        "etc/logrotate.conf": config,
        "opt/rotate.d/planted": _stanza("/opt/planted"),
    }
    context = linux_context(tmp_path, files)

    findings = LogrotateScript(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/rotate.d/planted [postrotate]", "/opt/planted")
    ]


def _block_and_behind(tmp_path: Path, line: str) -> list[str]:
    """Return the sorted rows of a block holding a line and an include behind it."""
    config = (
        f"/var/log/a.log {{\n  postrotate\n    /opt/block\n  endscript\n  {line}\n"
        "}include /opt/inc\n"
    )
    files = {
        **_ACCOUNTS,
        "etc/logrotate.conf": config,
        "opt/inc/p": _stanza("/opt/behind"),
    }
    context = linux_context(tmp_path, files)
    return sorted(finding.value for finding in LogrotateScript(context).run())


@pytest.mark.parametrize(
    "line",
    [
        "rotate 4,x",
        "rotate 2147483648",
        "rotate 08",
        "size x",
        "size 10 k",
        "size +k",
        "minsize x",
        "maxsize 1.5k",
        "maxage x",
        "maxage 999999999999999999999",
        "start -1",
        "create xyz",
        "create 0640 nosuchuser root",
        "create 0640 root nosuchgroup",
        "create 0640 root root x",
        "create 0640 4294967296 0",
        "createolddir 999",
        "su nosuchuser nosuchgroup",
        "su root root x",
        "su 0x0 0",
        "su 12345 12345",
    ],
)
def test_argument_every_release_refuses_drops_its_block(
    tmp_path: Path, line: str
) -> None:
    """A refused argument drops the block, and the text behind its brace is read."""
    assert _block_and_behind(tmp_path, line) == ["/opt/behind"]


@pytest.mark.parametrize(
    "line",
    [
        "rotate 0x10",
        "rotate 010",
        "rotate 4",
        "size 10k",
        "size k",
        "size 9223372036854775808k",
        "maxage 9223372036854775808",
        "maxage -2147483649",
        "minage 10",
        "create 0640 root root",
        "create root root",
        "su root root",
    ],
)
def test_argument_every_release_takes_keeps_its_block(
    tmp_path: Path, line: str
) -> None:
    """A count, size, mode or account every release takes leaves the block whole."""
    assert _block_and_behind(tmp_path, line) == ["/opt/block"]


@pytest.mark.parametrize(
    "line",
    [
        "rotate -1",
        "rotate 99999999999999999999",
        "size -1",
        "size 18446744073709551616",
        "size 9007199254740992k",
        "shredcycles x",
        "minage 5x",
        "create 0640 root",
        "create 017777777777",
        "create -1",
        "su root",
        "su",
        "su 0 0",
        "create 0640root root",
        "createolddir 0755root root",
        "compresscmd /nonexistent",
        "compresscmd gzip",
        "uncompresscmd /bin/gunzip",
    ],
)
def test_argument_only_some_releases_refuse_is_read_both_ways(
    tmp_path: Path, line: str
) -> None:
    """The block's script runs where a release takes it, the include where refused."""
    assert _block_and_behind(tmp_path, line) == ["/opt/behind", "/opt/block"]


@pytest.mark.parametrize(
    ("line", "values"),
    [
        pytest.param("rotate 4,x", [], id="refused_count"),
        pytest.param("su nosuchuser nosuchgroup", [], id="refused_account"),
        pytest.param("rotate 4", ["/opt/behind"], id="count_taken"),
    ],
)
def test_refused_argument_outside_a_block_ends_the_file(
    tmp_path: Path, line: str, values: list[str]
) -> None:
    """Every release stops reading a file at an argument it refuses outside a block."""
    files = {
        **_ACCOUNTS,
        "etc/logrotate.conf": f"{line}\ninclude /opt/inc\n",
        "opt/inc/p": _stanza("/opt/behind"),
    }
    context = linux_context(tmp_path, files)

    assert [finding.value for finding in LogrotateScript(context).run()] == values


@pytest.mark.parametrize("directive", ["compresscmd", "uncompresscmd"])
def test_compression_program_in_the_tree_keeps_its_block(
    tmp_path: Path, directive: str
) -> None:
    """A compression program that is a file of the tree leaves the block whole."""
    config = (
        "/var/log/a.log {\n  postrotate\n    /opt/block\n  endscript\n"
        f"  {directive} /bin/gzip\n}}include /opt/inc\n"
    )
    files = {
        "etc/logrotate.conf": config,
        "bin/gzip": "",
        "opt/inc/p": _stanza("/opt/behind"),
    }
    context = linux_context(tmp_path, files)

    assert [finding.value for finding in LogrotateScript(context).run()] == [
        "/opt/block"
    ]


@pytest.mark.parametrize(
    ("nsswitch", "values"),
    [
        pytest.param(
            "passwd: files sss\ngroup: files sss\n", ["/opt/implant"], id="sss"
        ),
        pytest.param(
            "passwd:files ldap\ngroup:\tcompat winbind\n",
            ["/opt/implant"],
            id="ldap_and_winbind",
        ),
        pytest.param(
            "passwd: files [NOTFOUND=return] sss\ngroup: files sss\n",
            [],
            id="user_not_found_returns",
        ),
        pytest.param(
            "passwd: files sss\ngroup: files [ x = y ] systemd\n",
            [],
            id="group_spec_without_a_status",
        ),
        pytest.param("passwd: files\ngroup: files\n", [], id="files"),
        pytest.param("passwd: compat\ngroup: compat\n", [], id="compat"),
        pytest.param("passwd: files sss\ngroup: files\n", [], id="group_in_files"),
        pytest.param("passwd: files\ngroup: files sss\n", [], id="user_in_files"),
        pytest.param(
            "passwd: files # sss\ngroup: files # sss\n",
            ["/opt/implant"],
            id="source_behind_a_hash_word",
        ),
        pytest.param(
            "passwd: files #sss\ngroup: files #sss\n", [], id="hash_in_the_source"
        ),
        pytest.param("passwd:: files\ngroup:: files\n", [], id="colon_source"),
        pytest.param("# passwd: sss\n#group: sss\n", [], id="comment_lines"),
        pytest.param("passwd sss\ngroup sss\n", ["/opt/implant"], id="no_colon"),
        pytest.param(
            "passwd files sss\ngroup files sss\n", ["/opt/implant"], id="blank_ends"
        ),
        pytest.param("passwd\ngroup\n", [], id="name_alone"),
        pytest.param(
            "passwd: files sss\ngroup: files sss\npasswd: files\ngroup: files\n",
            [],
            id="last_line_in_files",
        ),
        pytest.param(
            "passwd: files\ngroup: files\npasswd: files sss\ngroup: files sss\n",
            ["/opt/implant"],
            id="last_line_past_files",
        ),
        pytest.param(
            "passwd: files sss\ngroup: compat [notfound = Return] sss\n",
            [],
            id="group_not_found_returns_after_compat",
        ),
        pytest.param(
            "passwd: files [!SUCCESS=return] sss\ngroup: files sss\n",
            [],
            id="user_negated_success_returns",
        ),
        pytest.param(
            "passwd: files sss\ngroup: files [!UNAVAIL=return] sss\n",
            [],
            id="group_negated_unavail_returns",
        ),
        pytest.param(
            "passwd: files [NOTFOUND=continue] sss\n"
            "group: files[!NOTFOUND=return] sss\n",
            ["/opt/implant"],
            id="not_found_continues",
        ),
        pytest.param(
            "passwd: files [NOTFOUND=CONTINUE] sss\ngroup: files sss\n",
            ["/opt/implant"],
            id="upper_case_action",
        ),
        pytest.param(
            "passwd: files [NOTFOUND=return UNAVAIL=return] [SUCCESS=return] sss\n"
            "group: files sss\n",
            [],
            id="spec_without_a_source_after_files",
        ),
        pytest.param(
            "passwd: files sss\n"
            "group: files sss [NOTFOUND=continue] [SUCCESS=return] ldap\n",
            ["/opt/implant"],
            id="spec_without_a_source_after_sss",
        ),
        pytest.param(
            "passwd: systemd [NOTFOUND=continue] [SUCCESS=return] sss\n"
            "group: files sss\n",
            ["/opt/implant"],
            id="spec_without_a_source_after_systemd",
        ),
        pytest.param(
            "passwd: sss [NOTFOUND=return] [x]\ngroup: files sss\n",
            ["/opt/implant"],
            id="bad_spec_without_a_source_after_sss",
        ),
        pytest.param(
            "passwd: files [NOTFOUND=return NOTFOUND=continue] sss\n"
            "group: files [NOTFOUND=return NOTFOUND=continue] sss\n",
            ["/opt/implant"],
            id="later_criterion_wins",
        ),
        pytest.param(
            "passwd: files sss\n"
            "group: sss [NOTFOUND=return] files [UNAVAIL=merge] ldap\n",
            ["/opt/implant"],
            id="source_before_files_asks",
        ),
        pytest.param(
            "passwd: [NOTFOUND=return] sss\ngroup: files sss\n",
            [],
            id="user_spec_before_any_source",
        ),
        pytest.param(
            "passwd: files sss\ngroup: sss [NOTFOUND=jump]\n",
            [],
            id="group_unknown_action",
        ),
        pytest.param(
            "passwd: sss [FOUND=return]\ngroup: files sss\n",
            [],
            id="user_unknown_status",
        ),
        pytest.param("passwd: sss []\ngroup: files sss\n", [], id="user_empty_spec"),
        pytest.param(
            "passwd: files sss\ngroup: sss [NOTFOUND x return]\n",
            [],
            id="group_spec_without_an_equals_sign",
        ),
        pytest.param(
            "passwd: sss [NOTFOUND==return]\ngroup: files sss\n",
            [],
            id="user_doubled_equals_sign",
        ),
        pytest.param(
            "passwd: files sss\ngroup: sss [NOTFOUND=returń]\n",
            [],
            id="group_non_ascii_action",
        ),
        pytest.param(
            "passwd: sss [NOTFOUND=return\ngroup: files sss\n",
            [],
            id="user_unclosed_spec",
        ),
        pytest.param(
            "passwd: files sss\ngroup: sss [!!NOTFOUND=return]\n",
            [],
            id="group_doubly_negated_status",
        ),
    ],
)
def test_account_only_other_name_services_know_is_found(
    tmp_path: Path, nsswitch: str, values: list[str]
) -> None:
    """A name outside the account files counts where nsswitch.conf asks further."""
    config = (
        "/var/log/x.log {\n  create 0640 svc_app appgroup\n"
        "  postrotate\n    /opt/implant\n  endscript\n}\n"
    )
    files = {
        **_ACCOUNTS,
        "etc/nsswitch.conf": nsswitch,
        "etc/logrotate.d/x": config,
    }
    context = linux_context(tmp_path, files)

    assert [(f.path, f.value) for f in LogrotateScript(context).run()] == [
        ("/etc/logrotate.d/x [postrotate]", value) for value in values
    ]


def test_account_name_is_taken_without_the_account_files(tmp_path: Path) -> None:
    """A tree without /etc/passwd and /etc/group leaves every account name taken."""
    config = (
        "/var/log/a.log {\n  postrotate\n    /opt/block\n  endscript\n"
        "  su nosuchuser nosuchgroup\n}\n"
    )
    context = linux_context(tmp_path, {"etc/logrotate.conf": config})
    (tmp_path / "image" / "etc" / "passwd").unlink()

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/block"]


def test_unreadable_account_file_is_recorded_and_takes_every_name(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A passwd file that fails to read is recorded, and every user name counts."""
    config = (
        "/var/log/a.log {\n  postrotate\n    /opt/block\n  endscript\n"
        "  create 0640 nosuchuser root\n}\n"
    )
    context = linux_context(tmp_path, {**_ACCOUNTS, "etc/logrotate.conf": config})
    original = context.filesystem.read_bytes

    def failing(path: str, limit: int) -> bytes | None:
        """Fail on /etc/passwd and read every other file as the tree does."""
        if path == "/etc/passwd":
            raise OSError("unreadable")
        return original(path, limit)

    monkeypatch.setattr(context.filesystem, "read_bytes", failing)

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/block"]
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == ("logrotate_script", "/etc/passwd")


def test_refused_block_open_at_the_file_end_keeps_its_scripts(tmp_path: Path) -> None:
    """A refused block whose brace is passed over with its line stays in force."""
    config = (
        "/var/log/a.log {\n  postrotate\n    /opt/kept\n  endscript\n  /opt/name\n  }\n"
    )
    context = linux_context(tmp_path, {"etc/logrotate.conf": config})

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/kept"]


@pytest.mark.parametrize(
    "closing",
    [
        pytest.param("  }", id="indented_brace"),
        pytest.param("  compress }", id="brace_behind_a_word"),
    ],
)
def test_refused_block_runs_on_to_a_brace_that_starts_a_line(
    tmp_path: Path, closing: str
) -> None:
    """A brace further in on its line leaves the refused block open."""
    config = (
        f"/var/log/a.log {{\n  tabooext .x\n{closing}\ninclude /opt/inc\n}}\n"
        "include /opt/rotate.d\n"
    )
    files = {
        "etc/logrotate.conf": config,
        "opt/inc/p": _stanza("/opt/included"),
        "opt/rotate.d/planted": _stanza("/opt/planted"),
    }
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/planted"]


def test_script_in_a_refused_block_hides_the_brace_below_it(tmp_path: Path) -> None:
    """A refused block runs on through the lines of its scripts to the next brace."""
    config = (
        "/var/log/a.log {\n  tabooext .x\n  postrotate\n}\ninclude /opt/inc\n"
        "  endscript\n}\ninclude /opt/rotate.d\n"
    )
    files = {
        "etc/logrotate.conf": config,
        "opt/inc/p": _stanza("/opt/included"),
        "opt/rotate.d/planted": _stanza("/opt/planted"),
    }
    context = linux_context(tmp_path, files)

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/planted"]


def test_endscript_on_its_keyword_line_runs_the_rest_of_the_file(
    tmp_path: Path,
) -> None:
    """3.18.1 and 3.21 copy such a script up to the end of the file and read on."""
    config = "/var/log/app.log {\n  postrotate endscript\n}\ninclude /opt/rotate.d\n"
    files = {
        "etc/logrotate.conf": config,
        "opt/rotate.d/planted": _stanza("/opt/planted"),
    }
    context = linux_context(tmp_path, files)

    findings = LogrotateScript(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/rotate.d/planted [postrotate]", "/opt/planted"),
        ("/etc/logrotate.conf [postrotate]", "endscript"),
        ("/etc/logrotate.conf [postrotate]", "include /opt/rotate.d"),
    ]


def test_repeated_one_line_script_runs_from_its_own_keyword(tmp_path: Path) -> None:
    """The copy a repeated keyword makes starts at its own line, a row of its own."""
    config = (
        "/var/log/a.log {\n  postrotate endscript|touch /tmp/a\n}\n"
        "/var/log/b.log {\n  postrotate endscript|touch /tmp/b\n}\n"
    )
    context = linux_context(tmp_path, {"etc/logrotate.conf": config})

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == [
        "endscript|touch /tmp/a",
        "/var/log/b.log {",
        "postrotate endscript|touch /tmp/b",
        "endscript|touch /tmp/b",
    ]


def test_copy_of_a_refused_block_leaves_a_later_one_line_script_whole(
    tmp_path: Path,
) -> None:
    """A copy dropped with its refused block leaves the next one copied to the end."""
    config = (
        "/var/log/a.log {\n  postrotate endscript\n  /opt/name\n}\n"
        "/var/log/b.log {\n  postrotate endscript\n}\ninclude /opt/x\n"
    )
    context = linux_context(tmp_path, {"etc/logrotate.conf": config})

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["endscript", "include /opt/x"]


def test_directory_included_again_after_a_list_change_reads_the_names_it_keeps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A later include line reads the names the changed list keeps, each row once."""
    config = "include /etc/logrotate.d\ntabooext .nothing\ninclude /etc/logrotate.d\n"
    context = linux_context(
        tmp_path, {"etc/logrotate.conf": config, **_named(("app", "app~"))}
    )
    listed = _recorded(monkeypatch, context, "list_names")

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/app", "/opt/app~"]
    assert listed == ["/etc/logrotate.d"]


def test_include_path_of_too_many_parts_is_recorded_as_lost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An include path past the limit of parts is looked up nowhere and recorded."""
    monkeypatch.setattr(logrotate, "_MAX_RESOLVED_PARTS", 3)
    config = "include /opt/rotate.d\ninclude /opt/a/b/c/d\n"
    files = {
        "etc/logrotate.conf": config,
        "opt/rotate.d/planted": _stanza("/opt/planted"),
    }
    context = linux_context(tmp_path, files)
    resolved = _recorded(monkeypatch, context, "real_path")

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/planted"]
    assert "/opt/a/b/c/d" not in resolved
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "logrotate_script",
        "/etc/logrotate.conf",
    )
    assert "parts was found and left unread" in failure.error


@pytest.mark.parametrize(
    "ending", [".bak", ".dpkg-bak", ".dpkg-del", ".dpkg-tmp", ".new", ".old", ".orig"]
)
@pytest.mark.parametrize("line", ["tabooext + .conf", "tabooext .conf"])
@pytest.mark.parametrize(
    "includes",
    [
        pytest.param(
            {
                "etc/logrotate.conf": "include /opt/d\n",
                "opt/d/b": "include /opt/e\n",
            },
            id="from_the_same_directory",
        ),
        pytest.param(
            {"etc/logrotate.conf": "include /opt/d\ninclude /opt/e\n"},
            id="from_the_main_file",
        ),
    ],
)
def test_taboo_line_counts_only_for_releases_that_read_its_file(
    tmp_path: Path, ending: str, line: str, includes: dict[str, str]
) -> None:
    """Releases that skip the file keep their own list and read the later include."""
    files = {
        **includes,
        f"opt/d/a{ending}": line + "\n",
        "opt/e/evil.conf": _stanza("/opt/evil"),
    }
    context = linux_context(tmp_path, files)

    findings = LogrotateScript(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/e/evil.conf [postrotate]", "/opt/evil")
    ]


def test_file_only_3_22_reads_has_no_script_copied_to_its_end(tmp_path: Path) -> None:
    """3.22 runs an empty script where endscript stands on the line of its keyword."""
    files = {
        "etc/logrotate.conf": "include /opt/d\ninclude /opt/e\n",
        "opt/d/a.new": "tabooext + .conf\n",
        "opt/e/x.conf": _ONE_LINE_SCRIPT + _stanza("/opt/read") + "/opt/copied\n",
    }
    context = linux_context(tmp_path, files)

    findings = LogrotateScript(context).run()

    assert [(f.path, f.value) for f in findings] == [
        ("/opt/e/x.conf [postrotate]", "/opt/read")
    ]


@pytest.mark.parametrize(
    ("path", "row"),
    [
        pytest.param(
            "/opt/case/" + "x/../" * 16 + "d",
            "/opt/case/" + "x/../" * 16 + "d/app",
            id="folder_and_back_to_a_directory",
        ),
        pytest.param(
            "/opt/case/" + "x/../" * 16 + "f.conf",
            "/opt/case/" + "x/../" * 16 + "f.conf",
            id="folder_and_back_to_a_file",
        ),
        pytest.param(
            "/opt/case/" + "../" * 40 + "opt/case/d",
            "/opt/case/" + "../" * 40 + "opt/case/d/app",
            id="climb_to_the_root",
        ),
    ],
)
def test_include_path_that_steps_back_up_is_read(
    tmp_path: Path, path: str, row: str
) -> None:
    """Parent steps look nothing up, so they count toward no limit of parts."""
    files = {
        "etc/logrotate.conf": f"include {path}\n",
        "opt/case/x/keep": "",
        "opt/case/d/app": _stanza("/opt/app"),
        "opt/case/f.conf": _stanza("/opt/app"),
    }
    context = linux_context(tmp_path, files)

    findings = LogrotateScript(context).run()

    assert [(f.path, f.value) for f in findings] == [
        (f"{row} [postrotate]", "/opt/app")
    ]
    assert ledger.failures() == ()


def test_include_path_past_the_cap_is_resolved_nowhere(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A new include path past the cap is left unresolved, and so are later ones."""
    monkeypatch.setattr(logrotate, "_MAX_LOOKUPS", 2)
    config = "include /opt/a.conf\ninclude /opt/missing\ninclude /opt/b.conf\n"
    files = {
        "etc/logrotate.conf": config,
        "opt/a.conf": _stanza("/opt/a"),
        "opt/b.conf": _stanza("/opt/b"),
    }
    context = linux_context(tmp_path, files)
    resolved = _recorded(monkeypatch, context, "real_path")

    values = [finding.value for finding in LogrotateScript(context).run()]

    assert values == ["/opt/a"]
    assert "/opt/missing" not in resolved
    assert "/opt/b.conf" not in resolved
    (failure,) = ledger.failures()
    assert "include paths and included files were found" in failure.error


def test_distinct_include_paths_are_resolved_up_to_the_cap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Thousands of distinct include paths have as many resolved as the cap allows."""
    config = "".join(f"include /p{number}/a/b\n" for number in range(3000))
    context = linux_context(tmp_path, {"etc/logrotate.conf": config})
    resolved = _recorded(monkeypatch, context, "real_path")

    assert LogrotateScript(context).run() == []
    assert len(resolved) <= logrotate._MAX_LOOKUPS
    (failure,) = ledger.failures()
    assert "left unread" in failure.error


@pytest.mark.parametrize(
    "blank", [pytest.param(" ", id="spaces"), pytest.param("\t", id="tabs")]
)
def test_long_run_of_blanks_is_read_in_linear_time(tmp_path: Path, blank: str) -> None:
    """A line of a hundred thousand blanks before an include is passed in one step."""
    config = blank * _LONG_BLANK_RUN + "include /opt/rotate.d\n"
    files = {
        "etc/logrotate.conf": config,
        "opt/rotate.d/planted": _stanza("/opt/planted"),
    }
    context = linux_context(tmp_path, files)

    started = time.perf_counter()
    findings = LogrotateScript(context).run()

    assert time.perf_counter() - started < _TIME_LIMIT_SECONDS
    assert [(f.path, f.value) for f in findings] == [
        ("/opt/rotate.d/planted [postrotate]", "/opt/planted")
    ]


@pytest.mark.parametrize(
    "blank", [pytest.param(" ", id="spaces"), pytest.param("\t", id="tabs")]
)
def test_long_run_of_blanks_before_a_brace_is_read_in_linear_time(
    tmp_path: Path, blank: str
) -> None:
    """Blanks in front of a closing brace that starts no ignored line cost one pass."""
    config = "include /opt/rotate.d\n" + blank * _LONG_BLANK_RUN + "}\n"
    files = {
        "etc/logrotate.conf": config,
        "opt/rotate.d/planted": _stanza("/opt/planted"),
    }
    context = linux_context(tmp_path, files)

    started = time.perf_counter()
    values = [finding.value for finding in LogrotateScript(context).run()]

    assert time.perf_counter() - started < _TIME_LIMIT_SECONDS
    assert values == ["/opt/planted"]


def test_long_run_of_spec_openings_is_read_in_linear_time(tmp_path: Path) -> None:
    """A million '[' after a source of nsswitch.conf cost one pass and stay in files."""
    nsswitch = "passwd: files " + "[" * _LONG_SPEC_OPENING_RUN + "\ngroup: sss\n"
    config = (
        "/var/log/x.log {\n  create 0640 svc_app appgroup\n"
        "  postrotate\n    /opt/implant\n  endscript\n}\n"
    )
    files = {
        **_ACCOUNTS,
        "etc/nsswitch.conf": nsswitch,
        "etc/logrotate.d/x": config,
    }
    context = linux_context(tmp_path, files)

    started = time.perf_counter()
    findings = LogrotateScript(context).run()

    assert time.perf_counter() - started < _TIME_LIMIT_SECONDS
    assert findings == []


def test_blanks_behind_a_flag_in_a_block_are_read_in_linear_time(
    tmp_path: Path,
) -> None:
    """A hundred thousand blanks between a flag and a script keyword cost one pass."""
    config = (
        "/var/log/a.log {\n  compress"
        + " " * _LONG_BLANK_RUN
        + "postrotate\n    /opt/run\n  endscript\n}\n"
    )
    context = linux_context(tmp_path, {"etc/logrotate.conf": config})

    started = time.perf_counter()
    values = [finding.value for finding in LogrotateScript(context).run()]

    assert time.perf_counter() - started < _TIME_LIMIT_SECONDS
    assert values == ["/opt/run"]


def test_scripts_copied_to_the_end_of_the_file_stay_small_in_memory(
    tmp_path: Path,
) -> None:
    """Five copied scripts give each distinct line once per keyword in little memory."""
    config = (
        "/var/log/app.log {\n"
        + "".join(f"  {keyword} endscript\n" for keyword in _KEYWORDS)
        + "}\n"
        + "/opt/run\n" * 100_000
    )
    context = linux_context(tmp_path, {"etc/logrotate.conf": config})

    tracemalloc.start()
    try:
        findings = LogrotateScript(context).run()
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()

    assert [(f.path, f.value) for f in findings] == [
        (f"/etc/logrotate.conf [{keyword}]", line)
        for at, keyword in enumerate(_KEYWORDS)
        for line in (
            "endscript",
            *(f"{later} endscript" for later in _KEYWORDS[at + 1 :]),
            "/opt/run",
        )
    ]
    assert peak < _MEMORY_LIMIT_BYTES


def test_description_holds_for_the_lines_of_a_copied_script(tmp_path: Path) -> None:
    """Rows of a script copied to the end of the file are text behind its keyword."""
    config = _ONE_LINE_SCRIPT + "include /opt/rotate.d\n"
    context = linux_context(tmp_path, {"etc/logrotate.conf": config})

    findings = LogrotateScript(context).run()

    assert [finding.value for finding in findings] == [
        "endscript",
        "include /opt/rotate.d",
    ]
    assert all(
        "the script text behind a keyword" in finding.description
        for finding in findings
    )
