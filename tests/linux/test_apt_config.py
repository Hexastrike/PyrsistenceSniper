"""Tests for linux/apt_config.py: apt's lines, statements, scopes and options."""

from __future__ import annotations

import pytest
from pyrsistencesniper.linux.apt_config import (
    TOP_SCOPE,
    Scope,
    as_c_string,
    assignments,
    config_lines,
    option_key,
    spelled_name,
)

_MAX_PARTS = 8
_MAX_SCOPE_CHARS = 64


def _read(text: str) -> list[tuple[str, str, str]]:
    """Return each option a text sets with its full name, a directive or rejection."""
    return [
        (
            "" if scope is None else spelled_name(scope, name),
            name,
            value,
        )
        for scope, name, value in assignments(
            config_lines(text.encode()),
            max_parts=_MAX_PARTS,
            max_scope_chars=_MAX_SCOPE_CHARS,
        )
    ]


def test_lines_split_at_line_feeds_with_raw_bytes_kept() -> None:
    """A file splits at each line feed, a byte outside UTF-8 kept as itself."""
    assert list(config_lines(b"a\n\xff\n")) == ["a", "\udcff", ""]


def test_line_past_the_piece_size_is_read_in_pieces_to_its_end() -> None:
    """A line of more than 4095 bytes is read whole, with the lines after it."""
    long_line = b"a" * 5000

    assert list(config_lines(long_line + b"\nb")) == ["a" * 5000 + "\n", "b"]


def test_last_line_that_fills_a_piece_is_dropped() -> None:
    """apt drops a last line of exactly 4095 bytes, which runs on past its read."""
    assert list(config_lines(b"a" * 4095)) == []


def test_line_is_cut_at_a_zero_byte() -> None:
    """A zero byte ends the line apt reads, the rest of the line left out."""
    assert list(config_lines(b"a\0b\nc\n")) == ["a", "c\n"]


@pytest.mark.parametrize(
    ("text", "read"),
    [
        pytest.param('A::B "x";', [("A::B", "A::B", "x")], id="option"),
        pytest.param('A { B "x"; };', [("A::B", "B", "x")], id="scope"),
        pytest.param('A { "x"; };', [("A::", "", "x")], id="list_entry"),
        pytest.param('A "x"  "y";', [("A", "A", "x y")], id="joined_strings"),
        pytest.param("A x;", [("A", "A", "x")], id="bare_word"),
        pytest.param("A %41;", [("A", "A", "A")], id="escape_in_a_word"),
        pytest.param('A "x"; // B "y";', [("A", "A", "x")], id="line_comment"),
        pytest.param('A "x"; # B "y";', [("A", "A", "x")], id="hash_comment"),
        pytest.param('A "//x";', [("A", "A", "//x")], id="comment_mark_quoted"),
        pytest.param('/* B "y"; */ A "x";', [("A", "A", "x")], id="block_comment"),
        pytest.param(
            '/* open\n B "y"; */ A "x";', [("A", "A", "x")], id="block_over_lines"
        ),
        pytest.param('A\n"x";', [("A", "A", "x")], id="statement_over_lines"),
        pytest.param(
            '#include "/etc/a";', [("", "#include", "/etc/a")], id="directive"
        ),
        pytest.param('"" { A "x"; };', [("A", "A", "x")], id="empty_name_at_the_top"),
        pytest.param('{ A "x"; };', [("", "", "")], id="scope_without_a_name"),
        pytest.param('A "x"', [("", "", "")], id="unended_statement"),
        pytest.param("A { #clear B; };", [("", "", "")], id="nested_directive"),
        pytest.param("A x y;", [("", "", "")], id="two_words"),
        pytest.param('A "x;', [("", "", "")], id="open_quote"),
    ],
)
def test_statements_read_as_apt_reads_them(
    text: str, read: list[tuple[str, str, str]]
) -> None:
    """Scopes, strings, comments and directives follow apt's configuration reader."""
    assert _read(text) == read


def test_scope_past_the_bounds_sets_nothing() -> None:
    """Options in a scope past the bounds given are left out, the rest kept."""
    deep = "A " + "{ B " * _MAX_PARTS + '{ C "x"; }' + " }" * _MAX_PARTS + ";"

    assert _read(deep + ' D "y";') == [("D", "D", "y")]


def test_option_key_folds_ascii_case_and_splits_at_separators() -> None:
    """An option's parts are in lower case, split at each separator."""
    scope = Scope("Dpkg", ("dpkg",), "")

    assert option_key(scope, "Pre-Invoke", max_parts=_MAX_PARTS) == (
        "dpkg",
        "pre-invoke",
    )
    assert option_key(TOP_SCOPE, "A::B::C", max_parts=1) == ("a", "b::c")


def test_scope_past_a_zero_byte_keeps_its_parts() -> None:
    """An option in a scope whose name held a zero byte takes the scope's parts."""
    scope = Scope("A", ("a",), None)

    assert option_key(scope, "B", max_parts=_MAX_PARTS) == ("a",)
    assert spelled_name(scope, "B") == "A"


def test_c_string_ends_at_a_zero_byte() -> None:
    """Text past a zero byte is left out, as apt's C strings end there."""
    assert as_c_string("a\0b") == "a"
