"""Tests for linux/files.py: kernel walks and glob patterns."""

from __future__ import annotations

from pathlib import Path

import pytest
from pyrsistencesniper.linux.context import build_context
from pyrsistencesniper.linux.files import (
    Listings,
    Place,
    _glob_part,
    _Wildcard,
    expand,
    located,
)
from pyrsistencesniper.posix.filesystem import PosixImage, encode_component

from ..plugins.linux.conftest import ACCOUNTS, linux_context
from ..plugins.linux.trees import linked_context
from ..posix.conftest import body_line, make_tree

_LINK_BACK_TO_ITS_FOLDER = {"/etc/ssh/d/a": "/etc/ssh/d"}
_DROP_INS = {"etc/ssh/d/a.conf": "", "etc/ssh/d/b.conf": ""}
_DROP_IN_FOLDER = Place("/etc/ssh/d", "/etc/ssh/d")
_NAME_OF_TWO_BYTE_CHARACTERS = "é" * 100


def _copied_link(tmp_path: Path) -> PosixImage:
    """Return a tree with a copy of /b at /a, which the bodyfile records as a link."""
    root = make_tree(tmp_path / "image", {"etc/passwd": ACCOUNTS, "a/x": "", "b/x": ""})
    lines = [
        body_line("/etc/passwd"),
        body_line("/b", "drwxr-xr-x"),
        body_line("/b/x"),
        body_line("/a", "lrwxrwxrwx", target="b"),
    ]
    make_tree(tmp_path, {"body.txt": "\n".join(lines) + "\n"})
    return build_context(root, metadata_file=tmp_path / "body.txt").filesystem


def _recorded_listings(
    filesystem: PosixImage, monkeypatch: pytest.MonkeyPatch
) -> list[str]:
    """Return the list of folders the tree is asked to list from now on."""
    listed: list[str] = []
    list_names = filesystem.list_names

    def recording(path: str) -> list[str]:
        """Note the folder and list it as the tree does."""
        listed.append(path)
        return list_names(path)

    monkeypatch.setattr(filesystem, "list_names", recording)
    return listed


def _recorded_parts(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Return the list of glob(7) parts translated from now on."""
    translated: list[str] = []
    glob_part = _glob_part

    def recording(part: str) -> str | _Wildcard:
        """Note the part and translate it as expand does."""
        translated.append(part)
        return glob_part(part)

    monkeypatch.setattr("pyrsistencesniper.linux.files._glob_part", recording)
    return translated


def _glob(tmp_path: Path, pattern: str, names: list[str]) -> list[str]:
    """Return what a glob(7) pattern names among files a collector stored below /d."""
    stored = ("/".join(map(encode_component, name.split("/"))) for name in names)
    filesystem = linux_context(
        tmp_path, {f"d/{name}": "" for name in stored}
    ).filesystem
    found = expand(filesystem, f"/d/{pattern}", glob=True)
    return [path.removeprefix("/d/") for path in found]


def test_pattern_without_wildcards_is_returned_unchanged(tmp_path: Path) -> None:
    """A plain path is its own expansion, even when the tree lacks the file."""
    filesystem = linux_context(tmp_path, {}).filesystem

    assert expand(filesystem, "/etc/ssh/sshd_config") == ["/etc/ssh/sshd_config"]


def test_star_matches_within_one_name(tmp_path: Path) -> None:
    """A star matches the names of one directory and stops at the next slash."""
    files = {
        "etc/ssh/sshd_config.d/10-first.conf": "",
        "etc/ssh/sshd_config.d/20-second.conf": "",
        "etc/ssh/sshd_config.d/notes.txt": "",
        "etc/ssh/sshd_config.d/nested/deep.conf": "",
    }
    filesystem = linux_context(tmp_path, files).filesystem

    assert expand(filesystem, "/etc/ssh/sshd_config.d/*.conf") == [
        "/etc/ssh/sshd_config.d/10-first.conf",
        "/etc/ssh/sshd_config.d/20-second.conf",
    ]


def test_question_mark_matches_one_character(tmp_path: Path) -> None:
    """A question mark stands for exactly one character of a name."""
    files = {
        "etc/rc2.d/S01agent": "",
        "etc/rcS.d/S01boot": "",
        "etc/rc.d/rc.local": "",
        "etc/rc10.d/S01late": "",
    }
    filesystem = linux_context(tmp_path, files).filesystem

    assert expand(filesystem, "/etc/rc?.d") == ["/etc/rc2.d", "/etc/rcS.d"]


def test_wildcards_match_names_in_their_exact_case(tmp_path: Path) -> None:
    """An image name differing from the pattern in case is left out on every host."""
    files = {"etc/rc2.d/S01agent": "", "etc/rc2.d/s02lower": ""}
    filesystem = linux_context(tmp_path, files).filesystem

    assert expand(filesystem, "/etc/rc2.d/S*") == ["/etc/rc2.d/S01agent"]


def test_two_wildcard_components_are_each_expanded(tmp_path: Path) -> None:
    """Each wildcard component is matched below every path the earlier ones found."""
    files = {
        "usr/lib/python3.11/site-packages/vendor.pth": "",
        "usr/lib/python3.12/site-packages/planted.pth": "",
        "usr/lib/python3.12/site-packages/six.py": "",
        "usr/lib/udev/site-packages/other.pth": "",
    }
    filesystem = linux_context(tmp_path, files).filesystem

    assert expand(filesystem, "/usr/lib/python3*/site-packages/*.pth") == [
        "/usr/lib/python3.11/site-packages/vendor.pth",
        "/usr/lib/python3.12/site-packages/planted.pth",
    ]


def test_links_that_lead_back_add_no_paths(tmp_path: Path) -> None:
    """A wildcard part keeps one path for each directory or file it really reaches."""
    links_back = {"/etc/ssh/d/a": "/etc/ssh/d", "/etc/ssh/d/b": "/etc/ssh/d"}
    filesystem = linked_context(tmp_path, {"etc/ssh/d/x": ""}, links_back).filesystem

    assert expand(filesystem, "/etc/ssh/d/*/*/*") == [
        "/etc/ssh/d/a/a/a",
        "/etc/ssh/d/a/a/x",
    ]
    assert len(expand(filesystem, "/etc/ssh/d" + "/*" * 14)) == 2


@pytest.mark.parametrize("glob", [False, True])
def test_pattern_longer_than_a_path_names_nothing(tmp_path: Path, glob: bool) -> None:
    """A pattern past the length the kernel accepts for a path names no file."""
    filesystem = linux_context(tmp_path, {"etc/ssh/sshd_config": ""}).filesystem

    assert expand(filesystem, "/etc/ssh/" + "[" * 4096 + "*", glob=glob) == []


def test_star_matches_a_leading_period_by_default(tmp_path: Path) -> None:
    """Without the glob(7) rules a star takes a name that starts with a period too."""
    files = {
        "etc/polkit-1/localauthority/.hidden.d/a.pkla": "",
        "etc/polkit-1/localauthority/50-local.d/b.pkla": "",
    }
    filesystem = linux_context(tmp_path, files).filesystem

    assert expand(filesystem, "/etc/polkit-1/localauthority/*") == [
        "/etc/polkit-1/localauthority/.hidden.d",
        "/etc/polkit-1/localauthority/50-local.d",
    ]


def test_bracket_is_an_ordinary_character_by_default(tmp_path: Path) -> None:
    """Without the glob(7) rules a part free of * and ? is its name, brackets too."""
    files = {"home/a[b]c/.local/lib/python3.12/x.pth": "", "home/abc/y": ""}
    filesystem = linux_context(tmp_path, files).filesystem

    assert expand(filesystem, "/home/a[b]c/.local/lib/python*") == [
        "/home/a[b]c/.local/lib/python3.12"
    ]


def test_name_holding_half_a_surrogate_pair_is_matched_like_any_other(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A name a Windows volume keeps with a lone surrogate is compared as bytes too."""
    filesystem = linux_context(tmp_path, {}).filesystem
    name = f"a{chr(0xD800)}.conf"

    def listing(path: str) -> list[str]:
        """Answer every directory with the one odd name."""
        return [name]

    monkeypatch.setattr(filesystem, "list_names", listing)

    assert expand(filesystem, "/d/*.conf", glob=True) == [f"/d/{name}"]


@pytest.mark.parametrize(
    ("pattern", "names", "expected"),
    [
        pytest.param(
            "*.conf",
            [".off.conf", "on.conf", "notes.txt"],
            ["on.conf"],
            id="star_passes_over_a_leading_period",
        ),
        pytest.param(
            ".*.conf", [".off.conf", "on.conf"], [".off.conf"], id="period_written_out"
        ),
        pytest.param(
            r"\.*.conf", [".off.conf"], [".off.conf"], id="period_behind_a_backslash"
        ),
        pytest.param("[.]off.conf", [".off.conf"], [], id="period_inside_a_set"),
        pytest.param(
            "?.conf",
            ["a.conf", "ab.conf", "\u00e4.conf"],
            ["a.conf"],
            id="question_mark_is_one_byte",
        ),
        pytest.param(
            "[0-9]0-hook.conf",
            ["10-hook.conf", "x0-hook.conf"],
            ["10-hook.conf"],
            id="range_of_a_set",
        ),
        pytest.param("[!a].conf", ["a.conf", "b.conf"], ["b.conf"], id="set_left_out"),
        pytest.param(
            "[^a].conf",
            ["^.conf", "a.conf", "b.conf"],
            ["^.conf", "a.conf"],
            id="caret_is_a_member",
        ),
        pytest.param(
            "[]a].conf",
            ["].conf", "a.conf", "b.conf"],
            ["].conf", "a.conf"],
            id="closing_bracket_first",
        ),
        pytest.param(
            r"[\]a].conf",
            ["].conf", "a.conf"],
            ["].conf", "a.conf"],
            id="closing_bracket_behind_a_backslash",
        ),
        pytest.param(
            "[a-].conf",
            ["-.conf", "a.conf", "b.conf"],
            ["-.conf", "a.conf"],
            id="hyphen_last",
        ),
        pytest.param("[c-a]x", ["bx"], [], id="range_that_runs_backwards"),
        pytest.param("[!c-a]", ["x", "yy"], ["x"], id="backward_range_left_out"),
        pytest.param(
            "[[:digit:]]0-hook.conf",
            ["10-hook.conf", "x0-hook.conf"],
            ["10-hook.conf"],
            id="named_class",
        ),
        pytest.param(
            "[[:upper:]a-c]", ["A", "b", "d"], ["A", "b"], id="class_beside_a_range"
        ),
        pytest.param("[[:nope:]]x", ["ax"], [], id="class_of_an_unknown_name"),
        pytest.param("[[:foo:]]", ["f", "o", "[", "foo"], [], id="unknown_class_alone"),
        pytest.param(
            "[[:Alpha:]]",
            ["A", "A]", "[]", ":]"],
            [":]", "A]", "[]"],
            id="class_name_with_an_upper_case_byte",
        ),
        pytest.param(
            "[[:zz:]]", ["z", "z]", "[]"], ["[]", "z]"], id="class_name_with_a_z"
        ),
        pytest.param(
            "[[:a1:]]", ["1]", "a]", "["], ["1]", "a]"], id="class_name_with_a_digit"
        ),
        pytest.param(
            "[[:digit]x",
            ["1x", ":x", "[x", "dx"],
            [":x", "[x", "dx"],
            id="class_without_its_end",
        ),
        pytest.param("x[[:alpha:]", ["xa", "x1"], ["xa"], id="set_that_stays_open"),
        pytest.param(
            "a*b*c",
            ["aXbYbZc", "abc", "abd"],
            ["aXbYbZc", "abc"],
            id="several_stars",
        ),
        pytest.param("a**c*", ["abc", "ac", "b"], ["abc", "ac"], id="stars_in_a_row"),
        pytest.param("?" * 256 + "*", ["a"], [], id="more_bytes_than_a_name_holds"),
        pytest.param(
            "*/x.conf",
            [".h/x.conf", "a.d/x.conf", "a/x.conf"],
            ["a.d/x.conf", "a/x.conf"],
            id="paths_in_the_order_of_their_bytes",
        ),
        pytest.param("[a.conf", ["[a.conf"], ["[a.conf"], id="bracket_without_an_end"),
        pytest.param(
            r"\*.conf", ["*.conf", "a.conf"], ["*.conf"], id="star_behind_a_backslash"
        ),
        pytest.param(r"x\y.conf", ["xy.conf"], ["xy.conf"], id="letter_behind_one"),
        pytest.param("a\\", ["a\\"], ["a\\"], id="backslash_at_the_end"),
        pytest.param(r"sub\/a", ["sub/a"], ["sub/a"], id="slash_behind_a_backslash"),
        pytest.param(
            r"s*\/a.conf",
            ["sub/a.conf"],
            ["sub/a.conf"],
            id="slash_behind_a_backslash_ends_a_wildcard_part",
        ),
        pytest.param(
            r"sub\/*.conf",
            ["sub/a.conf", "sub.conf"],
            ["sub/a.conf"],
            id="slash_behind_a_backslash_starts_a_wildcard_part",
        ),
        pytest.param(
            r"*\/a.conf", ["sub/a.conf"], ["sub/a.conf"], id="star_and_an_escaped_slash"
        ),
        pytest.param("./sub/./a", ["sub/a"], ["sub/a"], id="period_as_a_part"),
        pytest.param(
            "[a" + "€" * 1400 + "].conf",
            ["a.conf"],
            [],
            id="pattern_of_more_bytes_than_characters",
        ),
    ],
)
def test_glob_pattern_names_what_openssh_opens_for_it(
    tmp_path: Path, pattern: str, names: list[str], expected: list[str]
) -> None:
    """With the glob(7) rules a pattern names the paths sshd opens for an Include."""
    assert _glob(tmp_path, pattern, names) == expected


@pytest.mark.parametrize(
    ("pattern", "expected"),
    [
        pytest.param("a.conf/", ["a.conf"], id="slash"),
        pytest.param("a.conf//", ["a.conf"], id="two_slashes"),
        pytest.param("a.conf/.", ["a.conf"], id="period"),
        pytest.param("a.con*/", ["a.conf"], id="star_and_a_slash"),
        pytest.param("a.con[f]/", ["a.conf"], id="set_and_a_slash"),
        pytest.param("sub/", ["sub"], id="folder_and_a_slash"),
        pytest.param(
            "*/", ["a.conf", "sub"], id="star_and_a_slash_over_a_file_and_a_folder"
        ),
    ],
)
def test_slashes_or_a_period_closing_a_glob_pattern_are_dropped(
    tmp_path: Path, pattern: str, expected: list[str]
) -> None:
    """A glob(7) pattern's closing slashes or period are dropped, as systemd does."""
    assert _glob(tmp_path, pattern, ["a.conf", "sub/x"]) == expected


@pytest.mark.parametrize(
    ("dot_entries", "expected"),
    [
        pytest.param(True, ["/etc/ssh/sub/../x.conf"], id="asked_for"),
        pytest.param(False, [], id="left_out"),
    ],
)
def test_part_opening_with_a_period_matches_the_parent_entry_when_asked(
    tmp_path: Path, dot_entries: bool, expected: list[str]
) -> None:
    """OpenSSH's glob tests . and .. against a part that opens with a period."""
    files = {"etc/ssh/sub/keep": "", "etc/ssh/x.conf": ""}
    filesystem = linux_context(tmp_path, files).filesystem
    pattern = "/etc/ssh/sub/.?/x.conf"

    found = expand(filesystem, pattern, glob=True, dot_entries=dot_entries)

    assert found == expected


@pytest.mark.parametrize("pattern", ["/etc/ssh/absent/.*", "/etc/ssh/keep/.*"])
def test_dot_entries_belong_to_folders_alone(tmp_path: Path, pattern: str) -> None:
    """A missing folder or a file holds no . or .. entry for a pattern to match."""
    filesystem = linux_context(tmp_path, {"etc/ssh/keep": ""}).filesystem

    assert expand(filesystem, pattern, glob=True, dot_entries=True) == []


@pytest.mark.parametrize("glob", [False, True])
@pytest.mark.parametrize(
    ("size", "named"),
    [
        pytest.param(4095, True, id="one_byte_short"),
        pytest.param(4096, False, id="full"),
    ],
)
def test_pattern_of_4096_bytes_names_nothing(
    tmp_path: Path, glob: bool, size: int, named: bool
) -> None:
    """A pattern names its path up to 4095 bytes, the most glob() and systemd take."""
    filesystem = linux_context(tmp_path, {}).filesystem
    pattern = "/d/" + "a" * (size - 3)

    assert expand(filesystem, pattern, glob=glob) == ([pattern] if named else [])


def test_folder_reached_again_through_a_parent_step_is_listed_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Paths that a step up leads back to one folder list that folder once."""
    names = {f"etc/ssh/d{number}/x": "" for number in range(5)}
    filesystem = linux_context(
        tmp_path, {**names, "etc/ssh/sshd_config": ""}
    ).filesystem
    listed = _recorded_listings(filesystem, monkeypatch)

    found = expand(filesystem, "/etc/ssh" + "/*/.." * 20 + "/*")

    assert [path.rpartition("/")[2] for path in found] == [
        *(f"d{number}" for number in range(5)),
        "sshd_config",
    ]
    assert listed == ["/etc/ssh"]


def test_step_up_from_a_file_leads_nowhere(tmp_path: Path) -> None:
    """The kernel refuses .. behind a file, so such a path names nothing."""
    files = {"etc/ssh/f0": "", "etc/ssh/sshd_config": ""}
    filesystem = linux_context(tmp_path, files).filesystem

    assert expand(filesystem, "/etc/ssh/f*/../*") == []
    assert located(filesystem, "/etc/ssh/f0/../sshd_config") is None


@pytest.mark.parametrize(
    ("parts", "expected"),
    [
        pytest.param(40, ["/a" * 40, "/a" * 39 + "/x"], id="forty_links"),
        pytest.param(41, ["/a" * 40 + "/x"], id="one_link_too_many"),
        pytest.param(42, [], id="nothing_left"),
    ],
)
def test_pattern_through_a_link_to_its_folder_stops_at_forty_links(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, parts: int, expected: list[str]
) -> None:
    """A path crossing more than 40 links is left out, and the folder is listed once."""
    filesystem = linked_context(
        tmp_path, {"etc/ssh/d/x": ""}, _LINK_BACK_TO_ITS_FOLDER
    ).filesystem
    listed = _recorded_listings(filesystem, monkeypatch)

    found = expand(filesystem, "/etc/ssh/d" + "/*" * parts)

    assert found == [f"/etc/ssh/d{path}" for path in expected]
    assert listed.count("/etc/ssh/d") == 1


@pytest.mark.parametrize(
    ("links", "found"),
    [pytest.param(40, True, id="forty_links"), pytest.param(41, False, id="one_more")],
)
def test_path_through_more_than_forty_links_leads_nowhere(
    tmp_path: Path, links: int, found: bool
) -> None:
    """A path is located through at most 40 links, the most the kernel follows."""
    filesystem = linked_context(
        tmp_path, {"etc/ssh/d/x": ""}, _LINK_BACK_TO_ITS_FOLDER
    ).filesystem

    place = located(filesystem, "/etc/ssh/d" + "/a" * links + "/x")

    assert place == (Place("/etc/ssh/d/x", "/etc/ssh/d/x", links) if found else None)


def test_name_a_listed_folder_lacks_is_looked_up_in_its_listing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A folder a pattern listed answers for its names without asking the tree."""
    filesystem = linux_context(tmp_path, _DROP_INS).filesystem
    listings = Listings()
    expand(filesystem, "/etc/ssh/d/*", listings=listings)
    resolved: list[str] = []
    resolve = filesystem.resolve

    def recording(path: str) -> str:
        """Note the path and resolve it as the tree does."""
        resolved.append(path)
        return resolve(path)

    monkeypatch.setattr(filesystem, "resolve", recording)

    assert located(filesystem, "/etc/ssh/d/c.conf", listings=listings) is None
    assert "/etc/ssh/d/c.conf" not in resolved


def test_parts_after_one_that_matches_nothing_are_left_unread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Once a wildcard part leaves no path, the parts behind it stay untranslated."""
    filesystem = linux_context(tmp_path, {}).filesystem
    translated = _recorded_parts(monkeypatch)

    assert expand(filesystem, "/absent/?a/?b/?c", glob=True) == []
    assert translated == ["absent", "?a"]


def test_patterns_sharing_listings_list_a_folder_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two patterns given the same listings list the folder they share once."""
    filesystem = linux_context(tmp_path, _DROP_INS).filesystem
    listed = _recorded_listings(filesystem, monkeypatch)
    listings = Listings()

    first = expand(filesystem, "/etc/ssh/d/a*", listings=listings)
    second = expand(filesystem, "/etc/ssh/d/b*", listings=listings)

    assert (first, second) == (["/etc/ssh/d/a.conf"], ["/etc/ssh/d/b.conf"])
    assert listed == ["/etc/ssh/d"]


def test_pattern_past_the_count_of_its_listings_names_nothing(tmp_path: Path) -> None:
    """Listings with a count let wildcard parts look at that many folders and names."""
    filesystem = linux_context(tmp_path, _DROP_INS).filesystem
    listings = Listings(3)

    first = expand(filesystem, "/etc/ssh/d/*", listings=listings)
    spent_after_first = listings.spent
    second = expand(filesystem, "/etc/ssh/d/*", listings=listings)

    assert first == ["/etc/ssh/d/a.conf", "/etc/ssh/d/b.conf"]
    assert (spent_after_first, second, listings.spent) == (False, [], True)


def test_path_longer_than_a_path_can_be_is_left_out(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A path that a pattern would lengthen past 4095 bytes is left out."""
    filesystem = linux_context(tmp_path, {}).filesystem
    name = "n" * 250
    monkeypatch.setattr(filesystem, "list_names", lambda path: [name])

    assert expand(filesystem, "/*" * 16) == ["/" + "/".join([name] * 16)]
    assert expand(filesystem, "/*" * 17) == []
    assert expand(filesystem, "/*" * 16 + "/" + "x" * 100 + "/*") == []


@pytest.mark.parametrize("glob", [False, True])
@pytest.mark.parametrize(
    ("last", "named"),
    [
        pytest.param(254, True, id="4095_bytes"),
        pytest.param(255, False, id="4096_bytes"),
    ],
)
def test_pattern_names_a_path_of_4095_bytes_at_most(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, glob: bool, last: int, named: bool
) -> None:
    """A path a pattern spells counts its bytes against the 4095 the kernel takes."""
    filesystem = linux_context(tmp_path, {}).filesystem

    def listing(path: str) -> list[str]:
        """Answer each folder with one name of 255 bytes, the deepest with the last."""
        return ["n" * (last if path.count("/") == 15 else 255)]

    monkeypatch.setattr(filesystem, "list_names", listing)

    found = expand(filesystem, "/*" * 16, glob=glob)

    assert [len(path) for path in found] == ([4095] if named else [])


@pytest.mark.parametrize(
    ("path", "found"),
    [
        pytest.param("/d" + "/." * 2045 + "//f", True, id="4095_bytes"),
        pytest.param("/d" + "/." * 2046 + "/f", False, id="4096_bytes"),
        pytest.param(
            "/d" + "/." * 1950 + "/" + _NAME_OF_TWO_BYTE_CHARACTERS,
            False,
            id="4103_bytes_in_4003_characters",
        ),
    ],
)
def test_path_of_more_than_4095_bytes_leads_nowhere(
    tmp_path: Path, path: str, found: bool
) -> None:
    """The kernel takes a path of 4095 bytes at most, a character counting its bytes."""
    files = {"d/f": "", f"d/{_NAME_OF_TWO_BYTE_CHARACTERS}": ""}
    filesystem = linux_context(tmp_path, files).filesystem

    assert (located(filesystem, path) is not None) is found


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        pytest.param(
            "/lib/x.so", Place("/usr/lib/x.so", "/usr/lib/x.so", 1), id="link"
        ),
        pytest.param(
            "/usr/lib/../lib/x.so",
            Place("/usr/lib/x.so", "/usr/lib/x.so"),
            id="step_up",
        ),
        pytest.param("/lib/y.so", None, id="missing_file"),
        pytest.param("/opt/../lib/x.so", None, id="step_up_from_a_missing_folder"),
        pytest.param("/a" * 2049, None, id="longer_than_a_path"),
    ],
)
def test_located_path_leads_where_its_links_go(
    tmp_path: Path, path: str, expected: Place | None
) -> None:
    """A path leads to its file through links and steps up, or nowhere at a gap."""
    context = linked_context(tmp_path, {"usr/lib/x.so": ""}, {"/lib": "usr/lib"})

    assert located(context.filesystem, path) == expected


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        pytest.param("/etc/ssh/x.conf/", None, id="file_behind_a_slash"),
        pytest.param("/etc/ssh/x.conf/.", None, id="file_behind_a_period"),
        pytest.param("/etc/ssh/d/", _DROP_IN_FOLDER, id="folder_behind_a_slash"),
        pytest.param("/etc/ssh/d/.", _DROP_IN_FOLDER, id="folder_behind_a_period"),
        pytest.param("/", Place("/", "/"), id="root"),
    ],
)
def test_path_ending_in_a_slash_or_period_leads_to_a_folder_alone(
    tmp_path: Path, path: str, expected: Place | None
) -> None:
    """A slash or a period behind the last name asks the kernel for a directory."""
    files = {"etc/ssh/x.conf": "", "etc/ssh/d/y.conf": ""}
    filesystem = linux_context(tmp_path, files).filesystem

    assert located(filesystem, path) == expected


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        pytest.param("a", None, id="file_behind_a_slash"),
        pytest.param("b", None, id="file_behind_a_period"),
        pytest.param("c", None, id="file_behind_a_slash_of_an_absolute_target"),
        pytest.param(
            "e",
            Place("/etc/ssh/d/sub", "/etc/ssh/d/sub", 1),
            id="folder_behind_a_slash",
        ),
    ],
)
def test_link_whose_target_ends_in_a_slash_or_period_leads_to_a_folder_alone(
    tmp_path: Path, name: str, expected: Place | None
) -> None:
    """A slash or a period closing a link's target asks the kernel for a directory."""
    files = {"etc/ssh/d/x.conf": "", "etc/ssh/d/sub/keep": ""}
    links = {
        "/etc/ssh/d/a": "x.conf/",
        "/etc/ssh/d/b": "x.conf/.",
        "/etc/ssh/d/c": "/etc/ssh/d/x.conf/",
        "/etc/ssh/d/e": "sub/",
    }
    filesystem = linked_context(tmp_path, files, links).filesystem
    path = f"/etc/ssh/d/{name}"

    assert located(filesystem, path) == expected
    assert expand(filesystem, f"/etc/ssh/d/[{name}]", glob=True) == (
        [] if expected is None else [path]
    )


@pytest.mark.parametrize(
    ("ending", "named"),
    [pytest.param("/*", "/f", id="wildcard_last"), pytest.param("/f", "/f", id="name")],
)
def test_names_behind_a_wildcard_part_are_walked_once_for_all_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ending: str, named: str
) -> None:
    """The paths of a wildcard part take each further name together, merged by place."""
    folders = {f"etc/ssh/d/n{number:02}/f": "" for number in range(30)}
    filesystem = linux_context(tmp_path, {**folders, "etc/ssh/d/d0/f": ""}).filesystem
    asked: list[str] = []
    is_directory = Listings.is_directory

    def recording(listings: Listings, image: PosixImage, path: str) -> bool:
        """Note the path and answer as the listings do."""
        asked.append(path)
        return is_directory(listings, image, path)

    monkeypatch.setattr(Listings, "is_directory", recording)
    run = "/../d0" * 20
    folders_above_the_wildcard = "/etc/ssh/d".count("/")
    paths = len(folders) + 1
    run_names = run.count("/")

    found = expand(filesystem, f"/etc/ssh/d/*{run}{ending}", glob=True)

    assert found == [f"/etc/ssh/d/d0{run}{named}"]
    assert len(asked) <= folders_above_the_wildcard + paths + run_names


def test_long_part_against_long_names_takes_the_looks_of_its_work(
    tmp_path: Path,
) -> None:
    """A test comparing many bytes behind a star with long names costs more looks."""
    names = ["a" * 99 + "x", "a" * 99 + "y"]
    filesystem = linux_context(tmp_path, {f"d/{name}": "" for name in names}).filesystem
    cheap, costly = Listings(10), Listings(10)

    assert expand(filesystem, "/d/*x", glob=True, listings=cheap) == [f"/d/{names[0]}"]
    assert (
        expand(filesystem, "/d/*" + "a" * 100 + "x", glob=True, listings=costly) == []
    )
    assert (cheap.spent, costly.spent) == (False, True)


def test_part_that_several_patterns_share_is_read_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Patterns sharing listings translate a part they have in common a single time."""
    filesystem = linux_context(tmp_path, _DROP_INS).filesystem
    translated = _recorded_parts(monkeypatch)
    listings = Listings()

    for _ in range(3):
        expand(filesystem, "/etc/ssh/d/[ab].conf", glob=True, listings=listings)

    assert translated == ["etc", "ssh", "d", "[ab].conf"]


def test_folder_deep_in_the_tree_costs_looks_that_grow_with_its_depth(
    tmp_path: Path,
) -> None:
    """The first question about a path costs looks by the square of its depth."""
    filesystem = linux_context(tmp_path, {"x/" * 39 + "f": ""}).filesystem
    shallow, deep = Listings(64), Listings(64)

    assert expand(filesystem, "/x/x/[x]", glob=True, listings=shallow) == ["/x/x/x"]
    assert expand(filesystem, "/x" * 38 + "/[x]", glob=True, listings=deep) == []
    assert (shallow.spent, deep.spent) == (False, True)


def test_walk_past_its_count_names_nothing_it_has_to_ask_about(tmp_path: Path) -> None:
    """Once the count is spent, the tree is asked nothing more and new paths fail."""
    filesystem = _copied_link(tmp_path)
    listings = Listings(0)
    known = located(filesystem, "/b/x", listings=listings)
    listings.look(1)

    assert known == Place("/b/x", "/b/x")
    assert located(filesystem, "/a/x", listings=listings) is None
    assert listings.names(filesystem, "/etc") == {}
    assert listings.is_directory(filesystem, "/etc") is False
    assert expand(filesystem, "/b/*", glob=True, listings=listings) == []


def test_copy_the_tree_holds_of_a_link_leads_to_the_path_on_the_host(
    tmp_path: Path,
) -> None:
    """A folder the bodyfile records as a link is read in the tree, by its host path."""
    filesystem = _copied_link(tmp_path)

    assert located(filesystem, "/a/x") == Place("/a/x", "/b/x")
    assert expand(filesystem, "/[ab]/x", glob=True) == ["/a/x"]


@pytest.mark.parametrize(
    ("names", "found"),
    [pytest.param(20, True, id="forty_links"), pytest.param(21, False, id="one_more")],
)
def test_each_link_of_a_chain_counts_toward_the_limit(
    tmp_path: Path, names: int, found: bool
) -> None:
    """A name whose link leads through another link crosses two of the 40 links."""
    files = {"etc/ssh/d/x.conf": "", "etc/ssh/e/keep": ""}
    links = {"/etc/ssh/d/a": "/etc/ssh/e/b", "/etc/ssh/e/b": "/etc/ssh/d"}
    filesystem = linked_context(tmp_path, files, links).filesystem

    place = located(filesystem, "/etc/ssh/d" + "/a" * names + "/x.conf")
    expanded = expand(filesystem, "/etc/ssh/d" + "/*" * names + "/x.conf", glob=True)

    real = "/etc/ssh/d/x.conf"
    assert place == (Place(real, real, 2 * names) if found else None)
    assert expanded == (["/etc/ssh/d" + "/a" * names + "/x.conf"] if found else [])


def test_paths_of_a_wildcard_part_take_a_look_for_each_further_name(
    tmp_path: Path,
) -> None:
    """Each path a wildcard part found costs a look for every name it walks on to."""
    filesystem = linux_context(tmp_path, {"d/a/x": "", "d/b/x": ""}).filesystem
    enough, short = Listings(5), Listings(4)

    assert expand(filesystem, "/d/*/x", glob=True, listings=enough) == [
        "/d/a/x",
        "/d/b/x",
    ]
    assert expand(filesystem, "/d/*/x", glob=True, listings=short) == []
    assert (enough.spent, short.spent) == (False, True)
