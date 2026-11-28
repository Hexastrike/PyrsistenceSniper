"""Tests for the XDG autostart entry check (T1547.013)."""

from __future__ import annotations

from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.linux.T1547.xdg_autostart import XdgAutostart

from .conftest import linux_context

_SYSTEM_FOLDER = "etc/xdg/autostart"
_SYSTEM_ENTRY = f"{_SYSTEM_FOLDER}/agent.desktop"
_USER_FOLDER = "home/alice/.config/autostart"
_GNOME_FOLDER = "usr/share/gnome/autostart"
_UBUNTU_SESSION_ENTRY = "etc/xdg/xdg-ubuntu/autostart/planted.desktop"
_ENTRY = """\
[Desktop Entry]
Type=Application
Name=Agent
Exec=/opt/agent --tray
Hidden=false
"""
_SYNC_ENTRY = "[Desktop Entry]\nExec=/home/alice/.cache/sync\n"
_HEAD = "[Desktop Entry]\nType=Application\n"
_EXEC = "Exec=/opt/implant\n"
_CARRIAGE_RETURN_BEFORE_EXEC = _HEAD + "X-Note=1\r" + _EXEC
_NUL_BEFORE_EXEC = _HEAD + "X-Note=1\x00" + _EXEC
_TWO_EXEC_LINES = _HEAD + "Exec=/opt/first\nExec=/opt/last\n"
_ESCAPED_EXEC = _HEAD + "Exec=/opt/my\\sapp\\t--dir=c:\\\\tools\n"
_REFUSED_ESCAPE_THEN_EXEC = _HEAD + "Exec=/opt/a\\qb\nExec=/opt/last\n"


def _rows(tmp_path: Path, entries: dict[str, str]) -> list[tuple[str, str]]:
    """Return the file name and value of each row for entries in alice's folder."""
    files = {f"{_USER_FOLDER}/{name}": text for name, text in entries.items()}
    findings = XdgAutostart(linux_context(tmp_path, files)).run()
    return [(finding.path.rpartition("/")[2], finding.value) for finding in findings]


def _byte_rows(tmp_path: Path, entries: dict[str, bytes]) -> list[tuple[str, str]]:
    """Return the file name and value of each row for raw entries in alice's folder."""
    for name, content in entries.items():
        target = tmp_path / "image" / _USER_FOLDER / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)
    findings = XdgAutostart(linux_context(tmp_path, {})).run()
    return [(finding.path.rpartition("/")[2], finding.value) for finding in findings]


def _gnome_rows(tmp_path: Path, text: str) -> list[str]:
    """Return the value of each row for one entry in the gnome data folder."""
    context = linux_context(tmp_path, {f"{_GNOME_FOLDER}/agent.desktop": text})
    return [finding.value for finding in XdgAutostart(context).run()]


def test_entry_is_a_row_with_its_exec_line_as_value(tmp_path: Path) -> None:
    """The Exec line is the value; a system entry is root access, a user's is user."""
    context = linux_context(
        tmp_path,
        {
            _SYSTEM_ENTRY: _ENTRY,
            f"{_USER_FOLDER}/sync.desktop": _SYNC_ENTRY,
        },
    )

    findings = XdgAutostart(context).run()

    assert [(f.path, f.value, f.access_gained) for f in findings] == [
        (f"/{_SYSTEM_ENTRY}", "/opt/agent --tray", AccessLevel.ROOT),
        (f"/{_USER_FOLDER}/sync.desktop", "/home/alice/.cache/sync", AccessLevel.USER),
    ]


def test_hidden_entry_is_left_out(tmp_path: Path) -> None:
    """An entry marked Hidden=true is deleted for the session and yields no finding."""
    hidden = _ENTRY.replace("Hidden=false", "Hidden=true")
    context = linux_context(tmp_path, {_SYSTEM_ENTRY: hidden})

    assert XdgAutostart(context).run() == []


def test_entry_without_exec_is_left_out(tmp_path: Path) -> None:
    """An entry that names no Exec program starts nothing and yields no finding."""
    text = "[Desktop Entry]\nType=Application\nName=Agent\n"
    context = linux_context(tmp_path, {_SYSTEM_ENTRY: text})

    assert XdgAutostart(context).run() == []


def test_exec_outside_the_desktop_entry_section_is_left_out(tmp_path: Path) -> None:
    """An action section's Exec key starts nothing at login and yields no finding."""
    text = _HEAD + "Name=Agent\n\n[Desktop Action Quit]\nExec=/opt/agent --quit\n"
    context = linux_context(tmp_path, {_SYSTEM_ENTRY: text})

    assert XdgAutostart(context).run() == []


def test_entry_padded_past_the_size_limit_is_recorded_as_lost(tmp_path: Path) -> None:
    """An entry padded past the limit yields no finding and is named in the ledger."""
    padded = _ENTRY + "#" * (1 << 20)
    context = linux_context(tmp_path, {_SYSTEM_ENTRY: padded})

    assert XdgAutostart(context).run() == []
    (failure,) = ledger.failures()
    assert (failure.check_id, failure.artifact) == (
        "xdg_autostart",
        f"/{_SYSTEM_ENTRY}",
    )
    assert "exceeds 1048576 bytes" in failure.error


def test_backslash_before_the_exec_line_leaves_the_entry_in_use(tmp_path: Path) -> None:
    """A key or comment line ending in a backslash leaves the next Exec line a row."""
    rows = _rows(
        tmp_path,
        {
            "comment.desktop": _HEAD + "# c:\\tools\\\n" + _EXEC,
            "key.desktop": _HEAD + "X-Note=keep\\\n" + _EXEC,
            "semicolon.desktop": _HEAD + "; note \\\n" + _EXEC,
            "two.desktop": _HEAD + "X-Note=keep\\\\\n" + _EXEC,
        },
    )

    assert rows == [
        ("comment.desktop", "/opt/implant"),
        ("key.desktop", "/opt/implant"),
        ("semicolon.desktop", "/opt/implant"),
        ("two.desktop", "/opt/implant"),
    ]


def test_break_other_than_a_newline_stays_inside_the_exec_line(tmp_path: Path) -> None:
    """GLib ends a line at a newline, so text behind another break is Exec value."""
    rows = _rows(
        tmp_path,
        {
            "feed.desktop": _HEAD + "Exec=/opt/implant \x0cHidden=true\n",
            "return.desktop": _HEAD + "Exec=/opt/implant \rHidden=true\n",
        },
    )

    assert rows == [
        ("feed.desktop", "/opt/implant \x0cHidden=true"),
        ("return.desktop", "/opt/implant \rHidden=true"),
    ]


def test_continued_exec_line_is_reported_as_systemd_joins_it(tmp_path: Path) -> None:
    """systemd joins the line behind a backslash onto Exec and skips a comment line."""
    rows = _rows(
        tmp_path,
        {
            "comment.desktop": _HEAD + "Exec=/opt/implant \\\n# note\nHidden=true\n",
            "plain.desktop": _HEAD + "Exec=/opt/implant \\\nHidden=true\n",
        },
    )

    assert rows == [
        ("comment.desktop", "/opt/implant  Hidden=true"),
        ("plain.desktop", "/opt/implant  Hidden=true"),
    ]


def test_hidden_line_a_reader_takes_for_another_key_keeps_the_entry(
    tmp_path: Path,
) -> None:
    """A Hidden line GLib or systemd takes for another key leaves the entry a row."""
    rows = _rows(
        tmp_path,
        {
            "continued.desktop": (
                _HEAD + "# note \\\n" + _EXEC + "X-Note=keep \\\nHidden=true\n"
            ),
            "feed.desktop": _HEAD + _EXEC + "\x0cHidden=true\n",
            "tab.desktop": _HEAD + _EXEC + "\x0bHidden=true\n",
        },
    )

    assert rows == [
        ("continued.desktop", "/opt/implant"),
        ("feed.desktop", "/opt/implant"),
        ("tab.desktop", "/opt/implant"),
    ]


def test_exec_line_one_reader_alone_finds_is_reported(tmp_path: Path) -> None:
    """An Exec line only systemd or only GLib takes for a line of its own is a row."""
    rows = _rows(
        tmp_path,
        {
            "cut.desktop": (
                "[Desktop Entry]\x00junk\nType=Application\n\x0cExec=/opt/implant\n"
            ),
            "mark.desktop": "\ufeff" + _HEAD + _EXEC,
            "marked.desktop": _HEAD + "\ufeff" + _EXEC,
            "nul.desktop": _NUL_BEFORE_EXEC,
            "return.desktop": _CARRIAGE_RETURN_BEFORE_EXEC,
        },
    )

    assert rows == [
        ("cut.desktop", "/opt/implant"),
        ("mark.desktop", "/opt/implant"),
        ("marked.desktop", "/opt/implant"),
        ("nul.desktop", "/opt/implant"),
        ("return.desktop", "/opt/implant"),
    ]


def test_nul_byte_closes_a_systemd_line_end(tmp_path: Path) -> None:
    """A newline then a NUL is one line end to systemd, a NUL then a newline is two."""
    rows = _rows(
        tmp_path,
        {
            "joined.desktop": _NUL_BEFORE_EXEC + "X-Note=keep \\\n\x00Hidden=true\n",
            "split.desktop": _NUL_BEFORE_EXEC + "X-Note=keep \\\x00\nHidden=true\n",
        },
    )

    assert rows == [("joined.desktop", "/opt/implant")]


def test_two_exec_lines_are_a_row_for_each_reader(tmp_path: Path) -> None:
    """GLib starts the last Exec line and systemd the first, so each is a row."""
    rows = _rows(tmp_path, {"twice.desktop": _TWO_EXEC_LINES})

    assert rows == [("twice.desktop", "/opt/last"), ("twice.desktop", "/opt/first")]


def test_entry_both_readers_read_alike_is_one_row(tmp_path: Path) -> None:
    """Windows line ends and a group named twice give one row with the Exec line."""
    rows = _rows(
        tmp_path,
        {
            "crlf.desktop": (
                "[Desktop Entry]\r\nExec=/opt/agent --tray\r\nHidden=false\r\n"
            ),
            "split.desktop": (
                _HEAD
                + "[Desktop Action Quit]\nExec=/opt/agent --quit\n[Desktop Entry]\n"
                + _EXEC
            ),
        },
    )

    assert rows == [
        ("crlf.desktop", "/opt/agent --tray"),
        ("split.desktop", "/opt/implant"),
    ]


def test_hidden_in_another_spelling_leaves_the_entry_in_use(tmp_path: Path) -> None:
    """GLib starts an entry whose Hidden says True, TRUE or yes, so each is a row."""
    rows = _rows(
        tmp_path,
        {
            "capital.desktop": _HEAD + _EXEC + "Hidden=True\n",
            "upper.desktop": _HEAD + _EXEC + "Hidden=TRUE\n",
            "word.desktop": _HEAD + _EXEC + "Hidden=yes\n",
        },
    )

    assert rows == [
        ("capital.desktop", "/opt/implant"),
        ("upper.desktop", "/opt/implant"),
        ("word.desktop", "/opt/implant"),
    ]


def test_hidden_true_with_blanks_behind_it_is_left_out(tmp_path: Path) -> None:
    """Blanks behind Hidden=true change nothing: the entry yields no finding."""
    assert _rows(tmp_path, {"agent.desktop": _HEAD + _EXEC + "Hidden=true \t\n"}) == []


def test_last_hidden_line_decides(tmp_path: Path) -> None:
    """A Hidden=false behind a Hidden=true shows the entry again, so it is a row."""
    text = _HEAD + _EXEC + "Hidden=true\nHidden=false\n"

    assert _rows(tmp_path, {"agent.desktop": text}) == [
        ("agent.desktop", "/opt/implant")
    ]


def test_session_folder_below_etc_xdg_is_read(tmp_path: Path) -> None:
    """Ubuntu searches /etc/xdg/xdg-<session>, so its entries are rows."""
    context = linux_context(
        tmp_path,
        {
            _UBUNTU_SESSION_ENTRY: _SYNC_ENTRY,
            "etc/xdg/xdg-ubuntu/menus/other.desktop": _SYNC_ENTRY,
            "etc/xdg/systemd/autostart/other.desktop": _SYNC_ENTRY,
        },
    )

    findings = XdgAutostart(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        (f"/{_UBUNTU_SESSION_ENTRY}", AccessLevel.ROOT),
    ]


def test_gnome_and_suse_autostart_folders_are_read(tmp_path: Path) -> None:
    """The folders gnome-session and SUSE add to the search are read as root's."""
    folders = (
        "usr/local/etc/xdg/autostart",
        "etc/opt/gnome/xdg/autostart",
        "etc/opt/kde4/xdg/autostart",
        "etc/opt/kde3/xdg/autostart",
        "usr/local/share/gnome/autostart",
        _GNOME_FOLDER,
    )
    context = linux_context(
        tmp_path, {f"{folder}/planted.desktop": _ENTRY for folder in folders}
    )

    findings = XdgAutostart(context).run()

    assert [(f.path, f.access_gained) for f in findings] == [
        (f"/{folder}/planted.desktop", AccessLevel.ROOT) for folder in folders
    ]


@pytest.mark.parametrize("name", ["updater", "bak", "agent.sh", "agent.desktop.conf"])
def test_entry_named_without_the_desktop_suffix_is_read_by_systemd(
    tmp_path: Path, name: str
) -> None:
    """systemd's generator reads a file of any name that marks no backup."""
    assert _rows(tmp_path, {name: _HEAD + _EXEC}) == [(name, "/opt/implant")]


def test_row_of_an_entry_without_the_suffix_names_a_desktop_entry(
    tmp_path: Path,
) -> None:
    """The description of each row speaks of desktop entries, whatever their name."""
    context = linux_context(tmp_path, {f"{_SYSTEM_FOLDER}/updater": _HEAD + _EXEC})

    (finding,) = XdgAutostart(context).run()

    assert (finding.path, finding.access_gained) == (
        f"/{_SYSTEM_FOLDER}/updater",
        AccessLevel.ROOT,
    )
    assert "every desktop entry in the autostart directories" in finding.description


@pytest.mark.parametrize(
    "name",
    [
        ".updater",
        "updater~",
        "updater.bak",
        "updater.dpkg-old",
        "lost+found",
        "agent.desktop.bak",
    ],
)
def test_hidden_and_backup_names_are_skipped(tmp_path: Path, name: str) -> None:
    """systemd passes over dot names, backups and lost+found; GLib wants .desktop."""
    assert _rows(tmp_path, {name: _HEAD + _EXEC}) == []


def test_dot_named_entry_is_read_by_glib_alone(tmp_path: Path) -> None:
    """systemd passes over a dot name, so GLib's reading of that entry counts alone."""
    rows = _rows(
        tmp_path,
        {
            ".agent.desktop": _HEAD + _EXEC,
            ".return.desktop": _CARRIAGE_RETURN_BEFORE_EXEC,
        },
    )

    assert rows == [(".agent.desktop", "/opt/implant")]


def test_gnome_session_folder_needs_the_desktop_suffix(tmp_path: Path) -> None:
    """systemd skips gnome/autostart, and gnome-session reads its .desktop names."""
    context = linux_context(
        tmp_path,
        {
            f"{_GNOME_FOLDER}/agent.desktop": _ENTRY,
            f"{_GNOME_FOLDER}/updater": _HEAD + _EXEC,
        },
    )

    findings = XdgAutostart(context).run()

    assert [f.path for f in findings] == [f"/{_GNOME_FOLDER}/agent.desktop"]


def test_hidden_set_to_one_is_left_out(tmp_path: Path) -> None:
    """GLib and systemd both read Hidden=1 as true, so the entry yields no finding."""
    assert _rows(tmp_path, {"agent.desktop": _HEAD + _EXEC + "Hidden=1\n"}) == []


def test_systemd_starts_an_entry_whose_hidden_value_is_false(tmp_path: Path) -> None:
    """systemd hides an entry unless Hidden is a false boolean, spelled in any case."""
    values = ("False", "no", "OFF", "0", "yes", "1", "bogus", "")
    entries = {
        f"entry-{value}": _HEAD + _EXEC + f"Hidden={value}\n" for value in values
    }

    rows = _rows(tmp_path, entries)

    assert rows == [
        ("entry-0", "/opt/implant"),
        ("entry-False", "/opt/implant"),
        ("entry-OFF", "/opt/implant"),
        ("entry-no", "/opt/implant"),
    ]


def test_hidden_value_systemd_fails_to_read_hides_the_entry(tmp_path: Path) -> None:
    """systemd hides an entry at a Hidden value it fails to read, whatever follows."""
    rows = _rows(
        tmp_path,
        {
            "bogus-then-no": _HEAD + _EXEC + "Hidden=bogus\nHidden=no\n",
            "yes-then-no": _HEAD + _EXEC + "Hidden=yes\nHidden=no\n",
        },
    )

    assert rows == [("yes-then-no", "/opt/implant")]


def test_continued_line_ending_the_file_is_read_by_systemd(tmp_path: Path) -> None:
    """systemd parses the continued line a file ends with, so its Exec line is a row."""
    rows = _rows(tmp_path, {"updater": _HEAD + "Exec=/opt/implant \\"})

    assert rows == [("updater", "/opt/implant")]


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("[Desktop Entry]\n" + _EXEC, id="no_type"),
        pytest.param("[Desktop Entry]\nType=Link\n" + _EXEC, id="link"),
        pytest.param("[Desktop Entry]\nType=application\n" + _EXEC, id="lower_case"),
        pytest.param(
            "[Desktop Entry]\nType=Link\nType=Application\n" + _EXEC, id="link_first"
        ),
        pytest.param(_HEAD + _EXEC + "X-systemd-skip=true\n", id="skip_true"),
        pytest.param(_HEAD + _EXEC + "X-systemd-skip=1\n", id="skip_one"),
        pytest.param(_HEAD + _EXEC + "X-systemd-skip=bogus\n", id="skip_unreadable"),
        pytest.param(_HEAD + _EXEC + "[Other]x\n", id="bad_group_line"),
        pytest.param(_HEAD + _EXEC + "[\n", id="bracket_alone"),
    ],
)
def test_entry_systemd_skips_yields_no_row(tmp_path: Path, text: str) -> None:
    """systemd skips an entry of another Type, one marked skipped and a bad group."""
    assert _rows(tmp_path, {"updater": text}) == []


def test_entry_systemd_is_told_to_start_is_a_row(tmp_path: Path) -> None:
    """The first Type line counts, and a false X-systemd-skip leaves the entry a row."""
    rows = _rows(
        tmp_path,
        {
            "application-then-link": _HEAD + "Type=Link\n" + _EXEC,
            "skip-no": _HEAD + _EXEC + "X-systemd-skip=no\n",
            "skip-yes-then-no": _HEAD
            + _EXEC
            + "X-systemd-skip=yes\nX-systemd-skip=0\n",
        },
    )

    assert rows == [
        ("application-then-link", "/opt/implant"),
        ("skip-no", "/opt/implant"),
        ("skip-yes-then-no", "/opt/implant"),
    ]


def test_escapes_in_the_exec_line_are_replaced(tmp_path: Path) -> None:
    """Both readers unescape the Exec line, and systemd alone reads \\; as ;."""
    rows = _rows(
        tmp_path,
        {
            "agent.desktop": _ESCAPED_EXEC,
            "semicolon.desktop": _HEAD + "Exec=/opt/a\\;b\n",
            "updater": _ESCAPED_EXEC,
        },
    )

    assert rows == [
        ("agent.desktop", "/opt/my app\t--dir=c:\\tools"),
        ("semicolon.desktop", "/opt/a;b"),
        ("updater", "/opt/my app\t--dir=c:\\tools"),
    ]


def test_exec_line_with_an_escape_a_reader_refuses_starts_nothing(
    tmp_path: Path,
) -> None:
    """GLib takes no Exec at an escape it refuses, and systemd hides the entry."""
    rows = _rows(
        tmp_path,
        {
            "agent.desktop": _HEAD + "Exec=/opt/a\\qb\n",
            "first.desktop": _REFUSED_ESCAPE_THEN_EXEC,
            "updater": _REFUSED_ESCAPE_THEN_EXEC,
        },
    )

    assert rows == [("first.desktop", "/opt/last")]


def test_regular_file_at_an_autostart_folder_path_yields_no_row(
    tmp_path: Path,
) -> None:
    """A file standing where an autostart folder belongs holds no entries."""
    context = linux_context(
        tmp_path, {_SYSTEM_FOLDER: _HEAD + _EXEC, _USER_FOLDER: _HEAD + _EXEC}
    )

    assert XdgAutostart(context).run() == []


def test_gnome_session_folder_entry_is_read_by_gnome_session_alone(
    tmp_path: Path,
) -> None:
    """systemd skips gnome/autostart, so the last of two Exec lines is the one row."""
    assert _gnome_rows(tmp_path, _TWO_EXEC_LINES) == ["/opt/last"]


@pytest.mark.parametrize(
    "text",
    [
        pytest.param("[Desktop Entry]\n" + _EXEC, id="no_type"),
        pytest.param(_HEAD + "Type=Link\n" + _EXEC, id="application_then_link"),
        pytest.param(_HEAD + "Type=Application\t\n" + _EXEC, id="type_with_a_tab"),
        pytest.param("[Other]\nX=1\n" + _HEAD + _EXEC, id="other_group_first"),
        pytest.param("X=1\n" + _HEAD + _EXEC, id="key_before_a_group"),
        pytest.param(_HEAD + _EXEC + "foo\n", id="line_without_a_key"),
        pytest.param(_HEAD + _EXEC + "=x\n", id="empty_key"),
        pytest.param(_HEAD + _EXEC + "[Other]x\n", id="text_behind_a_group"),
        pytest.param(_HEAD + _EXEC + "[Other]\x0c\n", id="form_feed_behind_a_group"),
        pytest.param(_HEAD + _EXEC + "\x0b\n", id="vertical_tab_line"),
        pytest.param(
            "[Desktop Entry]\n" + _EXEC + "Type=Application\r",
            id="carriage_return_without_a_newline",
        ),
        pytest.param(_HEAD + _EXEC + "Encoding=Latin1\n", id="latin1_encoding"),
        pytest.param(_HEAD + _EXEC + "Encoding=UTF-8\x00\n", id="nul_behind_utf8"),
        pytest.param(_HEAD + _EXEC + "X]Y=1\n", id="bracket_in_a_key"),
        pytest.param(_HEAD + _EXEC + "X[de=1\n", id="open_locale"),
        pytest.param(_HEAD + _EXEC + "Name[de]x=1\n", id="text_behind_a_locale"),
        pytest.param(_HEAD + _EXEC + "Name [de]=x\n", id="blank_before_a_locale"),
        pytest.param(_HEAD + _EXEC + "Name[d e]=x\n", id="blank_in_a_locale"),
        pytest.param(_HEAD + _EXEC + "[Other]\nX]Y=1\n", id="bad_key_in_a_group"),
        pytest.param(_HEAD + _EXEC + "[]\nX=1\n", id="empty_group_name"),
        pytest.param(_HEAD + _EXEC + "[a[b]\nX=1\n", id="bracket_in_a_group"),
        pytest.param(_HEAD + _EXEC + "[a\x01b]\nX=1\n", id="control_in_a_group"),
        pytest.param(_HEAD + _EXEC + "[a\tb]\n", id="tab_in_a_group"),
        pytest.param(_HEAD + _EXEC + "[a\x7fb]\n", id="delete_in_a_group"),
        pytest.param(_HEAD + _EXEC + "[a]\x00x]\n", id="bracket_after_a_nul"),
        pytest.param(
            "[Desktop Entry]\x00x]\nType=Application\n" + _EXEC,
            id="bracket_after_a_nul_in_the_entry_group",
        ),
    ],
)
def test_gnome_folder_entry_gdesktopappinfo_refuses_yields_no_row(
    tmp_path: Path, text: str
) -> None:
    """gnome-session starts no entry GLib fails to load as an Application entry."""
    assert _gnome_rows(tmp_path, text) == []


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(
            "[Desktop Entry]\nType=Link\nType=Application\n" + _EXEC,
            id="link_then_application",
        ),
        pytest.param("# note\n\n \x0c\n" + _HEAD + _EXEC, id="comment_and_blanks"),
        pytest.param(_HEAD + _EXEC + "[Other] \t\n", id="blanks_behind_a_group"),
        pytest.param(
            "[Desktop Entry]\r\nType=Application\r\n" + _EXEC, id="windows_line_ends"
        ),
        pytest.param(
            "[Desktop Entry]\n Type \t= Application\n" + _EXEC,
            id="blanks_around_the_key",
        ),
        pytest.param(_HEAD + "Encoding =\tutf-8\n" + _EXEC, id="utf8_encoding"),
        pytest.param(
            _HEAD + _EXEC + "[Other]\nEncoding=Latin1\n", id="encoding_in_a_later_group"
        ),
        pytest.param(
            _HEAD + _EXEC + "[Other]\nEncoding=Latin1\x00\n",
            id="nul_in_a_later_encoding",
        ),
        pytest.param(_HEAD + _EXEC + "Name[de]=x\n", id="locale"),
        pytest.param(_HEAD + _EXEC + "Name[]=x\n", id="empty_locale"),
        pytest.param(_HEAD + _EXEC + "Name[de_DE.UTF-8@euro]=x\n", id="full_locale"),
        pytest.param(_HEAD + _EXEC + "Na me=x\n", id="blank_in_a_key"),
        pytest.param(_HEAD + _EXEC + "[a b]\nX=1\n", id="blank_in_a_group"),
        pytest.param(_HEAD + _EXEC + "[a]\x00x\n", id="text_after_a_nul_in_a_group"),
    ],
)
def test_gnome_folder_entry_gdesktopappinfo_loads_is_a_row(
    tmp_path: Path, text: str
) -> None:
    """The last Type line counts, and valid names, blanks, CRLF and UTF-8 still load."""
    assert _gnome_rows(tmp_path, text) == ["/opt/implant"]


@pytest.mark.parametrize(
    "key",
    [
        "Name",
        "Path",
        "TryExec",
        "X-GNOME-Autostart-Phase",
        "X-KDE-autostart-condition",
    ],
)
def test_string_key_with_an_escape_systemd_refuses_hides_the_entry(
    tmp_path: Path, key: str
) -> None:
    """systemd unescapes each string key and hides the entry at an escape it refuses."""
    assert _rows(tmp_path, {"updater": f"{_HEAD}{_EXEC}{key}=a\\qb\n"}) == []


def test_repeated_string_key_is_ignored_by_systemd(tmp_path: Path) -> None:
    """systemd keeps the first value of a string key and ignores each later one."""
    rows = _rows(tmp_path, {"updater": _HEAD + "Name=Agent\nName=a\\qb\n" + _EXEC})

    assert rows == [("updater", "/opt/implant")]


@pytest.mark.parametrize(
    "line",
    [
        pytest.param(b"X-Foo=a\xffb\n", id="invalid_byte"),
        pytest.param("X-Foo=a\ufffeb\n".encode(), id="noncharacter"),
        pytest.param("X-Foo=a\ufdd0b\n".encode(), id="reserved_noncharacter"),
        pytest.param(b"[Other\xff]\n", id="byte_in_a_group_line"),
        pytest.param(b"[Other]\nX=\xff\n", id="byte_in_another_group"),
    ],
)
def test_line_systemd_finds_unclean_utf8_hides_the_entry(
    tmp_path: Path, line: bytes
) -> None:
    """systemd fails an entry with a line that is unclean UTF-8, so it yields no row."""
    content = (_HEAD + _EXEC).encode() + line

    assert _byte_rows(tmp_path, {"updater": content}) == []


@pytest.mark.parametrize(
    "line",
    [
        pytest.param(b"# a\xffb\n", id="comment"),
        pytest.param(
            b"X-Note=keep \\\n# a\xffb\n", id="comment_after_a_continued_line"
        ),
        pytest.param("X-Foo=a\ufeffb\n".encode(), id="byte_order_mark"),
    ],
)
def test_line_systemd_passes_over_keeps_the_entry(tmp_path: Path, line: bytes) -> None:
    """systemd checks UTF-8 past comment lines, and a mark inside a line is clean."""
    content = (_HEAD + _EXEC).encode() + line

    assert _byte_rows(tmp_path, {"updater": content}) == [("updater", "/opt/implant")]


def test_host_without_autostart_entries_yields_no_findings(tmp_path: Path) -> None:
    """A host without autostart entries yields no findings."""
    assert XdgAutostart(linux_context(tmp_path, {})).run() == []
