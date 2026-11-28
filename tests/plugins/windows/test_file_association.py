"""Tests for the FileAssociationHijack check."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.plugins.windows.T1546.file_association import (
    FileAssociationHijack,
)

from .conftest import (
    make_node,
    make_plugin,
    make_user_profiles,
    setup_keys,
    setup_usrclass_only,
    shipped_profile,
)

if TYPE_CHECKING:
    from pathlib import Path

_DROPPED_HANDLER = r'"C:\Users\alice\AppData\Roaming\updater.exe" "%1"'


def test_open_command_through_cmd_is_reported(tmp_path: Path) -> None:
    """An open command routed through cmd.exe is reported from the machine root."""
    plugin = make_plugin(FileAssociationHijack, tmp_path)
    command = r'"C:\Windows\System32\cmd.exe" /c evil.bat'
    setup_keys(
        plugin,
        {r"Classes\.txt\shell\open\command": make_node(values={"(Default)": command})},
    )

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (r"HKLM\SOFTWARE\Classes\.txt\shell\open\command", command)
    ]


def test_open_command_naming_a_dropped_exe_is_reported(tmp_path: Path) -> None:
    """A handler repointed at a dropped EXE is reported as SYSTEM from the machine."""
    plugin = make_plugin(FileAssociationHijack, tmp_path)
    setup_keys(
        plugin,
        {
            r"Classes\.txt\shell\open\command": make_node(
                values={"(Default)": _DROPPED_HANDLER}
            )
        },
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            r"HKLM\SOFTWARE\Classes\.txt\shell\open\command",
            _DROPPED_HANDLER,
            AccessLevel.SYSTEM,
        )
    ]


def test_unquoted_handler_with_spaces_is_reported_whole(tmp_path: Path) -> None:
    """An unquoted handler with spaces in its path is reported verbatim."""
    plugin = make_plugin(FileAssociationHijack, tmp_path)
    command = r"C:\Users\alice\My Tools\viewer.exe %1"
    setup_keys(
        plugin,
        {r"Classes\.pdf\shell\open\command": make_node(values={"(Default)": command})},
    )

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (r"HKLM\SOFTWARE\Classes\.pdf\shell\open\command", command)
    ]


def test_signed_default_handler_is_allowed_by_the_shipped_profile() -> None:
    """A Microsoft-signed non-LOLBin handler is suppressed by the shipped profile."""
    finding = Finding(
        path=r"HKLM\SOFTWARE\Classes\htmlfile\shell\open\command",
        value=r'"C:\Program Files\Internet Explorer\iexplore.exe" %1',
        check_id="file_association_hijack",
        signer="Microsoft Windows",
        is_lolbin=False,
    )

    assert (
        shipped_profile().policy_for("file_association_hijack").classify(finding)
        is Severity.INFO
    )


def test_dropped_handler_stays_medium_under_the_shipped_profile() -> None:
    """No shipped rule covers a handler dropped into a user profile."""
    finding = Finding(
        path=r"HKU\alice\Software\Classes\txtfile\shell\open\command",
        value=_DROPPED_HANDLER,
        check_id="file_association_hijack",
        signer="",
        is_lolbin=False,
    )

    assert (
        shipped_profile().policy_for("file_association_hijack").classify(finding)
        is Severity.MEDIUM
    )


def test_progid_shared_by_two_extensions_is_reported_once(tmp_path: Path) -> None:
    """.htm and .html share one ProgID key, which is reported once."""
    plugin = make_plugin(FileAssociationHijack, tmp_path)
    setup_keys(
        plugin,
        {
            r"Classes\.htm": make_node(values={"(Default)": "htmlfile"}),
            r"Classes\.html": make_node(values={"(Default)": "htmlfile"}),
            r"Classes\htmlfile\shell\open\command": make_node(
                values={"(Default)": r"C:\evil\hijack.exe %1"}
            ),
        },
    )

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (r"HKLM\SOFTWARE\Classes\htmlfile\shell\open\command", r"C:\evil\hijack.exe %1")
    ]


def test_image_without_hives_yields_no_row(tmp_path: Path) -> None:
    """An image without a SOFTWARE hive or user hives yields no row."""
    plugin = make_plugin(FileAssociationHijack, tmp_path)
    plugin.context.hive_path.return_value = None

    assert plugin.run() == []


def test_user_handler_is_read_from_the_usrclass_root(tmp_path: Path) -> None:
    """A user's open command is read below the UsrClass.dat root, as USER."""
    plugin = make_plugin(
        FileAssociationHijack, tmp_path, user_profiles=make_user_profiles("alice")
    )
    command = make_node(values={"(Default)": "mshta.exe evil.hta"})
    setup_usrclass_only(plugin, {r".txt\shell\open\command": command})

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            r"HKU\alice\Software\Classes\.txt\shell\open\command",
            "mshta.exe evil.hta",
            AccessLevel.USER,
        )
    ]


def test_user_handler_under_a_classes_prefix_yields_no_row(tmp_path: Path) -> None:
    """A user hive answering only the prefixed path yields no row, as on real images."""
    plugin = make_plugin(
        FileAssociationHijack, tmp_path, user_profiles=make_user_profiles("alice")
    )
    command = make_node(values={"(Default)": "mshta.exe evil.hta"})
    setup_keys(plugin, {r"Software\Classes\.txt\shell\open\command": command})

    assert plugin.run() == []


def test_user_progid_is_followed_at_the_usrclass_root(tmp_path: Path) -> None:
    """A user's extension pointing to a user ProgID leads to that ProgID's command."""
    plugin = make_plugin(
        FileAssociationHijack, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin,
        {
            ".txt": make_node(values={"(Default)": "evilfile"}),
            r"evilfile\shell\open\command": make_node(
                values={"(Default)": "wscript.exe evil.vbs"}
            ),
        },
    )

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (
            r"HKU\alice\Software\Classes\evilfile\shell\open\command",
            "wscript.exe evil.vbs",
        )
    ]


def test_user_command_for_the_machine_progid_is_reported(tmp_path: Path) -> None:
    """A user's command on the ProgID the machine maps .txt to wins for that user."""
    plugin = make_plugin(
        FileAssociationHijack, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin,
        {
            r"Classes\.txt": make_node(values={"(Default)": "txtfile"}),
            r"txtfile\shell\open\command": make_node(
                values={"(Default)": _DROPPED_HANDLER}
            ),
        },
    )

    findings = plugin.run()

    assert [
        (finding.path, finding.value, finding.access_gained) for finding in findings
    ] == [
        (
            r"HKU\alice\Software\Classes\txtfile\shell\open\command",
            _DROPPED_HANDLER,
            AccessLevel.USER,
        )
    ]


def test_user_progid_wins_over_the_machine_progid(tmp_path: Path) -> None:
    """A user's own mapping of .txt replaces the machine's ProgID for that user."""
    plugin = make_plugin(
        FileAssociationHijack, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin,
        {
            r"Classes\.txt": make_node(values={"(Default)": "txtfile"}),
            ".txt": make_node(values={"(Default)": "evilfile"}),
            r"evilfile\shell\open\command": make_node(
                values={"(Default)": "wscript.exe evil.vbs"}
            ),
            r"txtfile\shell\open\command": make_node(
                values={"(Default)": _DROPPED_HANDLER}
            ),
        },
    )

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (
            r"HKU\alice\Software\Classes\evilfile\shell\open\command",
            "wscript.exe evil.vbs",
        )
    ]
