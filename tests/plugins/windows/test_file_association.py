"""Tests for the FileAssociationHijack check."""

from __future__ import annotations

from typing import TYPE_CHECKING

from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.core.profile import DetectionProfile
from pyrsistencesniper.plugins.windows.T1546.file_association import (
    FileAssociationHijack,
)
from pyrsistencesniper.windows.context import WINDOWS

from .conftest import (
    make_node,
    make_plugin,
    make_user_profiles,
    setup_keys,
    setup_usrclass_only,
)

if TYPE_CHECKING:
    from pathlib import Path

_DROPPED_HANDLER = r'"C:\Users\alice\AppData\Roaming\updater.exe" "%1"'
_SHIPPED_POLICY = DetectionProfile.load(WINDOWS.default_profile).policy_for(
    "file_association_hijack"
)


def test_script_interpreter_flagged(tmp_path: Path) -> None:
    """An open command routed through cmd.exe is reported as a hijack."""
    plugin = make_plugin(FileAssociationHijack, tmp_path)
    setup_keys(
        plugin,
        {
            r"Classes\.txt\shell\open\command": make_node(
                values={"(Default)": r'"C:\Windows\System32\cmd.exe" /c evil.bat'}
            )
        },
    )

    findings = plugin.run()

    assert len(findings) == 1
    assert findings[0].path == r"HKLM\SOFTWARE\Classes\.txt\shell\open\command"
    assert findings[0].value == r'"C:\Windows\System32\cmd.exe" /c evil.bat'


def test_plain_executable_handler_flagged(tmp_path: Path) -> None:
    """A handler repointed at a dropped EXE is the commonest hijack and must fire."""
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

    assert len(findings) == 1
    assert findings[0].path == r"HKLM\SOFTWARE\Classes\.txt\shell\open\command"
    assert findings[0].value == _DROPPED_HANDLER
    assert findings[0].access_gained is AccessLevel.SYSTEM


def test_unquoted_handler_with_spaces_reported_whole(tmp_path: Path) -> None:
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

    assert _SHIPPED_POLICY.classify(finding) is Severity.INFO


def test_dropped_handler_stays_medium_under_the_shipped_profile() -> None:
    """No shipped rule covers a handler dropped into a user profile."""
    finding = Finding(
        path=r"HKU\alice\Software\Classes\txtfile\shell\open\command",
        value=_DROPPED_HANDLER,
        check_id="file_association_hijack",
        signer="",
        is_lolbin=False,
    )

    assert _SHIPPED_POLICY.classify(finding) is Severity.MEDIUM


def test_progid_handler_reported_once_for_both_extensions(tmp_path: Path) -> None:
    """.htm and .html share one progid key, which is reported once."""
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


def test_missing_hives_report_nothing(tmp_path: Path) -> None:
    """A missing hive yields no findings."""
    plugin = make_plugin(FileAssociationHijack, tmp_path)
    plugin.context.hive_path.return_value = None
    assert plugin.run() == []


def test_per_user_handler_read_from_the_hive_root(tmp_path: Path) -> None:
    """The per-user lookup addresses the hive at its root, with no classes prefix."""
    plugin = make_plugin(
        FileAssociationHijack, tmp_path, user_profiles=make_user_profiles("alice")
    )
    command = make_node(values={"(Default)": r"mshta.exe evil.hta"})
    setup_usrclass_only(plugin, {r".txt\shell\open\command": command})

    findings = plugin.run()

    assert len(findings) == 1
    assert findings[0].path == r"HKU\alice\Software\Classes\.txt\shell\open\command"
    assert findings[0].value == r"mshta.exe evil.hta"
    assert findings[0].access_gained is AccessLevel.USER


def test_per_user_handler_not_read_from_a_prefixed_path(tmp_path: Path) -> None:
    """A hive answering only the prefixed path yields nothing, as on real images."""
    plugin = make_plugin(
        FileAssociationHijack, tmp_path, user_profiles=make_user_profiles("alice")
    )
    command = make_node(values={"(Default)": r"mshta.exe evil.hta"})
    setup_keys(plugin, {r"Software\Classes\.txt\shell\open\command": command})

    assert plugin.run() == []


def test_per_user_progid_indirection(tmp_path: Path) -> None:
    """A progid redirect is followed at the hive root as well."""
    plugin = make_plugin(
        FileAssociationHijack, tmp_path, user_profiles=make_user_profiles("alice")
    )
    setup_keys(
        plugin,
        {
            ".txt": make_node(values={"(Default)": "evilfile"}),
            r"evilfile\shell\open\command": make_node(
                values={"(Default)": r"wscript.exe evil.vbs"}
            ),
        },
    )

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (
            r"HKU\alice\Software\Classes\evilfile\shell\open\command",
            r"wscript.exe evil.vbs",
        )
    ]
