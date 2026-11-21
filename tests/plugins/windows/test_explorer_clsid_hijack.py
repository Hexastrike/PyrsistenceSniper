"""Tests for the ExplorerClsidHijack check."""

from __future__ import annotations

from pathlib import Path

from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.plugins.windows.T1546.explorer_clsid_hijack import (
    ExplorerClsidHijack,
)

from .conftest import (
    make_node,
    make_plugin,
    make_user_profiles,
    setup_keys,
    setup_usrclass_only,
)

_FILE_EXPLORER_COMMAND = (
    r"CLSID\{52205fd8-5dfb-447d-801a-d0b52f2e83e1}\shell\opennewwindow\command"
)
_THIS_PC_COMMAND = r"CLSID\{20D04FE0-3AEA-1069-A2D8-08002B30309D}\shell\open\command"
_MY_DOCUMENTS_COMMAND = (
    r"CLSID\{450D8FBA-AD25-11D0-98A8-0800361B1103}\shell\open\command"
)
_PAYLOAD = r"C:\Users\bob\AppData\Roaming\x.exe"


def test_machine_command_on_each_class_is_reported(tmp_path: Path) -> None:
    """A (Default) shell command on each of the three classes is its own finding."""
    plugin = make_plugin(ExplorerClsidHijack, tmp_path)
    setup_keys(
        plugin,
        {
            rf"Classes\{_FILE_EXPLORER_COMMAND}": make_node(
                values={"(Default)": r"C:\one.exe"}
            ),
            rf"Classes\{_THIS_PC_COMMAND}": make_node(
                values={"(Default)": r"C:\two.exe"}
            ),
            rf"Classes\{_MY_DOCUMENTS_COMMAND}": make_node(
                values={"(Default)": r"C:\three.exe"}
            ),
        },
    )

    findings = plugin.run()

    assert [(finding.path, finding.value) for finding in findings] == [
        (rf"HKLM\SOFTWARE\Classes\{_FILE_EXPLORER_COMMAND}", r"C:\one.exe"),
        (rf"HKLM\SOFTWARE\Classes\{_THIS_PC_COMMAND}", r"C:\two.exe"),
        (rf"HKLM\SOFTWARE\Classes\{_MY_DOCUMENTS_COMMAND}", r"C:\three.exe"),
    ]
    assert all(finding.check_id == "explorer_clsid_hijack" for finding in findings)
    assert all(finding.access_gained is AccessLevel.SYSTEM for finding in findings)


class TestPerUserClsidHijack:
    """A non-admin hijack lands in UsrClass.dat, whose root is Software\\Classes."""

    def test_per_user_hijack_read_from_the_hive_root(self, tmp_path: Path) -> None:
        """The lookup drops the classes prefix the UsrClass.dat root supplies."""
        plugin = make_plugin(
            ExplorerClsidHijack, tmp_path, user_profiles=make_user_profiles("alice")
        )
        setup_keys(
            plugin, {_THIS_PC_COMMAND: make_node(values={"(Default)": _PAYLOAD})}
        )

        findings = plugin.run()

        assert len(findings) == 1
        assert findings[0].path == rf"HKU\alice\SOFTWARE\Classes\{_THIS_PC_COMMAND}"
        assert findings[0].value == _PAYLOAD
        assert findings[0].access_gained is AccessLevel.USER

    def test_per_user_hijack_is_read_out_of_usrclass_not_ntuser(
        self, tmp_path: Path
    ) -> None:
        """NTUSER.DAT holds no class registrations, so only UsrClass.dat may answer."""
        plugin = make_plugin(
            ExplorerClsidHijack, tmp_path, user_profiles=make_user_profiles("alice")
        )
        setup_usrclass_only(
            plugin, {_THIS_PC_COMMAND: make_node(values={"(Default)": _PAYLOAD})}
        )

        findings = plugin.run()

        assert [
            (finding.path, finding.value, finding.access_gained) for finding in findings
        ] == [
            (
                rf"HKU\alice\SOFTWARE\Classes\{_THIS_PC_COMMAND}",
                _PAYLOAD,
                AccessLevel.USER,
            )
        ]

    def test_undeclared_per_user_clsid_stays_quiet(self, tmp_path: Path) -> None:
        """A per-user shell command on a CLSID the check never declares is ignored."""
        plugin = make_plugin(
            ExplorerClsidHijack, tmp_path, user_profiles=make_user_profiles("alice")
        )
        setup_keys(
            plugin,
            {
                r"CLSID\{11111111-2222-3333-4444-555555555555}\shell\open\command": (
                    make_node(values={"(Default)": _PAYLOAD})
                )
            },
        )

        assert plugin.run() == []
