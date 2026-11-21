"""Tests for the ProtocolHandlerHijack check."""

from __future__ import annotations

from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel, FilterRule, Finding, MatchResult
from pyrsistencesniper.core.profile import DetectionProfile
from pyrsistencesniper.plugins.windows.T1546.protocol_handlers import (
    ProtocolHandlerHijack,
)
from pyrsistencesniper.windows.context import WINDOWS
from pyrsistencesniper.windows.registry import Registry, RegistryNode

from ...windows.conftest import FakeHive
from .conftest import (
    key_lookup,
    make_node,
    make_plugin,
    make_user_profiles,
    setup_keys,
    setup_usrclass_only,
)

_PAYLOAD = r"C:\evil.exe %1"
_MACHINE = r"HKLM\SOFTWARE\Classes"
_ALICE = r"HKU\alice\Software\Classes"


def _command(command: str = _PAYLOAD) -> RegistryNode:
    """Build a shell\\open\\command key holding one command line."""
    return make_node(name="command", values={"(Default)": command})


def _class_key(name: str, *, marked: bool, command: str | None = None) -> RegistryNode:
    """Build a class key, optionally marked as a protocol and with an open command."""
    children: dict[str, RegistryNode] = {}
    if command is not None:
        open_key = make_node(name="open", children={"command": _command(command)})
        children["shell"] = make_node(name="shell", children={"open": open_key})
    values: dict[str, object] = {"URL Protocol": ""} if marked else {"(Default)": name}
    return make_node(name=name, values=values, children=children)


def _wire_hives(
    plugin: object, machine: dict[str, object], user: dict[str, object]
) -> None:
    """Answer SOFTWARE and UsrClass.dat separately, each from its own key paths."""
    lookups = {"software": key_lookup(machine), "usrclass.dat": key_lookup(user)}

    def _open_hive(hive_file: Path) -> str:
        """Name the hive file being opened, which the check passes onward."""
        return Path(hive_file).name.lower()

    def _open_key(hive: str, key_path: str) -> object | None:
        """Answer a key out of the hive it was asked of, and of no other."""
        lookup = lookups.get(hive)
        return None if lookup is None else lookup(hive, key_path)

    plugin.context.hive_path.return_value = Path("/fake/SOFTWARE")  # type: ignore[attr-defined]
    plugin.registry.open_hive.side_effect = _open_hive  # type: ignore[attr-defined]
    plugin.registry.open_key.side_effect = _open_key  # type: ignore[attr-defined]


def _rows(plugin: object) -> list[tuple[str, str]]:
    """Run a check and return each finding's path and value."""
    return [(finding.path, finding.value) for finding in plugin.run()]  # type: ignore[attr-defined]


class TestMachineProtocolHandlers:
    """The machine class root: known protocols, and keys marked URL Protocol."""

    def test_missing_software_hive_reports_nothing(self, tmp_path: Path) -> None:
        """An uncollected SOFTWARE hive yields no findings."""
        plugin = make_plugin(ProtocolHandlerHijack, tmp_path)
        plugin.context.hive_path.return_value = None
        assert plugin.run() == []

    def test_known_protocol_is_reported_without_a_marker(self, tmp_path: Path) -> None:
        """http is inspected by name, whether or not its key carries the marker."""
        plugin = make_plugin(ProtocolHandlerHijack, tmp_path)
        setup_keys(plugin, {r"Classes\http\shell\open\command": _command()})

        findings = plugin.run()

        assert len(findings) == 1
        assert findings[0].path == rf"{_MACHINE}\http\shell\open\command"
        assert findings[0].value == _PAYLOAD
        assert findings[0].access_gained is AccessLevel.SYSTEM

    def test_key_marked_url_protocol_is_reported(self, tmp_path: Path) -> None:
        """A class key carrying a URL Protocol value is a handler worth reading."""
        plugin = make_plugin(ProtocolHandlerHijack, tmp_path)
        setup_keys(
            plugin,
            {
                r"Classes\EvilProto": _class_key(
                    "EvilProto", marked=True, command="a.exe"
                )
            },
        )

        assert _rows(plugin) == [(rf"{_MACHINE}\EvilProto\shell\open\command", "a.exe")]

    def test_unmarked_machine_class_is_not_a_protocol(self, tmp_path: Path) -> None:
        """A key without a URL Protocol value is an ordinary class and stays quiet."""
        plugin = make_plugin(ProtocolHandlerHijack, tmp_path)
        setup_keys(
            plugin,
            {r"Classes\txtfile": _class_key("txtfile", marked=False, command="a.exe")},
        )

        assert plugin.run() == []

    def test_marked_protocol_without_a_command_reports_nothing(
        self, tmp_path: Path
    ) -> None:
        """A handler key that registers no open command starts nothing."""
        plugin = make_plugin(ProtocolHandlerHijack, tmp_path)
        setup_keys(plugin, {r"Classes\bare": _class_key("bare", marked=True)})

        assert plugin.run() == []

    def test_known_protocols_precede_the_marked_ones(self, tmp_path: Path) -> None:
        """A known protocol that is also marked is reported once, ahead of the rest."""
        plugin = make_plugin(ProtocolHandlerHijack, tmp_path)
        setup_keys(
            plugin,
            {
                r"Classes\aaa": _class_key("aaa", marked=True, command="first.exe"),
                r"Classes\mailto": _class_key("mailto", marked=True, command="m.exe"),
            },
        )

        assert _rows(plugin) == [
            (rf"{_MACHINE}\mailto\shell\open\command", "m.exe"),
            (rf"{_MACHINE}\aaa\shell\open\command", "first.exe"),
        ]


class TestPerUserProtocolHandlers:
    """The per-user scan addresses UsrClass.dat at its root."""

    def test_known_protocol_read_from_the_hive_root(self, tmp_path: Path) -> None:
        """The lookup drops the classes prefix the hive root already supplies."""
        plugin = make_plugin(
            ProtocolHandlerHijack, tmp_path, user_profiles=make_user_profiles("alice")
        )
        setup_usrclass_only(plugin, {r"http\shell\open\command": _command()})

        findings = plugin.run()

        assert len(findings) == 1
        assert findings[0].path == rf"{_ALICE}\http\shell\open\command"
        assert findings[0].value == _PAYLOAD
        assert findings[0].access_gained is AccessLevel.USER

    def test_known_protocol_not_read_from_a_prefixed_path(self, tmp_path: Path) -> None:
        """A hive answering only the prefixed path yields nothing."""
        plugin = make_plugin(
            ProtocolHandlerHijack, tmp_path, user_profiles=make_user_profiles("alice")
        )
        setup_usrclass_only(
            plugin, {r"Software\Classes\http\shell\open\command": _command()}
        )

        assert plugin.run() == []

    def test_per_user_shadow_of_a_machine_protocol_is_reported(
        self, tmp_path: Path
    ) -> None:
        """The fodhelper key carries no marker, so only the HKLM one identifies it."""
        plugin = make_plugin(
            ProtocolHandlerHijack, tmp_path, user_profiles=make_user_profiles("alice")
        )
        payload = r"C:\Users\alice\payload.exe"
        _wire_hives(
            plugin,
            {r"Classes\ms-settings": _class_key("ms-settings", marked=True)},
            {"ms-settings": _class_key("ms-settings", marked=False, command=payload)},
        )

        findings = plugin.run()

        assert len(findings) == 1
        assert findings[0].path == rf"{_ALICE}\ms-settings\shell\open\command"
        assert findings[0].value == payload
        assert findings[0].access_gained is AccessLevel.USER

    def test_per_user_class_shadowing_nothing_stays_quiet(self, tmp_path: Path) -> None:
        """Most per-user classes are ordinary file associations and must stay quiet."""
        plugin = make_plugin(
            ProtocolHandlerHijack, tmp_path, user_profiles=make_user_profiles("alice")
        )
        _wire_hives(
            plugin,
            {r"Classes\other": _class_key("other", marked=True)},
            {"ms-settings": _class_key("ms-settings", marked=False, command="a.exe")},
        )

        assert plugin.run() == []

    def test_machine_class_without_a_marker_stays_quiet(self, tmp_path: Path) -> None:
        """The shadow allowance is per-user only; HKLM is the store being shadowed."""
        plugin = make_plugin(ProtocolHandlerHijack, tmp_path)
        _wire_hives(
            plugin,
            {
                r"Classes\ms-settings": _class_key(
                    "ms-settings", marked=False, command="a.exe"
                )
            },
            {},
        )

        assert plugin.run() == []


class TestDamagedClassKeys:
    """A class key libregf cannot follow is recorded and the check reads on."""

    @staticmethod
    def _plugin_over(tmp_path: Path, hive: FakeHive) -> object:
        """Build the check over a hive read by the real key reader."""
        plugin = make_plugin(ProtocolHandlerHijack, tmp_path)
        plugin.registry.open_hive.return_value = hive
        plugin.registry.open_key.side_effect = Registry().open_key
        return plugin

    def test_one_unreadable_class_key_costs_only_itself(self, tmp_path: Path) -> None:
        """The handlers around a damaged class key are still reported."""
        hive = FakeHive(
            {
                r"Classes\http\shell\open\command": {"(Default)": "one.exe"},
                r"Classes\broken": {"URL Protocol": ""},
                r"Classes\evilproto": {"URL Protocol": ""},
                r"Classes\evilproto\shell\open\command": {"(Default)": "two.exe"},
            }
        )
        hive.key("Classes").damaged_subkeys.add(1)

        rows = _rows(self._plugin_over(tmp_path, hive))

        assert rows == [
            (rf"{_MACHINE}\http\shell\open\command", "one.exe"),
            (rf"{_MACHINE}\evilproto\shell\open\command", "two.exe"),
        ]
        assert [failure.artifact for failure in ledger.failures()] == [
            "registry key Classes"
        ]

    def test_unlistable_class_root_keeps_the_known_protocols(
        self, tmp_path: Path
    ) -> None:
        """A class root whose subkeys cannot be counted still yields what is named."""
        hive = FakeHive(
            {
                r"Classes\http\shell\open\command": {"(Default)": "one.exe"},
                r"Classes\evilproto": {"URL Protocol": ""},
                r"Classes\evilproto\shell\open\command": {"(Default)": "two.exe"},
            }
        )

        def _unreadable_count() -> int:
            """Fail the way libregf does on a damaged subkey list."""
            raise OSError("pyregf_key_get_number_of_sub_keys: unable to retrieve")

        hive.key("Classes").get_number_of_sub_keys = _unreadable_count  # type: ignore[method-assign]

        rows = _rows(self._plugin_over(tmp_path, hive))

        assert rows == [(rf"{_MACHINE}\http\shell\open\command", "one.exe")]
        assert [failure.artifact for failure in ledger.failures()] == [
            "registry key Classes"
        ]


def _msdt_rule() -> FilterRule:
    """Locate the msdt allow rule for protocol_handler_hijack by content."""
    allow = (
        DetectionProfile.load(WINDOWS.default_profile)
        .policy_for("protocol_handler_hijack")
        .allow
    )
    matched = [
        rule
        for rule in allow
        if rule.value_matches is not None and "msdt" in rule.value_matches.pattern
    ]
    assert len(matched) == 1
    return matched[0]


class TestProtocolHandlerMsdtFilterRule:
    """Cases for the profile rule that allows a signed msdt and nothing else."""

    @pytest.mark.parametrize(
        ("value", "signer", "expected"),
        [
            (
                r"C:\Windows\system32\msdt.exe -id",
                "Microsoft Windows",
                MatchResult.FULL,
            ),
            (r"C:\Windows\system32\msdt.exe -id", "", MatchResult.PARTIAL),
            (r"C:\evil.exe %1", "Microsoft Windows", MatchResult.NONE),
        ],
        ids=["msdt-signed-full", "msdt-unsigned-partial", "evil-exe-none"],
    )
    def test_only_a_signed_msdt_matches_in_full(
        self, value: str, signer: str, expected: MatchResult
    ) -> None:
        """Only the signer separates a full allow from a partial one."""
        finding = Finding(value=value, signer=signer)
        assert _msdt_rule().match_result(finding) is expected


class TestSearchMsProtocol:
    """Cases for search-ms, the Follina-era handler read by name in every root."""

    _USER_PAYLOAD = r"C:\Users\alice\AppData\Local\Temp\a.exe %1"

    def test_machine_command_is_reported_without_a_marker(self, tmp_path: Path) -> None:
        """A hijacked search-ms command is reported whether or not its key is marked."""
        plugin = make_plugin(ProtocolHandlerHijack, tmp_path)
        setup_keys(plugin, {r"Classes\search-ms\shell\open\command": _command()})

        findings = plugin.run()

        assert len(findings) == 1
        assert findings[0].path == rf"{_MACHINE}\search-ms\shell\open\command"
        assert findings[0].value == _PAYLOAD
        assert findings[0].access_gained is AccessLevel.SYSTEM

    def test_per_user_command_needs_no_machine_hive_to_mark_it(
        self, tmp_path: Path
    ) -> None:
        """A user's hives scanned without SOFTWARE still give up a search-ms hijack."""
        plugin = make_plugin(
            ProtocolHandlerHijack, tmp_path, user_profiles=make_user_profiles("alice")
        )
        setup_usrclass_only(
            plugin, {r"search-ms\shell\open\command": _command(self._USER_PAYLOAD)}
        )

        findings = plugin.run()

        assert len(findings) == 1
        assert findings[0].path == rf"{_ALICE}\search-ms\shell\open\command"
        assert findings[0].value == self._USER_PAYLOAD
        assert findings[0].access_gained is AccessLevel.USER

    def test_unmarked_per_user_key_of_another_name_stays_quiet(
        self, tmp_path: Path
    ) -> None:
        """Only the known names are read unmarked, and search is not one of them."""
        plugin = make_plugin(
            ProtocolHandlerHijack, tmp_path, user_profiles=make_user_profiles("alice")
        )
        setup_usrclass_only(
            plugin, {r"search\shell\open\command": _command(self._USER_PAYLOAD)}
        )

        assert plugin.run() == []
