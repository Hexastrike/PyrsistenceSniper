"""Tests for the ProtocolHandlerHijack check."""

from __future__ import annotations

from pathlib import Path

import pytest
from pyrsistencesniper.core import ledger
from pyrsistencesniper.core.models import AccessLevel, FilterRule, Finding, MatchResult
from pyrsistencesniper.plugins.windows.T1546.protocol_handlers import (
    ProtocolHandlerHijack,
)
from pyrsistencesniper.windows.registry import Registry, RegistryNode

from ...windows.conftest import FakeHive
from .conftest import (
    key_lookup,
    make_node,
    make_plugin,
    make_user_profiles,
    setup_keys,
    setup_usrclass_only,
    shipped_profile,
)

_PAYLOAD = r"C:\evil.exe %1"
_MACHINE = r"HKLM\SOFTWARE\Classes"
_ALICE = r"HKU\alice\Software\Classes"
_PROTOCOLS_READ_BY_NAME = (
    "http",
    "https",
    "mailto",
    "ms-msdt",
    "ms-officecmd",
    "search-ms",
)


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


def _alice_plugin(tmp_path: Path) -> object:
    """Build the check over a context holding one user profile, alice."""
    return make_plugin(
        ProtocolHandlerHijack, tmp_path, user_profiles=make_user_profiles("alice")
    )


def _wire_hives(
    plugin: object, machine: dict[str, object], user: dict[str, object]
) -> None:
    """Answer SOFTWARE and UsrClass.dat separately, each from its own key paths."""
    lookups = {"software": key_lookup(machine), "usrclass.dat": key_lookup(user)}

    def _open_hive(hive_file: Path) -> str:
        """Name the hive file being opened, which the check passes onward."""
        return Path(hive_file).name.lower()

    def _open_key(hive: str, key_path: str) -> object | None:
        """Answer a key from the wired keys of the hive it was asked of."""
        lookup = lookups.get(hive)
        return None if lookup is None else lookup(hive, key_path)

    plugin.context.hive_path.return_value = Path("/fake/SOFTWARE")
    plugin.registry.open_hive.side_effect = _open_hive
    plugin.registry.open_key.side_effect = _open_key


def _plugin_over_hive(tmp_path: Path, hive: FakeHive) -> object:
    """Build the check over a machine hive read by the real key reader."""
    plugin = make_plugin(ProtocolHandlerHijack, tmp_path)
    plugin.registry.open_hive.return_value = hive
    plugin.registry.open_key.side_effect = Registry().open_key
    return plugin


def _rows(plugin: object) -> list[tuple[str, str, AccessLevel]]:
    """Run a check and return each finding's path, value and access."""
    return [
        (finding.path, finding.value, finding.access_gained) for finding in plugin.run()
    ]


def _msdt_rule() -> FilterRule:
    """Return the one allow rule the shipped profile gives msdt for this check."""
    allow = shipped_profile().policy_for("protocol_handler_hijack").allow
    matched = [
        rule
        for rule in allow
        if rule.value_matches is not None and "msdt" in rule.value_matches.pattern
    ]
    assert len(matched) == 1
    return matched[0]


def test_missing_software_hive_reports_nothing(tmp_path: Path) -> None:
    """An uncollected SOFTWARE hive yields no findings."""
    plugin = make_plugin(ProtocolHandlerHijack, tmp_path)
    plugin.context.hive_path.return_value = None

    assert plugin.run() == []


@pytest.mark.parametrize("protocol", _PROTOCOLS_READ_BY_NAME)
def test_machine_protocol_read_by_name_needs_no_marker(
    tmp_path: Path, protocol: str
) -> None:
    """Each protocol read by name yields its machine open command, unmarked."""
    plugin = make_plugin(ProtocolHandlerHijack, tmp_path)
    setup_keys(plugin, {rf"Classes\{protocol}\shell\open\command": _command()})

    assert _rows(plugin) == [
        (rf"{_MACHINE}\{protocol}\shell\open\command", _PAYLOAD, AccessLevel.SYSTEM)
    ]


def test_key_marked_url_protocol_is_reported(tmp_path: Path) -> None:
    """A class key carrying a URL Protocol value is a handler worth reading."""
    plugin = make_plugin(ProtocolHandlerHijack, tmp_path)
    setup_keys(
        plugin,
        {r"Classes\EvilProto": _class_key("EvilProto", marked=True, command="a.exe")},
    )

    assert _rows(plugin) == [
        (rf"{_MACHINE}\EvilProto\shell\open\command", "a.exe", AccessLevel.SYSTEM)
    ]


def test_unmarked_machine_class_yields_no_row(tmp_path: Path) -> None:
    """A machine key without a URL Protocol value is an ordinary class."""
    plugin = make_plugin(ProtocolHandlerHijack, tmp_path)
    setup_keys(
        plugin,
        {r"Classes\txtfile": _class_key("txtfile", marked=False, command="a.exe")},
    )

    assert plugin.run() == []


def test_marked_protocol_without_a_command_reports_nothing(tmp_path: Path) -> None:
    """A handler key that registers no open command starts nothing."""
    plugin = make_plugin(ProtocolHandlerHijack, tmp_path)
    setup_keys(plugin, {r"Classes\bare": _class_key("bare", marked=True)})

    assert plugin.run() == []


def test_protocols_read_by_name_precede_the_marked_ones(tmp_path: Path) -> None:
    """A protocol read by name that is also marked counts once, ahead of the rest."""
    plugin = make_plugin(ProtocolHandlerHijack, tmp_path)
    setup_keys(
        plugin,
        {
            r"Classes\aaa": _class_key("aaa", marked=True, command="first.exe"),
            r"Classes\mailto": _class_key("mailto", marked=True, command="m.exe"),
        },
    )

    assert _rows(plugin) == [
        (rf"{_MACHINE}\mailto\shell\open\command", "m.exe", AccessLevel.SYSTEM),
        (rf"{_MACHINE}\aaa\shell\open\command", "first.exe", AccessLevel.SYSTEM),
    ]


@pytest.mark.parametrize("protocol", _PROTOCOLS_READ_BY_NAME)
def test_user_protocol_read_by_name_needs_no_machine_hive(
    tmp_path: Path, protocol: str
) -> None:
    """A user's protocol read by name is found in UsrClass.dat with no SOFTWARE hive."""
    plugin = _alice_plugin(tmp_path)
    setup_usrclass_only(plugin, {rf"{protocol}\shell\open\command": _command()})
    plugin.context.hive_path.return_value = None

    assert _rows(plugin) == [
        (rf"{_ALICE}\{protocol}\shell\open\command", _PAYLOAD, AccessLevel.USER)
    ]


def test_user_protocol_under_a_classes_prefix_yields_no_row(tmp_path: Path) -> None:
    """UsrClass.dat holds the classes at its root, so a prefixed path is left unread."""
    plugin = _alice_plugin(tmp_path)
    setup_usrclass_only(
        plugin, {r"Software\Classes\http\shell\open\command": _command()}
    )

    assert plugin.run() == []


def test_user_key_marked_url_protocol_is_reported(tmp_path: Path) -> None:
    """A user's own class key with a URL Protocol value is reported as the user's."""
    plugin = _alice_plugin(tmp_path)
    setup_usrclass_only(
        plugin, {"EvilProto": _class_key("EvilProto", marked=True, command="a.exe")}
    )

    assert _rows(plugin) == [
        (rf"{_ALICE}\EvilProto\shell\open\command", "a.exe", AccessLevel.USER)
    ]


def test_user_shadow_of_a_machine_protocol_is_reported(tmp_path: Path) -> None:
    """The fodhelper key carries no marker, so only the HKLM one identifies it."""
    plugin = _alice_plugin(tmp_path)
    payload = r"C:\Users\alice\payload.exe"
    _wire_hives(
        plugin,
        {r"Classes\ms-settings": _class_key("ms-settings", marked=True)},
        {"ms-settings": _class_key("ms-settings", marked=False, command=payload)},
    )

    assert _rows(plugin) == [
        (rf"{_ALICE}\ms-settings\shell\open\command", payload, AccessLevel.USER)
    ]


def test_user_class_shadowing_no_protocol_yields_no_row(tmp_path: Path) -> None:
    """An unmarked user key named after no machine protocol is an ordinary class."""
    plugin = _alice_plugin(tmp_path)
    _wire_hives(
        plugin,
        {r"Classes\other": _class_key("other", marked=True)},
        {"ms-settings": _class_key("ms-settings", marked=False, command="a.exe")},
    )

    assert plugin.run() == []


def test_user_marker_leaves_the_unmarked_machine_key_unread(tmp_path: Path) -> None:
    """A user's marker leaves the machine's unmarked key of that name unread."""
    plugin = _alice_plugin(tmp_path)
    _wire_hives(
        plugin,
        {
            r"Classes\ms-settings": _class_key(
                "ms-settings", marked=False, command="a.exe"
            )
        },
        {"ms-settings": _class_key("ms-settings", marked=True)},
    )

    assert plugin.run() == []


def test_unmarked_user_key_of_another_name_yields_no_row(tmp_path: Path) -> None:
    """An unmarked user search key lies outside the protocols read by name."""
    plugin = _alice_plugin(tmp_path)
    setup_usrclass_only(plugin, {r"search\shell\open\command": _command()})

    assert plugin.run() == []


def test_one_unreadable_class_key_costs_only_itself(tmp_path: Path) -> None:
    """The handlers around a damaged class key are reported and the damage recorded."""
    hive = FakeHive(
        {
            r"Classes\http\shell\open\command": {"(Default)": "one.exe"},
            r"Classes\broken": {"URL Protocol": ""},
            r"Classes\evilproto": {"URL Protocol": ""},
            r"Classes\evilproto\shell\open\command": {"(Default)": "two.exe"},
        }
    )
    hive.key("Classes").damaged_subkeys.add(1)

    rows = _rows(_plugin_over_hive(tmp_path, hive))

    assert rows == [
        (rf"{_MACHINE}\http\shell\open\command", "one.exe", AccessLevel.SYSTEM),
        (rf"{_MACHINE}\evilproto\shell\open\command", "two.exe", AccessLevel.SYSTEM),
    ]
    assert [failure.artifact for failure in ledger.failures()] == [
        "registry key Classes"
    ]


def test_unlistable_class_root_keeps_the_protocols_read_by_name(
    tmp_path: Path,
) -> None:
    """With an unreadable subkey count, the protocols read by name still yield rows."""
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

    hive.key("Classes").get_number_of_sub_keys = _unreadable_count

    rows = _rows(_plugin_over_hive(tmp_path, hive))

    assert rows == [
        (rf"{_MACHINE}\http\shell\open\command", "one.exe", AccessLevel.SYSTEM)
    ]
    assert [failure.artifact for failure in ledger.failures()] == [
        "registry key Classes"
    ]


@pytest.mark.parametrize(
    ("value", "signer", "expected"),
    [
        (r"C:\Windows\system32\msdt.exe -id", "Microsoft Windows", MatchResult.FULL),
        (r"C:\Windows\system32\msdt.exe -id", "", MatchResult.PARTIAL),
        (r"C:\evil.exe %1", "Microsoft Windows", MatchResult.NONE),
    ],
    ids=["msdt-signed-full", "msdt-unsigned-partial", "evil-exe-none"],
)
def test_only_a_signed_msdt_matches_in_full(
    value: str, signer: str, expected: MatchResult
) -> None:
    """Only the signer separates a full allow from a partial one."""
    finding = Finding(value=value, signer=signer)

    assert _msdt_rule().match_result(finding) is expected
