"""Tests for the declarative engine: which keys a target reads and what it reports."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from pyrsistencesniper.core.models import AccessLevel
from pyrsistencesniper.windows.context import build_context
from pyrsistencesniper.windows.engine import (
    HiveScope,
    RegistryHit,
    RegistryTarget,
    read_targets,
)

from ..plugins.windows.conftest import LiteralDefaultValue
from .conftest import HiveFiles

_RUN = r"Microsoft\Windows\CurrentVersion\Run"
_CLSID_KEY = r"CLSID\{20D04FE0-3AEA-1069-A2D8-08002B30309D}\InprocServer32"
_SYSTEM = AccessLevel.SYSTEM
_USER = AccessLevel.USER


def _hits(root: Path, *targets: RegistryTarget) -> list[RegistryHit]:
    """Read these targets from the image as one check would."""
    return list(read_targets(targets, build_context(root)))


def _machine_target(path: str, **options: Any) -> RegistryTarget:
    """Declare a target read from the machine hives only."""
    return RegistryTarget(path=path, scope=HiveScope.HKLM, **options)


def _user_target(path: str, **options: Any) -> RegistryTarget:
    """Declare a target read from the per-user hives only."""
    return RegistryTarget(path=path, scope=HiveScope.HKU, **options)


def test_wildcard_target_reports_every_value_of_the_key(hive_files: HiveFiles) -> None:
    """Each value is a hit under its own name, the unnamed one under the key."""
    hive_files.machine(
        "SOFTWARE",
        {_RUN: {"Evil": "evil.exe", "(Default)": "default.exe", "Good": "good.exe"}},
    )

    assert _hits(hive_files.root, _machine_target(rf"SOFTWARE\{_RUN}")) == [
        RegistryHit(rf"HKLM\SOFTWARE\{_RUN}\Evil", "evil.exe", _SYSTEM),
        RegistryHit(rf"HKLM\SOFTWARE\{_RUN}", "default.exe", _SYSTEM),
        RegistryHit(rf"HKLM\SOFTWARE\{_RUN}\Good", "good.exe", _SYSTEM),
    ]


def test_value_named_default_is_reported_under_its_name(hive_files: HiveFiles) -> None:
    """A value whose name is the text (Default) is a hit below the key, as named."""
    software = hive_files.machine("SOFTWARE", {_RUN: {"(Default)": "default.exe"}})
    software.key(_RUN).values.append(LiteralDefaultValue("evil.exe"))

    assert _hits(hive_files.root, _machine_target(rf"SOFTWARE\{_RUN}")) == [
        RegistryHit(rf"HKLM\SOFTWARE\{_RUN}", "default.exe", _SYSTEM),
        RegistryHit(rf"HKLM\SOFTWARE\{_RUN}\(Default)", "evil.exe", _SYSTEM),
    ]


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        pytest.param("AutoRun", [(r"\AutoRun", "a.exe")], id="one_name"),
        pytest.param("autorun", [(r"\autorun", "a.exe")], id="name_in_another_case"),
        pytest.param(
            ("Second", "Missing", "AutoRun"),
            [(r"\Second", "b.exe"), (r"\AutoRun", "a.exe")],
            id="several_names_in_declared_order",
        ),
        pytest.param("(Default)", [("", "default.exe")], id="default_value"),
        pytest.param("Missing", [], id="name_absent_from_the_key"),
        pytest.param(("Blank", "Padded"), [], id="values_holding_no_text"),
    ],
)
def test_named_values_confine_the_read_to_those_values(
    hive_files: HiveFiles,
    values: str | tuple[str, ...],
    expected: list[tuple[str, str]],
) -> None:
    """A target naming values reports those and leaves their siblings unreported."""
    hive_files.machine(
        "SOFTWARE",
        {
            "Key": {
                "AutoRun": "a.exe",
                "Second": "b.exe",
                "Other": "other.exe",
                "(Default)": "default.exe",
                "Blank": "",
                "Padded": "   ",
            }
        },
    )

    hits = _hits(hive_files.root, _machine_target(r"SOFTWARE\Key", values=values))

    assert hits == [
        RegistryHit(rf"HKLM\SOFTWARE\Key{suffix}", value, _SYSTEM)
        for suffix, value in expected
    ]


def test_value_data_is_rendered_as_report_text(hive_files: HiveFiles) -> None:
    """Each multi-string entry with text is a hit, bytes spaced hex, a number digits."""
    hive_files.machine(
        "SYSTEM",
        {
            r"ControlSet001\Control\Lsa": {
                "Packages": ["one.dll", "", "  ", "two.dll"],
                "Blob": b"\x4d\x5a\x90",
                "Flag": 2,
                "EmptyBlob": b"",
            }
        },
    )
    key = r"HKLM\SYSTEM\ControlSet001\Control\Lsa"
    target = _machine_target(r"SYSTEM\{controlset}\Control\Lsa")

    assert _hits(hive_files.root, target) == [
        RegistryHit(rf"{key}\Packages", "one.dll", _SYSTEM),
        RegistryHit(rf"{key}\Packages", "two.dll", _SYSTEM),
        RegistryHit(rf"{key}\Blob", "4d 5a 90", _SYSTEM),
        RegistryHit(rf"{key}\Flag", "2", _SYSTEM),
    ]


def test_missing_hive_or_key_yields_no_hit(hive_files: HiveFiles) -> None:
    """An image lacking the hive, or a hive lacking the key, is a clean absence."""
    hive_files.machine("SOFTWARE", {"Other": {"Evil": "evil.exe"}})
    absent_key = _machine_target(rf"SOFTWARE\{_RUN}")
    absent_hive = _machine_target(r"SYSTEM\{controlset}\Services")

    assert _hits(hive_files.root, absent_key) == []
    assert _hits(hive_files.root, absent_hive) == []
    assert hive_files.refused == []


def test_target_without_a_control_set_leaves_the_system_hive_unread(
    hive_files: HiveFiles,
) -> None:
    """A SOFTWARE target opens SOFTWARE alone and leaves a damaged SYSTEM unread."""
    hive_files.machine("SOFTWARE", {_RUN: {"Evil": "evil.exe"}})
    hive_files.damaged(hive_files.machine_path("SYSTEM"))

    assert _hits(hive_files.root, _machine_target(rf"SOFTWARE\{_RUN}")) == [
        RegistryHit(rf"HKLM\SOFTWARE\{_RUN}\Evil", "evil.exe", _SYSTEM)
    ]
    assert hive_files.refused == []


def test_controlset_placeholder_names_the_active_control_set(
    hive_files: HiveFiles,
) -> None:
    """A {controlset} target reads the set the image runs from, and says which."""
    hive_files.machine(
        "SYSTEM",
        {
            "Select": {"Current": 2},
            r"ControlSet001\Control\Session Manager": {"BootExecute": "stale"},
            r"ControlSet002\Control\Session Manager": {"BootExecute": "evil.exe"},
        },
    )
    target = _machine_target(
        r"SYSTEM\{controlset}\Control\Session Manager", values="BootExecute"
    )

    assert _hits(hive_files.root, target) == [
        RegistryHit(
            r"HKLM\SYSTEM\ControlSet002\Control\Session Manager\BootExecute",
            "evil.exe",
            _SYSTEM,
        )
    ]


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        pytest.param(
            "Driver",
            [
                (r"Alpha\Driver", "a.dll"),
                (r"Beta\Driver", "b1.dll"),
                (r"Beta\Driver", "b2.dll"),
            ],
            id="named_value_of_each_subkey",
        ),
        pytest.param(
            ("Monitor", "Driver"),
            [
                (r"Alpha\Driver", "a.dll"),
                (r"Beta\Monitor", "4d 5a"),
                (r"Beta\Driver", "b1.dll"),
                (r"Beta\Driver", "b2.dll"),
            ],
            id="several_named_values_of_each_subkey",
        ),
        pytest.param(
            "*",
            [
                (r"Alpha\Driver", "a.dll"),
                ("Alpha", "caption"),
                (r"Beta\Driver", "b1.dll"),
                (r"Beta\Driver", "b2.dll"),
                (r"Beta\Monitor", "4d 5a"),
            ],
            id="every_value_of_each_subkey",
        ),
    ],
)
def test_recurse_reads_the_values_of_each_direct_subkey(
    hive_files: HiveFiles,
    values: str | tuple[str, ...],
    expected: list[tuple[str, str]],
) -> None:
    """Hits name the subkey, a default under it; the walk reads direct subkeys alone."""
    providers = r"ControlSet002\Control\Print\Providers"
    hive_files.machine(
        "SYSTEM",
        {
            "Select": {"Current": 2},
            providers: {"Driver": "own.dll"},
            rf"{providers}\Alpha": {"Driver": "a.dll", "(Default)": "caption"},
            rf"{providers}\Alpha\Deeper": {"Driver": "deep.dll"},
            rf"{providers}\Beta": {
                "Driver": ["b1.dll", "b2.dll"],
                "Monitor": b"\x4d\x5a",
            },
            rf"{providers}\Empty": {"Other": ""},
        },
    )
    target = _machine_target(
        r"SYSTEM\{controlset}\Control\Print\Providers", values=values, recurse=True
    )

    assert _hits(hive_files.root, target) == [
        RegistryHit(rf"HKLM\SYSTEM\{providers}\{suffix}", value, _SYSTEM)
        for suffix, value in expected
    ]


def test_sections_target_reads_the_commands_below_and_no_flat_value(
    hive_files: HiveFiles,
) -> None:
    """RunOnceEx keeps its commands in section subkeys, at whatever depth."""
    run_once_ex = r"Microsoft\Windows\CurrentVersion\RunOnceEx"
    hive_files.machine(
        "SOFTWARE",
        {
            run_once_ex: {"Title": "flat value", "Flags": 128},
            rf"{run_once_ex}\001": {"(Default)": "caption", "1": "a.exe", "2": "  "},
            rf"{run_once_ex}\001\Depend": {"1": ["b.dll", "c.dll"]},
            rf"{run_once_ex}\002": {"Blob": b"\x01\x02"},
        },
    )
    target = _machine_target(rf"SOFTWARE\{run_once_ex}", sections=True)

    assert _hits(hive_files.root, target) == [
        RegistryHit(rf"HKLM\SOFTWARE\{run_once_ex}\001\1", "a.exe", _SYSTEM),
        RegistryHit(
            rf"HKLM\SOFTWARE\{run_once_ex}\001\Depend\1", "b.dll, c.dll", _SYSTEM
        ),
        RegistryHit(rf"HKLM\SOFTWARE\{run_once_ex}\002\Blob", "01 02", _SYSTEM),
    ]


def test_report_names_target_reports_each_value_name_whatever_it_holds(
    hive_files: HiveFiles,
) -> None:
    """Where value names are the entries, a name is a hit even with empty data."""
    hive_files.machine(
        "SOFTWARE",
        {
            "Handlers": {
                "{AAAA}": "",
                "{BBBB}": ["x", "y"],
                "{CCCC}": b"\x00\x01",
                "(Default)": "caption",
                "{DDDD}": 1,
            }
        },
    )
    target = _machine_target(r"SOFTWARE\Handlers", report_names=True)

    assert _hits(hive_files.root, target) == [
        RegistryHit(r"HKLM\SOFTWARE\Handlers\{AAAA}", "{AAAA}", _SYSTEM),
        RegistryHit(r"HKLM\SOFTWARE\Handlers\{BBBB}", "{BBBB}", _SYSTEM),
        RegistryHit(r"HKLM\SOFTWARE\Handlers\{CCCC}", "{CCCC}", _SYSTEM),
        RegistryHit(r"HKLM\SOFTWARE\Handlers\{DDDD}", "{DDDD}", _SYSTEM),
    ]


def test_report_names_with_recurse_reports_the_names_of_each_subkey(
    hive_files: HiveFiles,
) -> None:
    """The two modes combine: value names of every direct subkey, defaults left out."""
    hive_files.machine(
        "SOFTWARE",
        {
            r"Handlers\One": {"{AAAA}": "", "(Default)": "caption"},
            r"Handlers\Two": {"{BBBB}": ["x", "y"]},
        },
    )
    target = _machine_target(r"SOFTWARE\Handlers", recurse=True, report_names=True)

    assert _hits(hive_files.root, target) == [
        RegistryHit(r"HKLM\SOFTWARE\Handlers\One\{AAAA}", "{AAAA}", _SYSTEM),
        RegistryHit(r"HKLM\SOFTWARE\Handlers\Two\{BBBB}", "{BBBB}", _SYSTEM),
    ]


def test_user_target_is_read_from_every_profile_whose_hive_opens(
    hive_files: HiveFiles,
) -> None:
    """Each user's value is reported under that user, with user access."""
    hive_files.ntuser("alice", {rf"Software\{_RUN}": {"Evil": "alice.exe"}})
    hive_files.ntuser("bob", {rf"Software\{_RUN}": {"Evil": "bob.exe"}})
    hive_files.usrclass("carol", {rf"Software\{_RUN}": {"Evil": "wrong hive"}})
    hive_files.damaged(hive_files.ntuser_path("dave"))
    (hive_files.root / "Users" / "Public").mkdir()

    assert _hits(hive_files.root, _user_target(rf"Software\{_RUN}")) == [
        RegistryHit(rf"HKU\alice\Software\{_RUN}\Evil", "alice.exe", _USER),
        RegistryHit(rf"HKU\bob\Software\{_RUN}\Evil", "bob.exe", _USER),
    ]


def test_targets_are_read_in_order_each_from_the_machine_hive_then_every_user(
    hive_files: HiveFiles,
) -> None:
    """Each target is read from the machine hive, then every user, before the next."""
    hive_files.machine(
        "SOFTWARE",
        {_RUN: {"Machine": "m.exe"}, f"{_RUN}Once": {"MachineOnce": "mo.exe"}},
    )
    hive_files.ntuser(
        "alice",
        {
            rf"SOFTWARE\{_RUN}": {"User": "u.exe"},
            rf"SOFTWARE\{_RUN}Once": {"UserOnce": "uo.exe"},
        },
    )
    targets = (
        RegistryTarget(path=rf"SOFTWARE\{_RUN}"),
        RegistryTarget(path=rf"SOFTWARE\{_RUN}Once"),
    )

    assert _hits(hive_files.root, *targets) == [
        RegistryHit(rf"HKLM\SOFTWARE\{_RUN}\Machine", "m.exe", _SYSTEM),
        RegistryHit(rf"HKU\alice\SOFTWARE\{_RUN}\User", "u.exe", _USER),
        RegistryHit(rf"HKLM\SOFTWARE\{_RUN}Once\MachineOnce", "mo.exe", _SYSTEM),
        RegistryHit(rf"HKU\alice\SOFTWARE\{_RUN}Once\UserOnce", "uo.exe", _USER),
    ]


@pytest.mark.parametrize(
    ("declared", "stored_at", "decoy_at"),
    [
        pytest.param(
            rf"SOFTWARE\{_RUN}",
            rf"Wow6432Node\{_RUN}",
            r"Microsoft\Wow6432Node\Windows\CurrentVersion\Run",
            id="node_after_the_hive_root",
        ),
        pytest.param(
            rf"SOFTWARE\Classes\{_CLSID_KEY}",
            rf"Classes\Wow6432Node\{_CLSID_KEY}",
            rf"Wow6432Node\Classes\{_CLSID_KEY}",
            id="node_after_classes_for_a_class_registration",
        ),
        pytest.param(
            r"software\classes",
            r"classes\Wow6432Node",
            r"Wow6432Node\classes",
            id="classes_root_itself_as_the_check_spelled_it",
        ),
        pytest.param(
            r"SOFTWARE\ClassesOld\Key",
            r"Wow6432Node\ClassesOld\Key",
            r"ClassesOld\Wow6432Node\Key",
            id="key_whose_name_starts_like_classes",
        ),
    ],
)
def test_wow64_target_also_reads_the_32_bit_view_of_the_software_hive(
    hive_files: HiveFiles, declared: str, stored_at: str, decoy_at: str
) -> None:
    """A 32-bit writer's copy is read where redirection puts it, after the native."""
    hive_name, _, native_key = declared.partition("\\")
    hive_files.machine(
        "SOFTWARE",
        {
            native_key: {"Native": "native.dll"},
            stored_at: {"Redirected": "wow64.dll"},
            decoy_at: {"Decoy": "decoy.dll"},
        },
    )

    assert _hits(hive_files.root, _machine_target(declared, include_wow64=True)) == [
        RegistryHit(rf"HKLM\{declared}\Native", "native.dll", _SYSTEM),
        RegistryHit(rf"HKLM\{hive_name}\{stored_at}\Redirected", "wow64.dll", _SYSTEM),
    ]
    assert _hits(hive_files.root, _machine_target(declared)) == [
        RegistryHit(rf"HKLM\{declared}\Native", "native.dll", _SYSTEM),
    ]


def test_wow64_redirection_applies_to_the_software_hive_alone(
    hive_files: HiveFiles,
) -> None:
    """A SYSTEM target that opts in gains no second view, and keeps its own."""
    hive_files.machine(
        "SYSTEM",
        {
            r"ControlSet001\Services\Example": {"Native": "native.sys"},
            r"Wow6432Node\ControlSet001\Services\Example": {"Decoy": "decoy.sys"},
        },
    )
    target = _machine_target(
        r"SYSTEM\{controlset}\Services\Example", include_wow64=True
    )

    assert _hits(hive_files.root, target) == [
        RegistryHit(
            r"HKLM\SYSTEM\ControlSet001\Services\Example\Native", "native.sys", _SYSTEM
        )
    ]


def test_per_user_class_target_is_read_from_usrclass_alone(
    hive_files: HiveFiles,
) -> None:
    """A user's classes are read from the root of UsrClass.dat alone."""
    declared = rf"SOFTWARE\Classes\{_CLSID_KEY}"
    payload = r"C:\Users\alice\AppData\Roaming\payload.dll"
    hive_files.usrclass(
        "alice",
        {
            _CLSID_KEY: {"(Default)": payload},
            rf"Software\Classes\{_CLSID_KEY}": {"(Default)": "unstripped path"},
        },
    )
    hive_files.ntuser("alice", {declared: {"(Default)": "link in NTUSER.DAT"}})
    hive_files.ntuser("bob", {declared: {"(Default)": "profile without UsrClass.dat"}})

    assert _hits(hive_files.root, _user_target(declared, values="(Default)")) == [
        RegistryHit(rf"HKU\alice\{declared}", payload, _USER)
    ]


def test_per_user_classes_root_is_the_root_of_usrclass(hive_files: HiveFiles) -> None:
    """A target naming Software\\Classes itself lists the subkeys of the hive root."""
    hive_files.usrclass(
        "alice", {".evil": {"(Default)": "evilfile"}, "evilfile": {"Other": "x"}}
    )
    target = _user_target(r"Software\Classes", values="(Default)", recurse=True)

    assert _hits(hive_files.root, target) == [
        RegistryHit(r"HKU\alice\Software\Classes\.evil", "evilfile", _USER)
    ]


def test_per_user_wow64_class_target_reads_both_views_of_usrclass(
    hive_files: HiveFiles,
) -> None:
    """The 32-bit view of a user's classes sits at Wow6432Node under the hive root."""
    declared = rf"Software\Classes\{_CLSID_KEY}"
    hive_files.usrclass(
        "alice",
        {
            _CLSID_KEY: {"(Default)": "native.dll"},
            rf"Wow6432Node\{_CLSID_KEY}": {"(Default)": "wow64.dll"},
        },
    )
    target = _user_target(declared, values="(Default)", include_wow64=True)

    assert _hits(hive_files.root, target) == [
        RegistryHit(rf"HKU\alice\{declared}", "native.dll", _USER),
        RegistryHit(
            rf"HKU\alice\Software\Classes\Wow6432Node\{_CLSID_KEY}", "wow64.dll", _USER
        ),
    ]


def test_per_user_target_outside_classes_has_no_32_bit_view_and_no_usrclass_read(
    hive_files: HiveFiles,
) -> None:
    """Only class registrations are redirected per user; a Run key is read once."""
    hive_files.ntuser(
        "alice",
        {
            rf"Software\{_RUN}": {"Evil": "evil.exe"},
            rf"Software\Wow6432Node\{_RUN}": {"Decoy": "decoy.exe"},
            rf"Wow6432Node\Software\{_RUN}": {"Decoy": "decoy.exe"},
        },
    )
    hive_files.usrclass("alice", {_RUN: {"Decoy": "decoy.exe"}})
    target = _user_target(rf"Software\{_RUN}", include_wow64=True)

    assert _hits(hive_files.root, target) == [
        RegistryHit(rf"HKU\alice\Software\{_RUN}\Evil", "evil.exe", _USER)
    ]
