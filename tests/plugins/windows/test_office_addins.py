"""Tests for the office_addins check: Office add-in registrations (T1137.006)."""

from __future__ import annotations

from pathlib import Path

import pytest
from pyrsistencesniper.core.models import AccessLevel, Finding, Severity
from pyrsistencesniper.plugins.windows.T1137.office_addins import OfficeAddins

from .conftest import (
    key_lookup,
    make_node,
    make_plugin,
    make_user_profiles,
    setup_keys,
    shipped_profile,
)

_HKLM_ADDINS_KEY = r"Microsoft\Office\Word\Addins"
_HKU_ADDINS_KEY = r"Software\Microsoft\Office\Word\Addins"
_CLICK_TO_RUN = r"Microsoft\Office\ClickToRun\REGISTRY\MACHINE\Software"
_ADDIN_CLSID = "{11111111-2222-3333-4444-555566667777}"
_PAYLOAD_DLL = r"C:\ProgramData\upd.dll"
_DESCRIPTION = OfficeAddins.definition.description
_LOADS_AT_STARTUP = "LoadBehavior: 3 (loads automatically at application startup)"

_MACHINE_HIVE = "hive"
_NTUSER = "NTUSER.DAT"
_USRCLASS = "UsrClass.dat"

_ONEDRIVE = r"C:\Users\alice\AppData\Local\Microsoft\OneDrive\26.150.0804.0011"
_SIGNER = "Microsoft Corporation"


def _addins(name: str, **values: object) -> object:
    """Build an Addins key holding one add-in subkey carrying the given values."""
    return make_node(children={name: make_node(name=name, values=values)})


def _default(value: str) -> object:
    """Build a key whose unnamed value holds the given text."""
    return make_node(values={"(Default)": value})


def _scan_machine(tmp_path: Path, keys: dict[str, object]) -> list[Finding]:
    """Run the check over a SOFTWARE hive answering only the given keys."""
    plugin = make_plugin(OfficeAddins, tmp_path)
    setup_keys(plugin, keys)
    return plugin.run()


# Each hive answers only its own keys here, so a class looked up in the wrong
# hive, or an add-in key read from it, finds nothing.
def _scan_hives(
    tmp_path: Path, keys_by_hive_file: dict[str, dict[str, object]]
) -> list[Finding]:
    """Run the check for one user over hives that each hold their own keys."""
    plugin = make_plugin(
        OfficeAddins, tmp_path, user_profiles=make_user_profiles("alice")
    )
    lookups = {name: key_lookup(keys) for name, keys in keys_by_hive_file.items()}

    def open_hive(hive_file: Path) -> str:
        """Name the hive file being opened, which the check passes onward."""
        return Path(hive_file).name

    def open_key(hive: str, key_path: str) -> object | None:
        """Answer a key out of the hive file it was asked of."""
        lookup = lookups.get(hive)
        return None if lookup is None else lookup(hive, key_path)

    plugin.registry.open_hive.side_effect = open_hive
    plugin.registry.open_key.side_effect = open_key
    return plugin.run()


def test_machine_manifest_is_reported_under_its_value_name(tmp_path: Path) -> None:
    """A Manifest on the machine Addins key loads for every user of that host."""
    (finding,) = _scan_machine(
        tmp_path,
        {_HKLM_ADDINS_KEY: _addins("EvilAddin", Manifest="C:\\evil.manifest")},
    )

    assert finding.path == (
        r"HKLM\SOFTWARE\Microsoft\Office\Word\Addins\EvilAddin\Manifest"
    )
    assert finding.value == r"C:\evil.manifest"
    assert finding.access_gained is AccessLevel.SYSTEM
    assert finding.description == f"{_DESCRIPTION} (LoadBehavior: absent)"


def test_versioned_application_key_is_read(tmp_path: Path) -> None:
    """An add-in registered below a version key is found like an unversioned one."""
    findings = _scan_machine(
        tmp_path,
        {r"Microsoft\Office\16.0\Excel\Addins": _addins("Xl", Path="C:\\x.xll")},
    )

    assert [(finding.path, finding.value) for finding in findings] == [
        (r"HKLM\SOFTWARE\Microsoft\Office\16.0\Excel\Addins\Xl\Path", r"C:\x.xll")
    ]


def test_multi_string_value_yields_one_finding_per_file(tmp_path: Path) -> None:
    """A multi-string reaches the report as one finding per string."""
    findings = _scan_machine(
        tmp_path,
        {_HKLM_ADDINS_KEY: _addins("Multi", FileName=["C:\\a.dll", "C:\\b.dll"])},
    )

    assert [finding.value for finding in findings] == [r"C:\a.dll", r"C:\b.dll"]


def test_machine_com_addin_is_reported_by_its_inproc_server(tmp_path: Path) -> None:
    """A COM add-in carrying only LoadBehavior is followed to its DLL."""
    (finding,) = _scan_machine(
        tmp_path,
        {
            _HKLM_ADDINS_KEY: _addins(
                "Updater.Connect", FriendlyName="Office Updater", LoadBehavior=3
            ),
            r"Classes\Updater.Connect\CLSID": _default(_ADDIN_CLSID),
            rf"Classes\CLSID\{_ADDIN_CLSID}\InprocServer32": _default(_PAYLOAD_DLL),
        },
    )

    assert finding.path == r"HKLM\SOFTWARE\Microsoft\Office\Word\Addins\Updater.Connect"
    assert finding.value == _PAYLOAD_DLL
    assert finding.access_gained is AccessLevel.SYSTEM
    assert finding.command is None
    assert finding.description == (
        f"{_DESCRIPTION} ({_LOADS_AT_STARTUP}; COM server {_ADDIN_CLSID})"
    )


def test_addin_keyed_by_its_clsid_needs_no_progid(tmp_path: Path) -> None:
    """An add-in key named by a CLSID is resolved without a ProgID lookup."""
    findings = _scan_machine(
        tmp_path,
        {
            _HKLM_ADDINS_KEY: _addins(_ADDIN_CLSID, LoadBehavior=3),
            rf"Classes\CLSID\{_ADDIN_CLSID}\InprocServer32": _default(_PAYLOAD_DLL),
        },
    )

    assert [finding.value for finding in findings] == [_PAYLOAD_DLL]


def test_click_to_run_addin_resolves_through_the_mirrored_classes(
    tmp_path: Path,
) -> None:
    """A Click-to-Run add-in registers its class in the mirrored registry."""
    findings = _scan_machine(
        tmp_path,
        {
            rf"{_CLICK_TO_RUN}\Microsoft\Office\Outlook\Addins": _addins(
                "C2R.Connect", LoadBehavior=3
            ),
            rf"{_CLICK_TO_RUN}\Classes\C2R.Connect\CLSID": _default(_ADDIN_CLSID),
            rf"{_CLICK_TO_RUN}\Classes\CLSID\{_ADDIN_CLSID}\InprocServer32": _default(
                _PAYLOAD_DLL
            ),
        },
    )

    assert [(finding.path, finding.value) for finding in findings] == [
        (
            rf"HKLM\SOFTWARE\{_CLICK_TO_RUN}\Microsoft\Office\Outlook\Addins"
            r"\C2R.Connect",
            _PAYLOAD_DLL,
        )
    ]


def test_user_com_addin_resolves_through_the_users_own_classes(tmp_path: Path) -> None:
    """A per-user COM add-in is followed through the user's UsrClass.dat."""
    (finding,) = _scan_hives(
        tmp_path,
        {
            _NTUSER: {_HKU_ADDINS_KEY: _addins("Updater.Connect", LoadBehavior=3)},
            _USRCLASS: {
                r"Updater.Connect\CLSID": _default(_ADDIN_CLSID),
                rf"CLSID\{_ADDIN_CLSID}\InprocServer32": _default(_PAYLOAD_DLL),
            },
        },
    )

    assert finding.path == (
        r"HKU\alice\Software\Microsoft\Office\Word\Addins\Updater.Connect"
    )
    assert finding.value == _PAYLOAD_DLL
    assert finding.access_gained is AccessLevel.USER


def test_users_own_class_registration_wins_over_the_machines(tmp_path: Path) -> None:
    """A class a user registered overrides the machine's for that user's add-in."""
    findings = _scan_hives(
        tmp_path,
        {
            _NTUSER: {_HKU_ADDINS_KEY: _addins(_ADDIN_CLSID, LoadBehavior=3)},
            _USRCLASS: {
                rf"CLSID\{_ADDIN_CLSID}\InprocServer32": _default(r"C:\user.dll")
            },
            _MACHINE_HIVE: {
                rf"Classes\CLSID\{_ADDIN_CLSID}\InprocServer32": _default(
                    r"C:\machine.dll"
                )
            },
        },
    )

    assert [finding.value for finding in findings] == [r"C:\user.dll"]


def test_user_com_addin_falls_back_to_the_machine_classes(tmp_path: Path) -> None:
    """A per-user add-in whose class only the machine registers is still resolved."""
    findings = _scan_hives(
        tmp_path,
        {
            _NTUSER: {_HKU_ADDINS_KEY: _addins("Updater.Connect", LoadBehavior=3)},
            _MACHINE_HIVE: {
                r"Classes\Updater.Connect\CLSID": _default(_ADDIN_CLSID),
                rf"Classes\CLSID\{_ADDIN_CLSID}\InprocServer32": _default(_PAYLOAD_DLL),
            },
        },
    )

    assert [finding.value for finding in findings] == [_PAYLOAD_DLL]


def test_disabled_com_addin_is_reported_as_not_loaded(tmp_path: Path) -> None:
    """A LoadBehavior 0 add-in still fires but says it is not loaded."""
    (finding,) = _scan_machine(
        tmp_path,
        {
            _HKLM_ADDINS_KEY: _addins("Updater.Connect", LoadBehavior=0),
            r"Classes\Updater.Connect\CLSID": _default(_ADDIN_CLSID),
            rf"Classes\CLSID\{_ADDIN_CLSID}\InprocServer32": _default(_PAYLOAD_DLL),
        },
    )

    assert finding.description == (
        f"{_DESCRIPTION} (LoadBehavior: 0 (registered but not loaded); "
        f"COM server {_ADDIN_CLSID})"
    )


def test_load_behavior_of_another_type_is_described_without_python_text(
    tmp_path: Path,
) -> None:
    """A binary LoadBehavior is described as hex."""
    (finding,) = _scan_machine(
        tmp_path,
        {
            _HKLM_ADDINS_KEY: _addins(
                "Odd", Manifest="C:\\odd.vsto", LoadBehavior=b"\x03\x00"
            )
        },
    )

    assert finding.description == (
        f"{_DESCRIPTION} (LoadBehavior: 03 00 (unrecognized))"
    )


def test_com_addin_whose_class_names_no_server_is_reported_by_its_clsid(
    tmp_path: Path,
) -> None:
    """A class that names no in-process server is reported by its CLSID."""
    (finding,) = _scan_machine(
        tmp_path,
        {
            _HKLM_ADDINS_KEY: _addins("Updater.Connect", LoadBehavior=3),
            r"Classes\Updater.Connect\CLSID": _default(_ADDIN_CLSID),
        },
    )

    assert finding.path == r"HKLM\SOFTWARE\Microsoft\Office\Word\Addins\Updater.Connect"
    assert finding.value == _ADDIN_CLSID
    assert finding.command == ""
    assert finding.description == (
        f"{_DESCRIPTION} ({_LOADS_AT_STARTUP}; COM class {_ADDIN_CLSID} registers "
        "no in-process server in the hives that were read)"
    )


def test_com_addin_whose_progid_names_no_class_is_reported_by_its_progid(
    tmp_path: Path,
) -> None:
    """An add-in set to load whose ProgID resolves nowhere is still a load point."""
    (finding,) = _scan_machine(
        tmp_path, {_HKLM_ADDINS_KEY: _addins("Gone.Connect", LoadBehavior=3)}
    )

    assert finding.path == r"HKLM\SOFTWARE\Microsoft\Office\Word\Addins\Gone.Connect"
    assert finding.value == "Gone.Connect"
    assert finding.command == ""
    assert finding.description == (
        f"{_DESCRIPTION} ({_LOADS_AT_STARTUP}; ProgID Gone.Connect registers "
        "no COM class in the hives that were read)"
    )


def test_addin_key_without_load_behavior_or_file_is_not_reported(
    tmp_path: Path,
) -> None:
    """A key with no LoadBehavior and no file value yields no finding."""
    findings = _scan_machine(
        tmp_path,
        {
            _HKLM_ADDINS_KEY: _addins("SomeAddin", FriendlyName="Some add-in"),
            r"Classes\SomeAddin\CLSID": _default(_ADDIN_CLSID),
            rf"Classes\CLSID\{_ADDIN_CLSID}\InprocServer32": _default(_PAYLOAD_DLL),
        },
    )

    assert findings == []


def test_user_file_addin_is_reported_as_user_access(tmp_path: Path) -> None:
    """A per-user add-in loads only into that profile's Office processes."""
    (finding,) = _scan_hives(
        tmp_path,
        {_NTUSER: {_HKU_ADDINS_KEY: _addins("UserAddin", FileName="C:\\addin.dll")}},
    )

    assert finding.path == (
        r"HKU\alice\Software\Microsoft\Office\Word\Addins\UserAddin\FileName"
    )
    assert finding.value == r"C:\addin.dll"
    assert finding.access_gained is AccessLevel.USER


@pytest.mark.parametrize(
    ("value", "signer", "expected"),
    [
        (rf"{_ONEDRIVE}\FileCoAuthLib64.dll", _SIGNER, Severity.INFO),
        (rf"{_ONEDRIVE}\i386\FileCoAuthLib.dll", _SIGNER, Severity.INFO),
        (rf"{_ONEDRIVE}\FileCoAuthLib64.dll", "", Severity.LOW),
        (
            r"C:\Users\alice\AppData\Roaming\Microsoft\OneDrive\x\FileCoAuthLib64.dll",
            _SIGNER,
            Severity.MEDIUM,
        ),
        (
            r"C:\ProgramData\Microsoft\OneDrive\x\i386\FileSyncShell.dll",
            _SIGNER,
            Severity.MEDIUM,
        ),
    ],
    ids=[
        "signed 64-bit",
        "signed 32-bit",
        "unsigned in the install",
        "roaming look-alike",
        "machine-wide look-alike",
    ],
)
def test_shipped_rule_allows_only_the_per_user_onedrive_integration(
    value: str, signer: str, expected: Severity
) -> None:
    """The rule is anchored to the OneDrive install, and its signer decides the rest."""
    finding = Finding(
        value=value, check_id="office_addins", signer=signer, is_lolbin=False
    )

    policy = shipped_profile().policy_for("office_addins")

    assert policy.classify(finding) is expected
